using Zelyonka.Core;

static partial class Checks
{
    private static void CheckRtcSharing(Server host)
    {
        Check("olcbox location, URI defaults and server template preserve client-only boundaries", () =>
        {
            var key = RtcConfig.NewKey();
            string input = $$"""
                {"id":"https://telemost.yandex.ru/j/12345678901234","key":"{{key}}","bypass_provider":"telemost",
                 "name":"Test","transport":"vp8channel","vp8_fps":42,"vp8_batch":12,"dns_server":"192.0.2.1:53"}
                """;
            var imported = RtcShare.Read(input);
            Expect(imported is { Service: ServiceKind.Telemost, Transport: RtcTransport.Vp8, Frames: 42, BatchSize: 12,
                Room: "12345678901234", Resolver: "1.1.1.1:53" } && imported.Key == key);
            RtcConfig.ApplyOlcbox(imported, rotate: true);
            imported.ServerIceAddress = "192.0.2.2";
            imported.Stats = true;
            string json = RtcShare.OlcboxLocation(imported);
            Expect(!json.Contains("192.0.2.") && !json.Contains("stats") && !json.Contains("resolver"));
            Expect(RtcShare.Read(json) is { Frames: 60, BatchSize: 64, Timeout: 5, Failures: 3, SessionMinutes: 0 });
            Expect(RtcShare.Read($"olcrtc://telemost?vp8channel@room-123#{key}") is { Frames: 60, BatchSize: 64 });
            Expect(RtcConfig.Build(imported).Contains("360m") && imported.Key == key && imported.Room == "12345678901234");
            Reject(() => RtcShare.Read(input.Replace(":42,", ":999999,")));
            Reject(() => RtcShare.Read(input.Replace("\"name\"", "\"include\"")));
            Reject(() => RtcShare.Read(input.Replace("vp8channel", "datachannel")));
            Reject(() => RtcShare.Read(input.Replace("\"name\"", "\"mode\"")));
            imported.BatchSize = 65;
            Reject(() => RtcShare.OlcboxLocation(imported));
            Expect(RtcShare.Read(RtcShare.Configuration(imported)).BatchSize == 65);
        });
        Check("olcRTC client file and compact link round-trip without VPS or local settings", () =>
        {
            foreach (var channel in new[] { RtcTransport.Vp8, RtcTransport.Sei, RtcTransport.DataChannel,
                RtcTransport.Video, RtcTransport.VideoTile })
            {
                var o = new RtcOptions
                {
                    Room = "https://meet.example.org/room-123", Key = RtcConfig.NewKey(),
                    Service = ServiceKind.Jitsi, Transport = channel, Stats = true, ServerIceAddress = "192.0.2.1",
                    Resolver = "192.0.2.2:53", Frames = 23, BatchSize = 17, Udp = true, UdpFlows = 44,
                    SessionMinutes = 44, PingInterval = 2, MaxPayload = 1000
                };
                var link = RtcShare.Link(o);
                var config = RtcShare.Configuration(o);
                foreach (string input in new[] { link, config })
                {
                    Expect(!input.Contains(o.Resolver) && !input.Contains(o.ServerIceAddress));
                    var client = RtcShare.Read(input, "9.9.9.9:53");
                    Expect(client.Room == o.Room && client.Key == o.Key && client.Transport == channel);
                    Expect(client.Service == o.Service && !client.Stats && client.ServerIceAddress == "" &&
                        client.Resolver == "9.9.9.9:53" && client.WireProfileId == null);
                    if (channel != RtcTransport.DataChannel) Expect(client.Frames == 23);
                    if (channel is RtcTransport.Sei or RtcTransport.Vp8) Expect(client.BatchSize == 17);
                    if (input == config) Expect(client.Udp && client.SessionMinutes == 44 && client.MaxPayload == 1000 &&
                        client.UdpFlows == 44 && client.PingInterval == 2);
                }
                Expect(o.Stats && o.ServerIceAddress == "192.0.2.1" && o.Resolver == "192.0.2.2:53");
            }
        });
        Check("olcRTC imports one client only and rejects malformed, mixed and server credentials", () =>
        {
            var o = new RtcOptions { Key = RtcConfig.NewKey(), Room = "room-id" };
            var link = RtcShare.Link(o);
            Expect(link == $"olcrtc://telemost?vp8channel<vp8-fps=30&vp8-batch=64>@room-id#{o.Key}$olcRTC");
            string yaml = $"mode: cnc\nauth:\n  provider: telemost\nroom:\n  id: room-id\ncrypto:\n  key: {o.Key}\nnet:\n  transport: vp8channel\n";
            Expect(RtcShare.Read(yaml).Key == o.Key);
            Reject(() => RtcShare.Read(RtcConfig.Build(o)));
            Reject(() => RtcShare.Read(yaml.Replace("key:", "keys: []\n  key:")));
            Reject(() => RtcShare.Read(yaml + "mode: cnc\n"));
            Reject(() => RtcShare.Read(yaml + "wire: {}\n"));
            Reject(() => RtcShare.Read(yaml.Replace("room-id", "&ref room-id")));
            Reject(() => RtcShare.Read(link.Replace("vp8-fps=30", "vp8-fps=12&vp8-fps=30")));
            Reject(() => RtcShare.Read(link.Replace("vp8-fps=30", "vp8-fps=999")));
            Reject(() => RtcShare.Read(link.Replace("room-id", "https://telemost.yandex.ru.example.org/j/room")));
            Reject(() => RtcShare.Read(link.Replace(o.Key, new string('0', 64))));
            Reject(() => RtcShare.Read(link + "\n" + link));
            Reject(() => RtcShare.Read(link + new string('a', RtcShare.Limit)));
            o.Transport = RtcTransport.TelemostWireGuard;
            Reject(() => RtcShare.Link(o));
            Reject(() => RtcShare.Configuration(o));
        });
        Check("Quick Telemost invites use one existing profile, one room and a key per participant", () =>
        {
            var p = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc, Name = "RTC", Meeting = new RtcOptions { Room = "owner-room", Key = RtcConfig.NewKey() }
            }).Profile;
            Reject(() => AccessUser.QuickMeeting(p, []));
            ManagedService.Reconcile(p, new(true, p.ServiceDigest));
            var a = AccessUser.QuickMeeting(p, []);
            Expect(a.Name == "Участник 1" && a.Room == p.Rtc!.Room && a.Parent == p.Id && a.Pending);
            Reject(() => AccessUser.QuickMeeting(p, [a]));
            a.Pending = false;
            a.Applied = true;
            var b = AccessUser.QuickMeeting(p, [a]);
            Expect(b.Name == "Участник 2" && b.Room == a.Room && b.Secret != a.Secret && b.Secret != p.Rtc!.Key);
            var link = RtcShare.Link(a.ClientMeeting(p));
            var recipient = RtcConfig.Create("RTC", RtcShare.Read(link));
            Expect(!recipient.Managed && recipient.ServerId == null && recipient.Rtc!.Key == a.Secret);
            Expect(!link.Contains(a.Name) && !link.Contains(p.Rtc!.Key) && !link.Contains(b.Secret));
            var legacy = AccessUser.Issue(p, "Legacy", "previous-room");
            legacy.Pending = false;
            Expect(AccessUser.QuickMeeting(p, [legacy]).Room == "previous-room");
        });
        Check("olcRTC shares the room while keeping the owner and each member's credentials separate", () =>
        {
            var p = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc, Name = "RTC", Meeting = new RtcOptions { Room = "owner-room", Key = RtcConfig.NewKey() }
            }).Profile;
            ManagedService.Reconcile(p, new(true, p.ServiceDigest));
            var a = AccessUser.Issue(p, "First");
            var b = AccessUser.Issue(p, "Second");
            Expect(a.Room == p.Rtc!.Room && a.Room == b.Room && a.Secret != b.Secret && a.Secret != p.Rtc.Key);
            Reject(() => a.ClientMeeting(p));
            a.Pending = false;
            a.Applied = true;
            var link = RtcShare.Link(a.ClientMeeting(p));
            Expect(!link.Contains(p.Rtc.Key) && !link.Contains(b.Secret) && RtcShare.Read(link).Key == a.Secret);
            Expect(!a.ConflictsWithMeeting(p.Rtc.Room, p.Rtc));
            Expect(a.ConflictsWithMeeting(p.Rtc.Room, new RtcOptions { Room = p.Rtc.Room, Key = a.Secret }));
            Expect(a.ConflictsWithMeeting(p.Rtc.Room, new RtcOptions { Room = "another", Key = p.Rtc.Key }));
            a.Limit = a.Used = 50;
            Reject(() => a.ClientMeeting(p));
            a.Limit = 0;
            a.Enabled = false;
            Reject(() => a.ClientMeeting(p));
            a.Enabled = true;
            a.Secret = p.Rtc.Key;
            a.Identity = ManagedService.Digest(a.Secret);
            Reject(() => a.Configuration(p));
        });
    }
}
