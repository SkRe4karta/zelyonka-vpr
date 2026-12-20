using System.Formats.Tar;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Zelyonka.Core;
using Zelyonka.Windows;

static partial class Checks
{
    static void GuestChecks(Server host, string[] args, string fixture)
    {
        Check("The UDP lab check requires a complete matching DNS reply and an active route", () =>
        {
            var question = LabDns.Question();
            byte[] answer = [.. question, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1];
            answer[2] = 0x81;
            answer[3] = 0x80;
            answer[7] = 1;
            Expect(LabDns.Matches(question, answer));
            Expect(LabDns.Matches(question, [.. answer[..29], .. question[12..25], .. answer[31..]]));
            foreach (int i in new[] { 0, 1, 3, 5, 7, 16, 26, 29, 30, 32, 34, 40 })
            {
                var invalid = answer.ToArray();
                invalid[i] ^= 1;
                Expect(!LabDns.Matches(question, invalid));
            }
            foreach (byte flags in new byte[] { 0x01, 0x83, 0x89 })
            {
                var invalid = answer.ToArray();
                invalid[2] = flags;
                Expect(!LabDns.Matches(question, invalid));
            }
            for (int n = 0; n < answer.Length; n++) Expect(!LabDns.Matches(question, answer.AsSpan(0, n)));
            Expect(!LabDns.Matches(question, [.. answer, .. new byte[512]]));
            Expect(!LabDns.Probe(System.Net.IPAddress.Parse("192.0.2.1"), () => false, TextWriter.Null,
                CancellationToken.None).GetAwaiter().GetResult());
        });
        var wire = ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.WireGuard, Name = "WireGuard", Port = 51922 }).Profile;
        ManagedService.Reconcile(wire, new ServiceReport(true, wire.ServiceDigest));
        var input = new DeployChoice
        {
            Engine = Engine.OlcRtc, Name = "Meeting via WireGuard", GuestWire = wire,
            Meeting = new RtcOptions
            {
                Transport = RtcTransport.TelemostWireGuard, WireProfileId = wire.Id, WirePort = wire.Port, Udp = true,
                Key = RtcConfig.NewKey(), Room = "12345678901234", Frames = 30, BatchSize = 8
            }
        };
        var plan = ProvisionPlan.Prepare(host, input);
        var meeting = plan.Profile;
        var state = new ClientState { Profiles = [wire, meeting], Servers = [host] };
        var bridge = LocalBridge.Ephemeral(18084);
        var options = input.Meeting!;
        Check("A guest profile references exactly one installed WireGuard peer on the same host", () =>
        {
            var snapshot = GuestChannel.Resolve(state, meeting)!;
            Expect(snapshot.Id == wire.Id && !ReferenceEquals(snapshot, wire));
            Reject(() => ProvisionPlan.Prepare(new Server { Address = "203.0.113.8" }, input));
            foreach (var mutate in new Action<Profile>[] { p => p.Id = Guid.NewGuid(), p => p.ServerId = Guid.NewGuid(),
                p => p.Engine = Engine.AmneziaWG, p => p.Port++, p => p.Archived = true, p => p.PendingInstall = true,
                p => p.Managed = false, p => p.Payload = p.Payload.Replace("51922", "51555") })
            {
                var other = state.Copy(wire);
                mutate(other);
                Reject(() => GuestChannel.RequirePair(meeting, other));
            }
            Reject(() => GuestChannel.Resolve(new ClientState(), meeting));
            Reject(() => GuestChannel.Build(meeting, wire, bridge, bridge.Port));
            Reject(() => GuestChannel.Build(meeting, wire, bridge, 0));
        });
        Check("Meeting settings never serialize WG keys, public destinations or local proxy credentials", () =>
        {
            var raw = RtcConfig.Build(options);
            var parsed = JsonNode.Parse(raw)!;
            Expect(parsed["wire"]!["port"]!.GetValue<int>() == wire.Port && parsed["mode"]!.ToString() == "srv");
            Expect(!raw.Contains(wire.Host) && !raw.Contains(wire.Id.ToString()) && !raw.Contains("PrivateKey"));
            var local = RtcConfig.Build(options, bridge);
            Expect(!local.Contains(bridge.Password) && !local.Contains(wire.Host) && !local.Contains("51922"));
            var client = JsonNode.Parse(local)!;
            Expect(client["mode"]!.ToString() == "cnc" && client["wire"]!["port"]!.GetValue<int>() == 18084);
            var wrong = state.Copy(options);
            wrong.Service = ServiceKind.Jitsi;
            Reject(() => RtcConfig.Build(wrong));
            wrong = state.Copy(options);
            wrong.BatchSize = 17;
            Reject(() => RtcConfig.Build(wrong));
            wrong = state.Copy(options);
            wrong.Udp = false;
            Reject(() => RtcConfig.Build(wrong));
            wrong = state.Copy(options);
            wrong.WireProfileId = Guid.Empty;
            Reject(() => RtcConfig.Build(wrong));
        });
        Check("Guest WireGuard endpoint is loopback only, original peer and service stay intact", () =>
        {
            var original = wire.Payload;
            var inner = GuestChannel.Build(meeting, wire, bridge, 20120);
            var json = JsonNode.Parse(inner.Json)!;
            var route = json["outbounds"]![0]!;
            Expect(route["settings"]!["peers"]!.AsArray().Single()!["endpoint"]!.ToString() == "127.0.0.1:20120");
            Expect(route["settings"]!["mtu"]!.GetValue<int>() == 1280 && !inner.Json.Contains(host.Address));
            Expect(json["inbounds"]![0]!["settings"]!["auth"]!.ToString() == "password");
            Expect(!inner.Json.Contains(options.Key) && !inner.Json.Contains(options.Room) && wire.Payload == original);
            var saved = state.Copy(meeting);
            ManagedService.Reconcile(saved, new ServiceReport(true, saved.ServiceDigest));
            var changed = state.Copy(saved);
            changed.Rtc = new RtcOptions { Key = RtcConfig.NewKey(), Room = "example" };
            Reject(() => ManagedService.Stage(saved, changed));
        });
        Check("A guest trial verifies the existing pair and schedules recovery before touching the unit", () =>
        {
            var original = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc, Name = "RTC", Meeting = new RtcOptions { Key = RtcConfig.NewKey(), Room = "synthetic-room" }
            }).Profile;
            ManagedService.Reconcile(original, new ServiceReport(true, original.ServiceDigest));
            var trial = GuestChannel.Trial(original, wire);
            Expect(original.Rtc!.Transport == RtcTransport.Vp8 && trial.Rtc!.Guest && trial.Rtc.Key == original.Rtc.Key);
            var bytes = Encoding.UTF8.GetBytes(RtcConfig.Build(trial.Rtc!));
            var script = RemoteHost.GuestTrialScript(original, wire, GuestTrialAction.Start, bytes);
            Expect(!script.Contains(original.Rtc.Key) && !script.Contains(original.Rtc.Room) && !script.Contains(host.Address));
            Expect(script.Contains("--on-active=12min") && script.Contains(ManagedService.Hash(bytes)) &&
                script.IndexOf("systemd-run --quiet", StringComparison.Ordinal) < script.IndexOf("install -m 755", StringComparison.Ordinal));
            Expect(script.Contains("LoadCredential=") && script.Contains("wg show") && !script.Contains("iptables"));
            Reject(() => GuestChannel.Trial(meeting, wire));
            Reject(() => RemoteHost.GuestTrialScript(original, wire, (GuestTrialAction)88, bytes));
        });
        if (args.Length < 2 || args[0] != "--cores") return;
        var kit = new CoreKit(args[1]);
        Check("Guest VPS archive contains the pinned Linux engine and no second WireGuard installation", () =>
        {
            var report = plan.Review(fixture.Replace("wireguard-tools iptables", ""));
            var payload = plan.Package(kit, report);
            using var reader = new TarReader(new MemoryStream(payload));
            var names = new HashSet<string>();
            while (reader.GetNextEntry() is { } e)
            {
                Expect(names.Add(e.Name));
                if (e.Name == "engine")
                    Expect(Convert.ToHexString(SHA256.HashData(e.DataStream!)) == CoreKit.Digest(CoreKit.GuestServer));
                else
                {
                    using var sr = new StreamReader(e.DataStream!, Encoding.UTF8, leaveOpen: true);
                    var text = sr.ReadToEnd();
                    if (e.Name == "config") Expect(text == RtcConfig.Build(options));
                    Expect(!text.Contains("PrivateKey") && !text.Contains(wire.Host));
                }
            }
            Expect(names.SetEquals(["config", "owner", "unit", "engine"]));
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var inner = GuestChannel.Build(meeting, wire, bridge, 20120);
            kit.ValidateAsync(Engine.WireGuard, inner.Json, cts.Token).GetAwaiter().GetResult();
        });
    }
}
