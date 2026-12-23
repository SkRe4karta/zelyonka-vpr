using System.Diagnostics;
using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    static partial void More(string[] args)
    {
        Check("Participant links only, no stream or lookalike domains", () =>
        {
            Expect(RtcConfig.NormalizeRoom(ServiceKind.Telemost, "https://telemost.yandex.ru/j/12345678901234") == "12345678901234");
            Expect(Telemost.ReadMeeting("""{"join_url":"https://telemost.yandex.ru/j/12345678901234","live_stream":{"watch_url":"https://telemost.yandex.ru/live/example"}}""") == "12345678901234");
            foreach (string host in new[]{"https://telemost.yandex.ru/live/123","http://telemost.yandex.ru/j/123",
                "https://telemost.yandex.ru.attacker.test/j/123","https://u@telemost.yandex.ru/j/123",
                "https://telemost.yandex.ru/j/123?code=secret","https://telemost.yandex.ru/j/..%2fother"})
                Reject(() => RtcConfig.NormalizeRoom(ServiceKind.Telemost, host));
            Reject(() => Telemost.ReadMeeting("""{"live_stream":{"watch_url":"https://telemost.yandex.ru/live/123"}}"""));
        });
        Check("OAuth callback verifies host, state and duplicate arguments", () =>
        {
            string req = "GET /oauth/?state=fake&code=1234567 HTTP/1.1\r\nHost: 127.0.0.1:39147\r\n\r\n";
            Expect(Telemost.ReadCode(req, "fake") == "1234567");
            Expect(Telemost.ReadCode(req, "wrong") == null);
            Expect(Telemost.ReadCode(req.Replace("127.0.0.1", "other.example"), "fake") == null);
            Expect(Telemost.ReadCode(req.Replace("state=", "code=1&state="), "fake") == null);
        });
        Check("VideoChannel lab profile uses identical QR settings and preserves legacy IDs", () =>
        {
            Expect((int)RtcTransport.Vp8 == 0 && (int)RtcTransport.DataChannel == 1 && (int)RtcTransport.Sei == 2);
            var opt = new RtcOptions { Transport = RtcTransport.Video, Room = "12345678901234", Key = RtcConfig.NewKey() };
            var server = JsonNode.Parse(RtcConfig.Build(opt))!;
            var client = JsonNode.Parse(RtcConfig.Build(opt, LocalBridge.Ephemeral(18081)))!;
            Expect(server["net"]!["transport"]!.ToString() == "videochannel" && client["net"]!["transport"]!.ToString() == "videochannel");
            Expect(server["video"]!["codec"]!.ToString() == "qrcode" && JsonNode.DeepEquals(server["video"], client["video"]));
            Expect(server["vp8"] == null && client["sei"] == null && server["socks"] == null);
        });
        Check("Native olcRTC tile trial retains the guest enum and requires no WireGuard", () =>
        {
            Expect((int)RtcTransport.TelemostWireGuard == 4);
            var opt = new RtcOptions { Transport = RtcTransport.VideoTile, Room = "12345678901234", Key = RtcConfig.NewKey() };
            var server = JsonNode.Parse(RtcConfig.Build(opt))!;
            var client = JsonNode.Parse(RtcConfig.Build(opt, LocalBridge.Ephemeral(18081)))!;
            Expect(!opt.Guest && server["wire"] == null && client["wire"] == null);
            Expect(server["net"]!["transport"]!.ToString() == "videochannel" && JsonNode.DeepEquals(server["video"], client["video"]));
            var video = client["video"]!;
            Expect(video["codec"]!.ToString() == "tile" && (int)video["width"]! == 1080 && (int)video["height"]! == 1080);
        });
        Check("RTC server and local credentials are isolated", () =>
        {
            var o = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey(), Stats = true, ServerIceAddress = "10.0.0.2" };
            var local = LocalBridge.Ephemeral(18081);
            var server = RtcConfig.Build(o);
            var client = RtcConfig.Build(o, local);
            Expect(!server.Contains(local.Password) && server.Contains("127.0.0.1:18808") && client.Contains(local.Password));
            Expect(!client.Contains("ice_local_ip") && !client.Contains("\"stats\""));
            o.Transport = RtcTransport.DataChannel;
            Expect(RtcConfig.Build(o).Contains("datachannel"));
            o.Service = ServiceKind.WbStream;
            Reject(() => RtcConfig.Check(o));
        });

        var domain = new RouteRule { Kind = RuleKind.DomainTree, Value = "example.org", Action = PathChoice.Direct };
        var ip = new RouteRule { Kind = RuleKind.Network, Value = "203.0.113.0/24", Action = PathChoice.Block, Transport = "tcp", PortRange = "80-443" };
        var app = new RouteRule { Kind = RuleKind.Application, Value = @"C:\Program Files\Example\app.exe", Action = PathChoice.Tunnel };
        var policy = new RoutingPolicy { Mode = TrafficMode.Except, Items = [app, ip, domain] };
        var settings = new Preferences();
        var bridge = LocalBridge.Ephemeral(18082);
        var rtc = RtcConfig.Create("Telemost", new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() });
        var first = XrayImport.Parse(Vless).Profiles.Single();
        var config = XrayConfig.Build(first, settings, policy);
        Check("TUN, auto routing, domain inspection and priority", () =>
        {
            var root = JsonNode.Parse(config)!;
            var rules = root["routing"]!["rules"]!.AsArray();
            Expect(root["inbounds"]![0]!["protocol"]!.ToString() == "tun");
            Expect(root["inbounds"]![0]!["sniffing"]!["enabled"]!.GetValue<bool>());
            Expect(rules[2]!["process"] != null && rules[3]!["ip"] != null && rules[4]!["domain"] != null);
            Expect(rules[4]!["process"] != null && rules[4]!["ip"] != null && rules[4]!["port"]!.ToString() == "80-443");
            Expect(rules[5]!["process"] != null && rules[5]!["ip"] == null && rules[5]!["port"]!.ToString() == "1-79,444-65535");
            Expect(rules[6]!["network"]!.ToString() == "udp" && rules[6]!["ip"] == null && rules[7]!["outboundTag"]!.ToString() == "block");
            policy.Mode = TrafficMode.Only;
            var guarded = JsonNode.Parse(XrayConfig.Build(first, settings, policy))!;
            Expect(guarded["outbounds"]![0]!["tag"]!.ToString() == "block");
            Expect(guarded["routing"]!["rules"]!.AsArray()[^1]!["outboundTag"]!.ToString() == "direct");
            policy.Mode = TrafficMode.Except;
        });
        Check("Disallow silent AmneziaWG downgrade, listener binding, provider ports", () =>
        {
            var wg = WireConfig.Parse(WireText(true)).CreateProfile("test");
            wg.Engine = Engine.WireGuard;
            Reject(() => XrayConfig.Build(wg, settings, policy));
            var json = XrayImport.Parse(SubscriptionJson).Profiles.Single();
            json.Access = AccessMode.LocalProxy;
            var inbound = JsonNode.Parse(XrayConfig.Build(json, settings, policy))!["inbounds"]!.AsArray().Single()!;
            Expect(inbound["listen"]!.ToString() == "127.0.0.1" && inbound["port"]!.GetValue<int>() == settings.LocalPort);
        });
        var account = new Preferences { ProxyUser = "local-tester", ProxyPassword = "Local_synthetic_123", ProxyAuthentication = true, ProxyUdp = false };
        var proxy = XrayImport.Parse(Vless).Profiles.Single();
        proxy.Access = AccessMode.LocalProxy;
        var authenticated = XrayConfig.Build(proxy, account, new());
        Check("Credentials and UDP apply only to explicit loopback proxy", () =>
        {
            var input = JsonNode.Parse(authenticated)!["inbounds"]![0]!;
            var login = input["settings"]!;
            Expect(input["listen"]!.ToString() == "127.0.0.1" && login["auth"]!.ToString() == "password");
            Expect(login["accounts"]![0]!["user"]!.ToString() == account.ProxyUser && login["accounts"]![0]!["pass"]!.ToString() == account.ProxyPassword);
            Expect(!login["udp"]!.GetValue<bool>());
            foreach (var mode in new[] { AccessMode.Adapter, AccessMode.SystemProxy })
            {
                proxy.Access = mode;
                string text = XrayConfig.Build(proxy, account, new());
                Expect(!text.Contains(account.ProxyPassword) && !text.Contains(account.ProxyUser));
            }
        });
        Check("Local proxy rejects ambiguous or empty credentials", () =>
        {
            Reject(() => XrayConfig.CheckProxyLogin("", "sample_12345"));
            Reject(() => XrayConfig.CheckProxyLogin("local:user", "sample_12345"));
            Reject(() => XrayConfig.CheckProxyLogin("user", "short"));
            Reject(() => XrayConfig.CheckProxyLogin("user", "sample 12345"));
        });
        Additional(args);
        BetaDnsChecks();
        Check("Fragment only TLS and validate limits before starting the core", () =>
        {
            var p = XrayImport.Parse(Vless).Profiles.Single();
            p.FragmentTls = p.Mux = true;
            var root = JsonNode.Parse(XrayConfig.Build(p, new(), new()))!;
            var vpn = root["outbounds"]!.AsArray().Single(n => n!["tag"]!.ToString() == "vpn")!;
            Expect(vpn["streamSettings"]!["finalmask"]!["tcp"]![0]!["settings"]!["packets"]!.ToString() == "tlshello");
            Expect(vpn["mux"]!["enabled"]!.GetValue<bool>());
            p.FragmentBytes = 0;
            Reject(() => XrayConfig.Build(p, new(), new()));
        });
        if (args.Length < 2 || args[0] != "--cores")
            return;
        var kit = new CoreKit(args[1]);
        Check("Core -test TLS fragmentation and mux", () =>
        {
            var node = XrayImport.Parse(Vless).Profiles.Single();
            node.Mux = node.FragmentTls = true;
            kit.ValidateAsync(Engine.Xray, XrayConfig.Build(node, new(), new()), CancellationToken.None).GetAwaiter().GetResult();
        });
        foreach (var mode in Enum.GetValues<AccessMode>())
            Check("Core -test global DNS " + mode, () =>
            {
                var test = XrayImport.Parse(Vless).Profiles.Single();
                test.Access = mode;
                var json = XrayConfig.Build(test, new Preferences { GlobalDns = "dns.adguard.com" }, new());
                kit.ValidateAsync(Engine.Xray, json, CancellationToken.None).GetAwaiter().GetResult();
            });
        Check("Core -test authenticated SOCKS/HTTP", () => kit.ValidateAsync(Engine.Xray, authenticated, CancellationToken.None).GetAwaiter().GetResult());
        Check("Pinned binary digests", () => { foreach (var file in CoreKit.Names) using (kit.OpenVerified(file)) { } });
        var cases = new[]{first,XrayImport.Parse(Trojan).Profiles[0],WireConfig.Parse(WireText()).CreateProfile("wg"),
            WireConfig.Parse(WireText(true)).CreateProfile("awg"),rtc,
            XrayImport.Parse("ss://"+Base64("aes-256-gcm:demo")+"@ss.example.org:3344").Profiles[0],
            XrayImport.Parse("vmess://"+Base64("""{"ps":"Demo","id":"12345678-9abc-4def-b123-123456789abc","add":"example.org","port":"443","net":"tcp","tls":"tls","aid":0}""")).Profiles[0]};
        foreach (var p in cases)
            foreach (var mode in new[] { AccessMode.Adapter, AccessMode.LocalProxy })
            {
                Check("Core -test " + p.TypeLabel + " " + mode, () =>
                {
                    p.Access = mode;
                    var text = XrayConfig.Build(p, settings, policy, bridge, kit.Location(CoreKit.Rtc));
                    kit.ValidateAsync(p.Engine, text, CancellationToken.None).GetAwaiter().GetResult();
                });
            }
        if (args.Length < 3)
            return;
        foreach (ServiceKind service in Enum.GetValues<ServiceKind>())
            foreach (RtcTransport t in Enum.GetValues<RtcTransport>())
                foreach (bool server in new[] { true, false })
                {
                    if (t == RtcTransport.TelemostWireGuard)
                    {
                        Check($"Telemost guest protocol and provider {service} {(server ? "srv" : "cnc")}", () =>
                        {
                            var opt = new RtcOptions
                            {
                                Key = RtcConfig.NewKey(), Room = "12345678901234", Udp = true, Frames = 30, BatchSize = 8,
                                WirePort = 51820, WireProfileId = Guid.NewGuid(), Service = service, Transport = t
                            };
                            if (service != ServiceKind.Telemost)
                            {
                                Reject(() => RtcConfig.Build(opt, server ? null : bridge));
                                return;
                            }
                            using var locked = kit.OpenVerified(CoreKit.Guest);
                            using var exe = Process.Start(kit.StartInfo(CoreKit.Guest, server ? "--check-srv" : "--check-cnc"))!;
                            exe.StandardInput.Write(RtcConfig.Build(opt, server ? null : bridge));
                            exe.StandardInput.Close();
                            if (!exe.WaitForExit(5000))
                            {
                                exe.Kill();
                                throw new TimeoutException();
                            }
                            Expect(exe.ExitCode == 0);
                        });
                        continue;
                    }
                    if (service == ServiceKind.WbStream && t == RtcTransport.DataChannel)
                        continue;
                    Check($"olcRTC load and validate {service} {t} {(server ? "srv" : "cnc")}", () =>
                    {
                        var opt = new RtcOptions
                        {
                            Key = RtcConfig.NewKey(),
                            Service = service,
                            Transport = t,
                            Stats = true,
                            Room = service == ServiceKind.Jitsi ? "https://jitsi.example.org/synthetic" : "12345678901234"
                        };
                        string path = Path.GetTempFileName();
                        try
                        {
                            File.WriteAllText(path, RtcConfig.Build(opt, server ? null : bridge));
                            using var exe = Process.Start(new ProcessStartInfo(args[2]) { UseShellExecute = false, CreateNoWindow = true, ArgumentList = { path } })!;
                            if (!exe.WaitForExit(5000))
                            {
                                exe.Kill();
                                throw new TimeoutException();
                            }
                            Expect(exe.ExitCode == 0);
                        }
                        finally { File.Delete(path); }
                    });
                }
    }
    static partial void Additional(string[] args);
}
