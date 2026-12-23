using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Zelyonka.Core;
using Zelyonka.Windows;

static partial class Checks
{
    static partial void Further(string[] args)
    {
        BootstrapChecks(args);
        Check("Telemost VP8 uses tunnel TCP DNS and rejects QUIC without changing other meeting profiles", () =>
        {
            foreach (var service in new[] { ServiceKind.Telemost, ServiceKind.Jitsi })
            {
                var p = RtcConfig.Create("Test", new RtcOptions
                {
                    Room = service == ServiceKind.Jitsi ? "https://meet.jit.si/UnitTestRoom" : "12345678901234",
                    Key = RtcConfig.NewKey(), Service = service,
                    Transport = RtcTransport.Vp8, Udp = true
                });
                p.Access = AccessMode.Adapter;
                p.Dns = "9.9.9.9";
                Expect(p.RejectClientQuic == (service == ServiceKind.Telemost));
                Expect(ExitCheck.NeedsTunnelProbe(p, new()) == (service == ServiceKind.Telemost));
                Expect(!ExitCheck.NeedsTunnelProbe(p, new() { OnFailure = FailPolicy.Off }));
                Expect(!ExitCheck.NeedsTunnelProbe(p, new() { Mode = TrafficMode.Only }));
                Expect(!ExitCheck.NeedsTunnelProbe(p, new() { Items = [new RouteRule()] }));
                var config = JsonNode.Parse(XrayConfig.Build(p, new Preferences(), new RoutingPolicy(),
                    LocalBridge.Ephemeral(19096), @"C:\Test\olcrtc.exe"))!;
                var rules = config["routing"]!["rules"]!.AsArray();
                var tcp = config["outbounds"]!.AsArray().SingleOrDefault(n => n!["tag"]!.ToString() == "dns-tcp");
                Expect((tcp != null) == (service == ServiceKind.Telemost));
                if (tcp != null) Expect(tcp["streamSettings"]!["sockopt"]!["dialerProxy"]!.ToString() == "vpn");
                Expect(rules.Any(n => n!["port"]?.ToString() == "443" && n["network"]?.ToString() == "udp"
                    && n["outboundTag"]?.ToString() == "block") == (service == ServiceKind.Telemost));
                Expect(!p.UseTcpDns && !p.BlockQuic && p.Rtc!.Udp);
            }
        });
        SubscriptionChecks();
        Check("Telemost TUN reuses DoH in the VPN only for the stock DNS and preserves saved settings", () =>
        {
            var p = RtcConfig.Create("Telemost", new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() });
            p.Access = AccessMode.Adapter;
            string Build(Preferences settings) => XrayConfig.Build(p, settings, new RoutingPolicy(),
                LocalBridge.Ephemeral(19096), @"C:\Test\olcrtc.exe");
            var cfg = JsonNode.Parse(Build(new Preferences()))!;
            var dns = cfg["dns"]!["servers"]![0]!;
            Expect(dns["address"]!.ToString() == "https://1.1.1.1/dns-query" && dns["timeoutMs"]!.GetValue<int>() == 12000);
            var rules = cfg["routing"]!["rules"]!.AsArray();
            Expect(rules.Any(n => n!["inboundTag"]?[0]?.ToString() == "resolver" && n["outboundTag"]?.ToString() == "vpn"));
            Expect(!p.LocalResolver && p.DnsHttps.Length == 0 && p.DnsTimeout == 5);
            Expect(cfg["dns"]!["queryStrategy"]!.ToString() == "UseIPv4" && p.QueryStrategy == "UseIP");
            Expect(cfg["inbounds"]![0]!["settings"]!["autoSystemRoutingTable"]!.AsArray().Any(n => n!.ToString() == "::/0"));
            Expect(JsonNode.Parse(Build(new Preferences { GlobalDns = "9.9.9.9" }))!["dns"]!["queryStrategy"]!.ToString() == "UseIP");
            p.QueryStrategy = "UseIPv6";
            Expect(JsonNode.Parse(Build(new Preferences()))!["dns"]!["queryStrategy"]!.ToString() == "UseIPv6");
            p.QueryStrategy = "UseIP";
            Expect(Build(new Preferences { GlobalDns = "dns.adguard.com" }).Contains("https://dns.adguard-dns.com/dns-query"));
            Expect(!Build(new Preferences { DefaultDns = "9.9.9.9" }).Contains("https://1.1.1.1/dns-query"));
            p.UseTcpDns = true;
            Expect(!Build(new Preferences()).Contains("https://1.1.1.1/dns-query"));
        });
        Check("Selective recovery keeps provable exceptions only", () =>
        {
            var client = new RouteRule { Kind = RuleKind.Application, Action = PathChoice.Tunnel, Value = @"C:\Apps\Work.exe" };
            var excluded = new RouteRule { Kind = RuleKind.Application, Action = PathChoice.Direct, Value = @"C:\Games\Game.exe" };
            var tooBroad = new RouteRule { Kind = RuleKind.Network, Action = PathChoice.Direct, Value = "203.0.113.0/24" };
            var web = new RouteRule { Kind = RuleKind.DomainTree, Action = PathChoice.Direct, Value = "example.org" };
            var policy = new RoutingPolicy { Mode = TrafficMode.Except, Items = [client, excluded, tooBroad, web] };
            Expect(GuardRules.ProvenBypass(policy, false).Single().Id == excluded.Id);
            var flow = new Traffic(excluded.Value, "test.example", IPAddress.Parse("203.0.113.5"), "tcp", 443);
            Expect(GuardRules.DuringRecovery(policy, flow, false).Route == PathChoice.Direct);
            Expect(GuardRules.DuringRecovery(policy, flow with
            {
                Application = client.Value
            }, false).Route == PathChoice.Block);
            Expect(GuardRules.DuringRecovery(policy, flow with
            {
                Application = null
            }, false).Route == PathChoice.Block);
            Expect(GuardRules.DuringRecovery(policy, flow with
            {
                Port = 53
            }, false).Route == PathChoice.Block);
            policy.OnFailure = FailPolicy.Strict;
            Expect(!GuardRules.ProvenBypass(policy, true).Any());
            Expect(GuardRules.DuringRecovery(policy, flow, false).Route == PathChoice.Block);
        });
        Check("Deny before unknown domain closes direct fallback", () =>
        {
            var policy = new RoutingPolicy
            {
                Mode = TrafficMode.Only,
                Items = [
                new RouteRule{Kind=RuleKind.DomainTree,Action=PathChoice.Block,Value="sample.example"}
            ]
            };
            var flow = new Traffic(null, null, IPAddress.Parse("203.0.113.3"));
            Expect(policy.Decide(flow).Route == PathChoice.Block);
            Expect(policy.Decide(flow with
            {
                Domain = "ok.example"
            }).Route == PathChoice.Direct);
            var p = XrayImport.Parse(Vless).Profiles.Single();
            var cfg = JsonNode.Parse(XrayConfig.Build(p, new Preferences(), policy))!;
            Expect(cfg["outbounds"]![0]!["protocol"]!.ToString() == "blackhole");
            Expect(cfg["routing"]!["rules"]!.AsArray()[^1]!["domain"]![0]!.ToString() == "regexp:^.+$");
        });
        Check("Disjoint protocols and ports do not suppress a direct exception", () =>
        {
            var policy = new RoutingPolicy
            {
                Mode = TrafficMode.Except,
                Items = [
                new(){Kind=RuleKind.Domain,Value="test.example",Transport="tcp",PortRange="80-443",Action=PathChoice.Tunnel},
                new(){Kind=RuleKind.Network,Value="192.0.2.0/24",Transport="udp",PortRange="100-200",Action=PathChoice.Direct},
                new(){Kind=RuleKind.Network,Value="203.0.113.0/24",Transport="tcp",PortRange="444-450",Action=PathChoice.Direct}
            ]
            };
            Expect(GuardRules.ProvenBypass(policy, false).Count() == 2);
            policy.Items[2].PortRange = "443-450";
            var allowed = GuardRules.ProvenBypass(policy, false).ToArray();
            Expect(allowed.Length == 2 && allowed[1].PortRange == "444-450");
        });
        Check("A TCP domain rule never requires domain evidence for unrelated UDP and ports", () =>
        {
            var policy = new RoutingPolicy
            {
                Mode = TrafficMode.Only,
                Items = [
                new(){Kind=RuleKind.Domain,Value="test.example",Transport="tcp",PortRange="443",Action=PathChoice.Tunnel}
            ]
            };
            var p = XrayImport.Parse(Vless).Profiles.Single();
            p.Access = AccessMode.LocalProxy;
            var cfg = JsonNode.Parse(XrayConfig.Build(p, new Preferences(), policy))!;
            var results = cfg["routing"]!["rules"]!.AsArray().Where(o => o!["outboundTag"]!.ToString() == "direct").ToArray();
            Expect(results.Length == 3);
            Expect(results.Any(o => o!["domain"] == null && o["network"]!.ToString() == "udp" && o["port"] == null));
            Expect(results.Any(o => o!["domain"] == null && o["network"]!.ToString() == "tcp" && o["port"]!.ToString() == "1-442,444-65535"));
            Expect(results.Any(o => o!["domain"] != null && o["network"]!.ToString() == "tcp" && o["port"]!.ToString() == "443"));
        });
        Check("Overlapping requirements partition TCP and UDP without holes", () =>
        {
            var blockers = new List<RouteRule>{
                new(){Kind=RuleKind.Application,Transport="tcp",PortRange="300-410"},
                new(){Kind=RuleKind.Network,Transport="udp",PortRange="1-560"},
                new(){Kind=RuleKind.DomainTree,PortRange="325-450"},
                new(){Kind=RuleKind.Domain,Transport="tcp",PortRange="350-600"},
                new(){Kind=RuleKind.Application,Transport="tcp",PortRange="400-501"}
            };
            var parts = RouteSlices.Split("", "300-605", blockers).ToArray();
            foreach (var proto in new[] { "tcp", "udp" })
                for (int port = 300; port <= 605; port++)
                {
                    var part = parts.Single(s => (s.Transport == "" || s.Transport == proto) && port >= s.Low && port <= s.High);
                    var expected = Evidence.None;
                    foreach (var rule in blockers)
                    {
                        if (rule.Transport != "" && rule.Transport != proto)
                            continue;
                        var (low, high) = rule.Ports();
                        if (port >= low && port <= high)
                            expected |= RouteSlices.Kind(rule);
                    }
                    Expect(part.Needs == expected);
                }
        });
        Check("Core recovery and a failed upstream have distinct routing outcomes", () =>
        {
            var flow = new Traffic(null, null, IPAddress.Parse("192.0.2.1"), "tcp", 443);
            var p = XrayImport.Parse(Vless).Profiles.Single();
            var policy = new RoutingPolicy { OnFailure = FailPolicy.Off };
            Expect(RoutePreview.Evaluate(new(), policy, p, flow, PreviewStage.ServerUnavailable).Route == PathChoice.Block);
            Expect(RoutePreview.Evaluate(new(), policy, p, flow, PreviewStage.Restarting).Route == PathChoice.Direct);
            policy.Mode = TrafficMode.Only;
            policy.OnFailure = FailPolicy.Strict;
            Expect(RoutePreview.Evaluate(new(), policy, p, flow, PreviewStage.ServerUnavailable).Route == PathChoice.Direct);
            Expect(RoutePreview.Evaluate(new(), policy, p, flow, PreviewStage.Restarting).Route == PathChoice.Block);
        });
        Check("Blocked UDP cannot bypass an RTC profile in Only mode", () =>
        {
            var p = RtcConfig.Create("Telemost", new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() });
            var policy = new RoutingPolicy { Mode = TrafficMode.Only, Items = [new() { Kind = RuleKind.Network, Action = PathChoice.Tunnel, Value = "203.0.113.2" }] };
            string text = XrayConfig.Build(p, new Preferences(), policy, LocalBridge.Ephemeral(13322), @"C:\zv\olcrtc.exe");
            var rules = JsonNode.Parse(text)!["routing"]!["rules"]!.AsArray();
            Expect(rules.Any(x => x!["outboundTag"]!.ToString() == "block" && x["network"]?.ToString() == "udp" && x["ip"] != null));
            Expect(!text.Contains(p.Rtc!.Key) && !text.Contains(p.Rtc.Room) && !text.Contains("proxySettings"));
        });
        Check("New profile defaults do not replace user customizations", () =>
        {
            var model = new ClientState { Settings = new() { DefaultAccess = AccessMode.LocalProxy, DefaultSniff = true } };
            var sub = new Subscription();
            Subscriptions.Merge(model, sub, XrayImport.Parse(Vless));
            Expect(model.Pick(0) is { Access: AccessMode.LocalProxy, SniffRoutes: true });
            model.Pick(0)!.Access = AccessMode.Adapter;
            Subscriptions.Merge(model, sub, XrayImport.Parse(Vless + "\n" + Trojan));
            Expect(model.Pick(0)!.Access == AccessMode.Adapter && model.Profiles[1].Access == AccessMode.LocalProxy);
        });
        Check("Reject overlapping zones, mixed DNS credentials and invalid IPv6 policy", () =>
        {
            var profile = XrayImport.Parse(Vless).Profiles.Single();
            var settings = new Preferences();
            foreach (var input in new[] { "corp.example=10.77.0.1\nvpn.corp.example=1.1.1.1", "corp.example = 10.77.0.1, 10.77.0.2", "1.1.1.1=192.0.2.1", "corp.example=evil.invalid" })
            {
                profile.SplitDns = input;
                Reject(() => DnsPlan.Check(profile, settings));
            }
            profile.SplitDns = "";
            foreach (var url in new[] { "http://dns.example/query", "https://user@dns.example/query", "https://dns.example/query?token=x", "https://127.0.0.1/query", "https://dns.example" })
            {
                profile.DnsHttps = url;
                Reject(() => DnsPlan.Check(profile, settings));
            }
            profile.DnsHttps = "";
            profile.SplitDns = "corp.example=fd00::7";
            Reject(() => DnsPlan.Check(profile, new Preferences { UseIPv6 = false }));
            DnsPlan.Check(profile, settings);
        });
        Check("Split DNS has no fallback and follows the protected resolver rule", () =>
        {
            var p = XrayImport.Parse(Vless).Profiles.Single();
            p.DnsHttps = "https://dns.example.org/dns-query";
            p.SplitDns = "пример.рф = 10.42.0.1";
            p.UseTcpDns = true;
            p.DisableDnsCache = true;
            p.DnsTimeout = 9;
            var cfg = JsonNode.Parse(XrayConfig.Build(p, new Preferences { UpstreamInterface = "Ethernet" }, new RoutingPolicy { Mode = TrafficMode.Only }))!;
            var dns = cfg["dns"]!;
            var servers = dns["servers"]!.AsArray();
            Expect(dns["disableFallbackIfMatch"]!.GetValue<bool>() && dns["disableCache"]!.GetValue<bool>());
            Expect(servers.Count == 2 && servers[0]!["skipFallback"]!.GetValue<bool>() && servers[0]!["domains"]![0]!.ToString() == "domain:xn--e1afmkfd.xn--p1ai");
            Expect(servers[0]!["address"]!.ToString() == "tcp://10.42.0.1:53" && servers[1]!["address"]!.ToString() == p.DnsHttps && servers[1]!["timeoutMs"]!.GetValue<int>() == 9000);
            Expect(cfg["inbounds"]![0]!["settings"]!["autoOutboundsInterface"]!.ToString() == "Ethernet");
            Expect(cfg["routing"]!["rules"]![0]!["outboundTag"]!.ToString() == "vpn");
            Expect(cfg["routing"]!["rules"]!.AsArray().Any(x => x!["outboundTag"]!.ToString() == "dns-resolver"));
        });
        if (args.Length < 2 || args[0] != "--cores")
            return;
        var kit = new CoreKit(args[1]);
        Check("Core -test DNS over HTTPS with split resolvers and IPv6 TCP", () =>
        {
            var p = XrayImport.Parse(Vless).Profiles.Single();
            p.DnsHttps = "https://dns.example.org/dns-query";
            p.SplitDns = "internal.example = fd00::53\ncorp.example = 10.0.0.53";
            p.UseTcpDns = true;
            p.DisableDnsCache = true;
            var text = XrayConfig.Build(p, new Preferences(), new RoutingPolicy());
            kit.ValidateAsync(p.Engine, text, CancellationToken.None).GetAwaiter().GetResult();
        });
        var dummy = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var samples = new[]{
            ("VLESS REALITY",$"vless://{Id}@xray.example:443?security=reality&type=tcp&encryption=none&pbk={dummy}&fp=chrome&sni=front.example&sid=0123&flow=xtls-rprx-vision"),
            ("VLESS XHTTP",$"vless://{Id}@xray.example:443?security=tls&type=xhttp&path=%2Fstream&mode=auto"),
            ("VLESS XHTTP with limits",Xhttp(Extra)),
            ("VLESS HTTPUpgrade",$"vless://{Id}@xray.example:443?security=tls&type=httpupgrade&host=front.example&path=%2Fx"),
            ("SIP008", """{"servers":[{"server":"ss.example","server_port":444,"password":"demo","method":"aes-256-gcm"}]}"""),
            ("3x-ui JSON",SubscriptionJson)
        };
        foreach (var (title, raw) in samples)
        {
            Check("Advanced core -test " + title, () =>
            {
                var policy = new RoutingPolicy
                {
                    Mode = TrafficMode.Only,
                    Items = [
                    new(){Kind=RuleKind.DomainTree,Action=PathChoice.Tunnel,Value="test.example"},
                    new(){Kind=RuleKind.Application,Action=PathChoice.Tunnel,Value=@"C:\Apps\work.exe"},
                    new(){Kind=RuleKind.Network,Action=PathChoice.Block,Value="192.0.2.1"}]
                };
                var p = XrayImport.Parse(raw).Profiles.Single();
                p.DomainStrategy = "IPOnDemand";
                p.UseTcpDns = true;
                p.TcpKeepAlive = 30;
                var text = XrayConfig.Build(p, new Preferences { UseIPv6 = false }, policy);
                kit.ValidateAsync(p.Engine, text, CancellationToken.None).GetAwaiter().GetResult();
            });
        }
        Check("Tampered component is rejected before use", () =>
        {
            string d = Directory.CreateTempSubdirectory("zv-synthetic-").FullName;
            string file = Path.Combine(d, CoreKit.Xray);
            try
            {
                File.WriteAllText(file, "not a real program");
                Reject(() => new CoreKit(d).OpenVerified(CoreKit.Xray));
                Reject(() => kit.OpenVerified(@"..\other.exe"));
            }
            finally { File.Delete(file); Directory.Delete(d, false); }
        });
        if (args.Length >= 3)
            Check("Go config loader over a one-shot Windows named pipe", () =>
        {
            var o = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() };
            var data = Encoding.UTF8.GetBytes(RtcConfig.Build(o, LocalBridge.Ephemeral(19096)));
            string name = "zv-check-" + Guid.NewGuid().ToString("N");
            using var pipe = new NamedPipeServerStream(name, PipeDirection.Out, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 0, 8192);
            using var exe = Process.Start(new ProcessStartInfo(args[2]) { UseShellExecute = false, CreateNoWindow = true, ArgumentList = { @"\\.\pipe\" + name } })!;
            using var wait = new CancellationTokenSource(7000);
            try
            {
                pipe.WaitForConnectionAsync(wait.Token).GetAwaiter().GetResult();
                pipe.Write(data);
                pipe.Flush();
                pipe.Close();
                exe.WaitForExitAsync(wait.Token).GetAwaiter().GetResult();
                Expect(exe.ExitCode == 0);
            }
            finally { if (!exe.HasExited) exe.Kill(); }
        });
    }
}
