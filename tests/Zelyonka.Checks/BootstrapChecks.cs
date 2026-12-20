using System.Net;
using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    static void BootstrapChecks(string[] args)
    {
        static Task<IPAddress[]> Lookup(string host, CancellationToken cancel)
        {
            Expect(host == "vpn.example.org");
            return Task.FromResult(new[] { IPAddress.Parse("2001:db8::1"), IPAddress.Parse("192.0.2.77") });
        }
        var kit = args.Length >= 2 && args[0] == "--cores" ? new CoreKit(args[1]) : null;
        Check("Endpoint-only DNS bootstrap keeps the original TLS and HTTP host", () =>
        {
            var profile = XrayImport.Parse(Vless).Profiles[0];
            profile.TcpKeepAlive = 80;
            string initial = XrayConfig.Build(profile, new Preferences { UseIPv6 = false }, new RoutingPolicy());
            var runtime = SessionBootstrap.PrepareAsync(initial, profile.Engine, Lookup, CancellationToken.None).GetAwaiter().GetResult();
            var parsed = JsonNode.Parse(runtime)!;
            var config = parsed["outbounds"]!.AsArray().First(x => x!["tag"]!.ToString() == "vpn")!;
            Expect(config["settings"]!["address"]!.ToString() == "vpn.example.org" &&
                config["streamSettings"]!["wsSettings"]!["host"]!.ToString() == "front.example.org");
            Expect(config["streamSettings"]!["sockopt"]!["tcpKeepAliveIdle"]!.GetValue<int>() == 80);
            Expect(config["streamSettings"]!["sockopt"]!["domainStrategy"]!.ToString() == "ForceIP");
            Expect(parsed["dns"]!["hosts"]!["full:vpn.example.org"]!.AsArray().Single()!.ToString() == "192.0.2.77");
            Expect(!profile.Payload.Contains("192.0.2.77"));
            if (kit != null)
                kit.ValidateAsync(profile.Engine, runtime, CancellationToken.None).GetAwaiter().GetResult();
        });
        Check("No fallback to local or unusable endpoint addresses", () =>
        {
            var p = XrayImport.Parse(Vless).Profiles[0];
            string config = XrayConfig.Build(p, new Preferences { UseIPv6 = false }, new RoutingPolicy());
            Reject(() => SessionBootstrap.PrepareAsync(config, p.Engine, (_, _) => Task.FromResult(new[]{
                IPAddress.Loopback,IPAddress.IPv6Loopback,IPAddress.Any,IPAddress.Parse("fd00::5")}), CancellationToken.None).GetAwaiter().GetResult());
        });
        Check("A provider cannot redirect the session to a LAN endpoint via a mixed DNS answer", () =>
        {
            var profile = XrayImport.Parse(Vless).Profiles[0];
            profile.SubscriptionId = Guid.NewGuid();
            string config = XrayConfig.Build(profile, new Preferences { UseIPv6 = false }, new RoutingPolicy());
            string Resolve(bool subscription, params string[] answers) => SessionBootstrap.PrepareAsync(config, profile.Engine,
                (_, _) => Task.FromResult(answers.Select(IPAddress.Parse).ToArray()), CancellationToken.None, subscription).GetAwaiter().GetResult();
            foreach (string address in new[] { "10.0.1.1", "127.0.0.1", "169.254.169.254", "::ffff:192.168.10.8", "fd00:1::1", "fe80::1" })
                Reject(() => Resolve(true, "1.1.1.1", address));
            Expect(Resolve(false, "10.0.1.1").Contains("10.0.1.1"));
            Expect(Resolve(true, "1.1.1.1").Contains("full:vpn.example.org"));
        });
        Check("Local and special subscription addresses stop before any lookup or connection", () =>
        {
            foreach (string address in new[] { "192.168.1.1", "internal", "router.local", "office.home.arpa", "gateway.localhost" })
            {
                var profile = XrayImport.Parse(Vless.Replace("vpn.example.org", address)).Profiles.Single();
                var config = XrayConfig.Build(profile, new Preferences(), new RoutingPolicy());
                profile.SubscriptionId = Guid.NewGuid();
                Reject(() => XrayConfig.Build(profile, new Preferences(), new RoutingPolicy()));
                Reject(() => SessionBootstrap.PrepareAsync(config, profile.Engine, (_, _) => throw new InvalidOperationException(),
                    CancellationToken.None, true).GetAwaiter().GetResult());
            }
        });
        foreach (bool awg in new[] { true, false })
            Check((awg ? "AmneziaWG" : "WireGuard") + " endpoint bootstrap is in-memory and idempotent", () =>
            {
                var p = WireConfig.Parse(WireText(awg).Replace("203.0.113.1", "vpn.example.org")).CreateProfile("synthetic");
                string config = XrayConfig.Build(p, new Preferences(), new RoutingPolicy());
                string runtime = SessionBootstrap.PrepareAsync(config, p.Engine, Lookup, CancellationToken.None).GetAwaiter().GetResult();
                Expect(p.Payload.Contains("vpn.example.org") && runtime.Contains("[2001:db8::1]:51820"));
                Expect(runtime == SessionBootstrap.PrepareAsync(runtime, p.Engine, (_, _) => throw new InvalidOperationException(), CancellationToken.None).GetAwaiter().GetResult());
                if (kit != null)
                    kit.ValidateAsync(p.Engine, runtime, CancellationToken.None).GetAwaiter().GetResult();
            });
    }
}
