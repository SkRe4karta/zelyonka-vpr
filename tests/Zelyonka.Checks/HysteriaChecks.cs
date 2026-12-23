using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    static void CheckHysteria(string[] args)
    {
        const string url = "hysteria2://test%3Apass%40word@example.org/?sni=edge.example.org&alpn=h3&insecure=0#H2";
        const string yaml = """
            proxies:
              - {name: H2, type: hysteria2, server: example.org, port: 443, password: "test:pass@word", sni: edge.example.org, alpn: [h3], udp: true}
            """;
        const string sing = """
            {"outbounds":[{"type":"hysteria2","server":"example.org","server_port":443,"password":"test:pass@word",
            "tls":{"enabled":true,"server_name":"edge.example.org","alpn":["h3"]}}]}
            """;
        Check("Hysteria 2 URI, JSON, YAML and sing-box keep equivalent transport settings", () =>
        {
            var profile = XrayImport.Parse(url).Profiles.Single();
            var value = JsonNode.Parse(profile.Payload)!;
            Expect(profile.TypeLabel == "Hysteria 2" && profile.Port == 443 && value["settings"]!["version"]!.GetValue<int>() == 2);
            Expect(value["streamSettings"]!["hysteriaSettings"]!["auth"]!.ToString() == "test:pass@word");
            foreach (string input in new[] { url.Replace("hysteria2://", "hy2://"), profile.Payload, yaml, sing })
                Expect(XrayImport.Parse(input).Profiles.Single().Payload == profile.Payload);
            var explicitTls = url.Replace("insecure=0", "security=tls&type=hysteria&version=2&skip-cert-verify=false");
            Expect(XrayImport.Parse(explicitTls).Profiles.Single().Payload == profile.Payload);
            Reject(() => XrayImport.Parse(explicitTls.Replace("security=tls", "security=none")));
            Reject(() => XrayImport.Parse(explicitTls.Replace("verify=false", "verify=true")));
            var ip = XrayImport.Parse("hy2://demo@[2001:db8::1]:8443?sni=edge.example.org").Profiles.Single();
            Expect(ip.Host == "2001:db8::1" && ip.Port == 8443);
        });
        const string masked = "hy2://demo@example.org:443?obfs=salamander&obfs-password=synthetic%2Btest&sni=edge.example.org#Masked";
        const string fm = """{"quicParams":{"debug":false,"congestion":"bbr"}}""";
        string bbr = "hysteria2://example@example.org:443?sni=example.org&fm=" + Uri.EscapeDataString(fm);
        Check("Subscription Hysteria 2 fm keeps BBR and rejects unsafe masks", () =>
        {
            var p = XrayImport.Parse(bbr).Profiles.Single();
            var quic = JsonNode.Parse(p.Payload)!["streamSettings"]!["finalmask"]!["quicParams"]!;
            Expect(quic["congestion"]!.ToString() == "bbr" && !quic["debug"]!.GetValue<bool>());
            Expect(XrayImport.Parse(p.Payload).Profiles.Single().Payload == p.Payload);
            Reject(() => XrayImport.Parse(bbr.Replace("false", "true")));
            Reject(() => XrayImport.Parse(bbr.Replace("bbr", "unknown")));
            Reject(() => XrayImport.Parse(bbr.Replace("quicParams", "tcp")));
            Reject(() => XrayImport.Parse(bbr + "&fm=%7B%7D"));
        });
        Check("Hysteria 2 Salamander profile, link and JSON use the same validated UDP mask", () =>
        {
            var linked = XrayImport.Parse(masked).Profiles.Single();
            var created = XrayImport.CreateHysteria("Masked", "example.org", 443, "demo", "edge.example.org", "synthetic+test");
            foreach (var p in new[] { linked, created, XrayImport.Parse(linked.Payload).Profiles.Single() })
            {
                var mask = System.Text.Json.Nodes.JsonNode.Parse(p.Payload)!["streamSettings"]!["finalmask"]!["udp"]![0]!;
                Expect(mask["type"]!.ToString() == "salamander" && mask["settings"]!["password"]!.ToString() == "synthetic+test");
            }
            Reject(() => XrayImport.Parse(linked.Payload.Replace("salamander", "unknown")));
            Reject(() => XrayImport.Parse(masked.Replace("obfs-password=synthetic%2Btest", "obfs-password=")));
        });
        Check("Hysteria 2 rejects transport changes, pin loss and insecure TLS", () =>
        {
            foreach (var text in new[]{url.Replace("insecure=0","insecure=1"),url.Replace("insecure=0","pinSHA256=abc"),
                url.Replace("insecure=0","obfs=x"),url.Replace("hysteria2:","hysteria:"),url.Replace("h3","h2"),
                yaml.Replace("udp: true","skip-cert-verify: true"),sing.Replace("true","false")})
                Reject(() => XrayImport.Parse(text));
        });
        Check("Hysteria diagnostics distinguish certificate and transport requirements without exposing values", () =>
        {
            foreach (var (option, kind) in new[]
            {
                ("insecure=1", "сертификата TLS"), ("allowInsecure=true", "сертификата TLS"),
                ("obfs-password=private", "obfs"), ("pinSHA256=private", "закрепления"),
                ("mport=443", "смены портов"), ("custom=private", "несовместимые")
            })
            {
                var result = XrayImport.Parse(url + "\n" + url.Replace("insecure=0", option));
                string message = result.Warnings.Single();
                Expect(result.Profiles.Count == 1 && result.RejectedNodes == 1 && message.Contains(kind));
                Expect(!message.Contains("private") && !message.Contains("example.org") && !message.Contains("pass"));
            }
        });
        if (args.Length < 2 || args[0] != "--cores")
            return;
        var kit = new CoreKit(args[1]);
        Check("Core -test Hysteria 2 fm QUIC BBR", () =>
            kit.ValidateAsync(Engine.Xray, XrayConfig.Build(XrayImport.Parse(bbr).Profiles.Single(), new(), new()),
                CancellationToken.None).GetAwaiter().GetResult());
        foreach (var driver in new[] { TunDriver.SingBox, TunDriver.Tun2Proxy })
            Check("Separate TUN with Hysteria 2 and a private SOCKS bridge " + driver, () =>
            {
                var p = XrayImport.Parse(masked).Profiles.Single();
                p.Driver = driver;
                var policy = new RoutingPolicy { Mode = TrafficMode.All };
                Reject(() => AlternateTun.Check(p, new() { AllowLan = true }, policy));
                Reject(() => AlternateTun.Check(p, new(), new() { Mode = TrafficMode.Only }));
                var config = XrayConfig.Build(p, new(), policy);
                var prepared = SessionBootstrap.PrepareAsync(config, Engine.Xray, (_, _) =>
                    Task.FromResult(new[] { System.Net.IPAddress.Parse("203.0.113.1") }), CancellationToken.None).GetAwaiter().GetResult();
                var tun = new AlternateTun(p, new(), policy, prepared, 25101);
                var inbound = JsonNode.Parse(tun.ProxyConfig)!["inbounds"]![0]!;
                Expect(inbound["listen"]!.ToString() == "127.0.0.1" &&
                    inbound["settings"]!["auth"]!.ToString() == "password" && inbound["port"]!.ToString() == "25101");
                kit.ValidateAsync(Engine.Xray, tun.ProxyConfig, CancellationToken.None).GetAwaiter().GetResult();
                string capture = tun.SingBoxConfig ?? tun.NativeArgs!;
                Expect(capture.Contains("203.0.113.1/32") && capture.Contains(tun.Socks.Password) &&
                    !capture.Contains("synthetic") && !capture.Contains("demo") && !capture.Contains("example.org"));
                if (driver == TunDriver.SingBox)
                {
                    using var verified = kit.OpenVerified(CoreKit.SingBox);
                    using var process = System.Diagnostics.Process.Start(kit.StartInfo(CoreKit.SingBox, "check", "-c", "stdin"))!;
                    process.StandardInput.Write(capture);
                    process.StandardInput.Close();
                    Expect(process.WaitForExit(10000) && process.ExitCode == 0);
                }
                else
                {
                    using var verified = kit.OpenVerified(CoreKit.Tun2Proxy);
                    Expect(capture.Contains("--dns direct") && capture.Contains("--setup"));
                }
            });
        Check("Core -test Hysteria 2 Salamander", () =>
            kit.ValidateAsync(Engine.Xray, XrayConfig.Build(XrayImport.Parse(masked).Profiles.Single(), new(), new()),
                CancellationToken.None).GetAwaiter().GetResult());
        foreach (var mode in new[] { AccessMode.Adapter, AccessMode.LocalProxy })
            Check("Core -test Hysteria 2 " + mode, () =>
            {
                var profile = XrayImport.Parse(url).Profiles.Single();
                profile.Access = mode;
                var config = XrayConfig.Build(profile, new(), new());
                var prepared = SessionBootstrap.PrepareAsync(config, Engine.Xray, (_, _) => Task.FromResult(new[]{
                System.Net.IPAddress.Parse("203.0.113.1")}), CancellationToken.None).GetAwaiter().GetResult();
                kit.ValidateAsync(Engine.Xray, prepared, CancellationToken.None).GetAwaiter().GetResult();
            });
    }
}
