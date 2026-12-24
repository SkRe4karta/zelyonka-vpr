using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Zelyonka.Core;

static partial class Checks
{
    const string Id = "12345678-9abc-4def-b123-123456789abc";
    const string Vless = $"vless://{Id}@vpn.example.org:443?security=tls&type=ws&path=%2Fservice&host=front.example.org#Riga%201";
    const string Trojan = "trojan://synthetic%40value@vpn.example.org:443?security=tls&type=grpc&serviceName=example#Helsinki";
    const string Node = """{"protocol":"vless","tag":"tunnel","settings":{"vnext":[{"address":"test.example","port":443,"users":[{"id":"12345678-9abc-4def-b123-123456789abc","encryption":"none"}]}]},"streamSettings":{"security":"tls","network":"ws","wsSettings":{"headers":{"Host":"test.example"}}}}""";
    static string SubscriptionJson => """{"remarks":"JSON node","inbounds":[{"port":1234}],"outbounds":[""" + Node +
        """,{"tag":"bypass","protocol":"freedom"}],"dns":{"servers":["1.1.1.1","127.0.0.1"]},"routing":{"rules":[{"domain":["domain:example.org"],"outboundTag":"bypass"}]}}""";
    static string Base64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
    static string NewKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    static string WireText(bool awg = false) => $"""
        [Interface]
        PrivateKey = {NewKey()}
        Address = 10.77.0.2/32, fd00:1::2/128
        DNS = 1.1.1.1
        MTU = 1380
        {(awg ? "Jc=4\nJmin=35\nJmax=80\nS1=30\nS2=35\nS3=16\nS4=16\nH1=100-199\nH2=200-299\nH3=300-399\nH4=400-499\nRandomTrailers=on\nHeaderProtectionKey=" + NewKey() : "")}
        [Peer]
        PublicKey = {NewKey()}
        PresharedKey = {NewKey()}
        AllowedIPs = 0.0.0.0/0
        AllowedIPs = ::/0
        Endpoint = 203.0.113.1:51820
        PersistentKeepalive = {(awg ? "15-25" : "25")}
        """;

    static int ok, failed;
    static void Check(string name, Action test)
    {
        try
        {
            test();
            ok++;
            Console.WriteLine($"PASS  {name}");
        }
        catch (Exception e) { failed++; Console.Error.WriteLine($"FAIL  {name}  {e.GetType().Name} {(e is ClientException ? e.Message : "")} {e.StackTrace?.Split('\n').FirstOrDefault()}"); }
    }
    static void Expect(bool value, [System.Runtime.CompilerServices.CallerArgumentExpression(nameof(value))] string? expression = null)
    {
        if (!value)
            throw new ClientException("Assertion failed: " + expression);
    }
    static void Reject(Action action)
    {
        try
        {
            action();
        }
        catch (ClientException) { return; }
        throw new InvalidOperationException();
    }
    public static int Main(string[] args)
    {
        if (args is ["--transport-matrix", ..])
        {
            if (args.Length != 3)
            {
                Console.Error.WriteLine("Usage: --transport-matrix <cores> <zv-loopback.exe>");
                return 2;
            }
            try { CheckTransportMatrix(new CoreKit(args[1]), args[2]); }
            catch (Exception e)
            {
                Console.Error.WriteLine($"FAIL  Transport fixture setup  {e.GetType().Name} {(e is ClientException ? e.Message : "")}");
                return 1;
            }
            Console.WriteLine($"{ok} passed, {failed} failed");
            return failed == 0 ? 0 : 1;
        }
        if (args is ["--hy2-loopback", string kit])
        {
            foreach (bool masked in new[] { false, true })
                Check("Hysteria 2 Xray to sing-box on loopback " + (masked ? "Salamander" : "TLS"),
                    () => Hy2Loopback(new CoreKit(kit), masked).GetAwaiter().GetResult());
            return failed == 0 ? 0 : 1;
        }
        if (args is ["--ssh", string cores, string server])
        {
            CheckSsh(new CoreKit(cores), server);
            Console.WriteLine($"{ok} passed, {failed} failed");
            return failed == 0 ? 0 : 1;
        }
        if (args is ["--pairs", string dir, string helper])
        {
            CheckWirePair(new CoreKit(dir), helper);
            Console.WriteLine($"{ok} passed, {failed} failed");
            return failed == 0 ? 0 : 1;
        }
        Imports();
        CheckSplitLists();
        CheckReleases();
        WfpChecks();
        CheckForeignFormats(args);
        CheckHysteria(args);
        CheckXhttp();
        CheckHttp();
        CheckRefresh();
        CheckState();
        Wire();
        CheckAwg20();
        Routing();
        CheckRoutePreview();
        More(args);
        if (args.Length == 4 && args[0] == "--cores")
            CheckWirePair(new CoreKit(args[1]), args[3]);
        Console.WriteLine($"{ok} passed, {failed} failed");
        return failed == 0 ? 0 : 1;
    }
    static partial void More(string[] args);
    static void Imports()
    {
        Check("IDN, canonical IPv4, bracketed IPv6", () =>
        {
            Expect(Validate.Host("Пример.РФ.") == "xn--e1afmkfd.xn--p1ai");
            Expect(Validate.ParseEndpoint("[2001:db8::1]:65535") == ("2001:db8::1", 65535));
            foreach (string host in new[] { "127.1", "01.02.03.04", "x/y", "h:443", "example.org\nattack", "a; echo", "fe80::a%2" })
                Reject(() => Validate.Host(host));
        });
        Check("VLESS, Trojan and deduplication", () =>
        {
            var results = XrayImport.Parse(Vless + "\n" + Trojan + "\n" + Vless);
            Expect(results.Profiles.Count == 2 && results.Profiles[0].Name == "Riga 1" &&
                results.Profiles[1].Protocol == "trojan" && results.Profiles[0].Payload.Contains("/service"));
        });
        Check("Base64, VMess, SIP002 and SIP008", () =>
        {
            var vmess = "vmess://" + Base64("""{"ps":"Demo","id":"12345678-9abc-4def-b123-123456789abc","add":"example.org","port":"443","net":"tcp","tls":"tls","aid":0}""");
            var ss = "ss://" + Base64("aes-256-gcm:example") + "@node.example:3000";
            Expect(XrayImport.Parse(Base64(vmess + "\n" + ss)).Profiles.Count == 2);
            Expect(XrayImport.Parse("""{"servers":[{"server":"example.org","server_port":444,"password":"demo","method":"aes-256-gcm"}]}""").Profiles.Single().Protocol == "shadowsocks");
        });
        Check("Xray DNS objects and DoH require review and keep scoped rules isolated", () =>
        {
            ImportResult With(string dns) => XrayImport.Parse("{\"outbounds\":[" + Node + "],\"dns\":{\"servers\":[" + dns + "]}}");
            var offers = With("""{"address":"9.9.9.9","port":53},{"address":"8.8.8.8","domains":["example.org"]}""");
            Expect(offers.Proposals.Single().Dns.SequenceEqual(["9.9.9.9"]) && offers.Proposals.Single().Unsupported == 1);
            var doh = With("\"https://dns.example.org/dns-query\"");
            var target = doh.Profiles.Single();
            var state = new ClientState();
            PolicyReview.Apply(state, [target], doh.Proposals.Single(), false, false, false);
            Expect(target.DnsHttps == "");
            PolicyReview.Apply(state, [target], doh.Proposals.Single(), true, false, false);
            Expect(target.DnsHttps == "https://dns.example.org/dns-query");
            Expect(With("\"https://127.0.0.1/dns-query\"").Proposals.Single().DnsHttps == null);
        });
        Check("Provider JSON is rebuilt, suggestions isolated", () =>
        {
            var input = XrayImport.Parse("[" + SubscriptionJson + "]");
            Expect(!input.Profiles.Single().Payload.Contains("inbounds") && input.Profiles[0].CustomRules == null);
            Expect(input.Proposals[0].Dns.SequenceEqual(["1.1.1.1"]) && input.Proposals[0].Items.Single().Action == PathChoice.Direct);
        });
        Check("Reject unprotected transport, untrusted TLS and malformed input", () =>
        {
            Reject(() => XrayImport.Parse(Vless.Replace("tls", "none")));
            Reject(() => XrayImport.Parse(Vless.Replace("#", "&allowInsecure=true#")));
            Reject(() => XrayImport.Parse(Node.Replace("\"tls\"", "\"tls\",\"tlsSettings\":{\"allowInsecure\":true}")));
            Reject(() => XrayImport.Parse(Node.Replace("\"protocol\"", "\"protocol\":\"freedom\",\"protocol\"")));
            Reject(() => XrayImport.Parse("<html>sign in</html>"));
            Reject(() => XrayImport.Parse(new string('a', XrayImport.Limit + 1)));
        });
        Check("HTTPS source restrictions, mapped IPv6, metadata limits", () =>
        {
            foreach (var bad in new[] { "http://example.org", "https://u:p@host.example", "https://[::ffff:127.0.0.1]/", "https://127.1", "https://10.0.0.22", "https://169.254.169.254", "https://[fd23::1]", "file:///c:/a" })
                Reject(() => Subscriptions.CheckUrl(bad));
            Expect(Subscriptions.CheckUrl("https://provider.example/path?a=b").Host == "provider.example");
            var source = new Subscription();
            Subscriptions.ParseInfo(source, "upload=1; download=9; total=100; expire=1680000000");
            Expect(source.UsedBytes == 10 && source.TotalBytes == 100 && source.Expires != null);
            Subscriptions.ParseInfo(source, "upload=1; download=" + long.MaxValue);
            Expect(source.UsedBytes == null);
        });
        Check("Merge preserves edits, review once, archive stale nodes", () =>
        {
            var state = new ClientState();
            var sub = new Subscription();
            var first = XrayImport.Parse(SubscriptionJson);
            Expect(Subscriptions.Merge(state, sub, first).Added == 1);
            var profile = state.Profiles.Single();
            profile.Alias = "Local";
            profile.Favorite = true;
            Expect(sub.PendingPolicy != null && profile.Dns == "");
            Subscriptions.Review(state, sub, first.Proposals.Single(), true, true, true);
            Expect(state.EffectiveProfile(profile).Dns == "1.1.1.1" && state.Policy(profile).Effective().Count() == 1 && state.Rules.Items.Count == 0);
            Subscriptions.Merge(state, sub, XrayImport.Parse(SubscriptionJson.Replace("12345678", "12345679")));
            Expect(sub.PendingPolicy == null && state.Profiles.Single().Alias == "Local" && profile.Favorite);
            Expect(Subscriptions.Merge(state, sub, XrayImport.Parse(Trojan)).Archived == 1);
            Expect(state.Pick(0)?.Protocol == "trojan");
            Reject(() => Subscriptions.Merge(state, sub, new ImportResult()));
            Expect(state.Pick(0)?.Protocol == "trojan");
        });
    }
    static void Wire()
    {
        Check("WireGuard and AmneziaWG roundtrip", () =>
        {
            foreach (bool awg in new[] { false, true })
            {
                var cfg = WireConfig.Parse(WireText(awg));
                Expect(cfg.Amnezia == awg && cfg.Allowed.Count() == 2 && WireConfig.Parse(cfg.Write()).Write() == cfg.Write());
                Expect(!cfg.ToString().Contains(cfg.Interface["PrivateKey"]));
                if (awg)
                    Expect(cfg.AmneziaOptions().Contains("random_trailers=true") && cfg.AmneziaOptions().Any(x => x.StartsWith("header_protection_key=")));
            }
        });
        Check("Disallow hooks, overlaps, injection and unsafe key sizes", () =>
        {
            Reject(() => WireConfig.Parse(WireText().Replace("[Peer]", "PostUp = start example\n[Peer]")));
            Reject(() => WireConfig.Parse(WireText().Replace(":51820", ":51820;echo")));
            Reject(() => WireConfig.Parse(WireText(true).Replace("200-299", "199-299")));
            Reject(() => WireConfig.Parse(WireText().Replace("PrivateKey = ", "PrivateKey = extra")));
            Reject(() => WireConfig.Parse(WireText().Replace("0.0.0.0/0", "0.0.0.0/33")));
        });
        Check("Zip entries parsed in memory", () =>
        {
            using var stream = new MemoryStream();
            using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true))
            {
                using var writer = new StreamWriter(zip.CreateEntry("../../test.conf").Open());
                writer.Write(WireText());
            }
            stream.Position = 0;
            Expect(WireConfig.ReadArchive(stream).Single().Title == "test");
        });
        Check("Changing a VPS address retains peers and requires SSH identity", () =>
        {
            var state = new ClientState();
            var server = new Server { Address = "203.0.113.1", Fingerprint = "SHA256:syntheticfingerprint" };
            state.Servers.Add(server);
            var p = WireConfig.Parse(WireText()).CreateProfile("WG");
            p.UseServerAddress = true;
            p.ServerId = server.Id;
            state.Add(p);
            string before = p.Payload;
            var edit = state.Copy(server);
            edit.Address = "2001:db8::2";
            edit.Fingerprint = "different";
            Reject(() => WireConfig.Rebind(state, server, edit));
            Expect(p.Payload == before);
            edit.Fingerprint = server.Fingerprint;
            WireConfig.Rebind(state, server, edit);
            Expect(p.Payload == before.Replace("203.0.113.1", "[2001:db8::2]"));
        });
    }
    static void Routing()
    {
        Check("IPv4 and IPv6 subnet masks", () =>
        {
            Expect(Networks.Parse("192.168.10.135/26").ToString() == "192.168.10.128/26");
            Expect(Networks.Parse("2001:db8:0:1::100/63").ToString() == "2001:db8::/63");
            Expect(!Networks.IsPublic(IPAddress.Parse("::ffff:10.1.2.3")));
        });
        Check("Domain boundaries, first match, port, selective fallback", () =>
        {
            var deny = new RouteRule { Kind = RuleKind.Domain, Value = "admin.example.org", Action = PathChoice.Block };
            var allow = new RouteRule { Kind = RuleKind.DomainTree, Value = "*.example.org", Action = PathChoice.Direct, PortRange = "80-443", Transport = "tcp" };
            deny.Normalize();
            allow.Normalize();
            var policy = new RoutingPolicy { Mode = TrafficMode.Except, Items = [deny, allow] };
            var t = new Traffic(null, "sub.example.org", null, "tcp", 443);
            Expect(policy.Decide(t, true).Route == PathChoice.Direct);
            Expect(policy.Decide(t with
            {
                Domain = "badexample.org"
            }).Route == PathChoice.Tunnel);
            Expect(policy.Decide(t with
            {
                Domain = "admin.example.org"
            }).Route == PathChoice.Block);
            Expect(policy.Decide(t with
            {
                Domain = null
            }, true).Route == PathChoice.Block);
            Expect(policy.Decide(t with
            {
                Transport = "udp"
            }, true).Route == PathChoice.Block);
            policy.Items.Reverse();
            Expect(policy.Decide(t with
            {
                Domain = "admin.example.org"
            }).Route == PathChoice.Direct);
            policy.OnFailure = FailPolicy.Strict;
            Expect(policy.Decide(t, true).Route == PathChoice.Block);
            policy.Mode = TrafficMode.All;
            Expect(policy.Decide(t).Route == PathChoice.Tunnel);
        });
        Check("CIDR shadowing and AllowedIPs fail closed", () =>
        {
            var large = new RouteRule { Kind = RuleKind.Network, Value = "10.0.0.0/8" };
            var narrow = new RouteRule { Kind = RuleKind.Network, Value = "10.9.9.9/32", Action = PathChoice.Direct };
            Expect(large.Covers(narrow) && !narrow.Covers(large));
            var policy = new RoutingPolicy { Mode = TrafficMode.Only, Items = [large, narrow] };
            var t = new Traffic(null, null, IPAddress.Parse("10.9.9.9"));
            Expect(policy.Decide(t).Route == PathChoice.Tunnel);
            Expect(policy.Decide(t, allowed: [Networks.Parse("10.5.0.0/24")]).Route == PathChoice.Block);
            Expect(policy.Decide(t with
            {
                Ip = null
            }).Route == PathChoice.Block);
        });
    }
}
