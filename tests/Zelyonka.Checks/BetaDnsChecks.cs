using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    static void BetaDnsChecks()
    {
        Check("One global resolver overrides split DNS for TUN and proxy without rewriting profiles", () =>
        {
            var profile = XrayImport.Parse(Vless).Profiles.Single();
            profile.Dns = "8.8.8.8";
            profile.SplitDns = "example.org=9.9.9.9";
            var prefs = new Preferences { GlobalDns = "dns.adguard.com", UseIPv6 = false };
            foreach (var mode in Enum.GetValues<AccessMode>())
            {
                profile.Access = mode;
                var config = JsonNode.Parse(XrayConfig.Build(profile, prefs, new()))!;
                var resolver = config["dns"]!["servers"]!.AsArray().Single()!;
                Expect(resolver["address"]!.ToString() == "https://dns.adguard-dns.com/dns-query");
                var exit = config["outbounds"]!.AsArray().Single(x => x!["tag"]!.ToString() == "vpn")!;
                Expect(exit["targetStrategy"]!.ToString() == "ForceIPv4");
                Expect(config["routing"]!["rules"]!.AsArray().Any(x => x!["outboundTag"]?.ToString() == "dns-resolver"));
                Expect(profile.Dns == "8.8.8.8" && profile.DnsHttps == "" && profile.SplitDns == "example.org=9.9.9.9");
            }
            prefs.GlobalDns = "1.1.1.1";
            Expect(XrayConfig.Build(profile, prefs, new()).Contains("1.1.1.1"));
            prefs.GlobalDns = "";
            Expect(XrayConfig.Build(profile, prefs, new()).Contains("9.9.9.9"));
        });
        Check("Invalid resolver URLs fail before a session starts", () =>
        {
            foreach (var input in new[] { "https://u@dns.example.org/dns-query", "localhost", "http://dns.test", "https://dns.test/query?key=value", "::1" })
                Reject(() => DnsPlan.NormalizeGlobal(input, false));
        });
    }
}
