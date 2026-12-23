using System.Net;
using System.Text.Json.Nodes;

static partial class Checks
{
    static void CheckSplitLists()
    {
        Check("Domain list UTF-8 roundtrip, comments, normalization and corrupt files", () =>
        {
            using var file = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("\uFEFF# comment\ndomain:Example.ORG\r\nexample.org\ncdn.example.net # static"));
            var domains = DomainListFile.Read(file);
            Expect(domains.SequenceEqual(new[] { "example.org", "cdn.example.net" }));
            Expect(DomainListFile.Read(new MemoryStream(DomainListFile.Export(domains))).SequenceEqual(domains));
            Reject(() => DomainListFile.Read(new MemoryStream([0xff, 0xfe])));
            Reject(() => DomainListFile.Read(new MemoryStream(new byte[1024 * 1024 + 1])));
            Reject(() => DomainListFile.Read(new MemoryStream("https://bad.example/path"u8.ToArray())));
        });
        const string app = @"C:\Program Files\Example\Browser.exe";
        const string other = @"C:\Tools\Other.exe";
        const string host = "a.example.org";
        var both = new Traffic(app, host, IPAddress.Parse("1.1.1.1"), "tcp", 443);
        var appOnly = both with { Domain = "example.net" };
        var domainOnly = both with { Application = other };
        var neither = appOnly with { Application = other };
        static RoutingPolicy Sample() => new()
        {
            Applications = [app], Domains = ["example.org"],
            ApplicationMode = SplitListMode.Only, DomainMode = SplitListMode.Except
        };
        Check("Application VPN and domain bypass follow priority in preview and Xray", () =>
        {
            var policy = Sample();
            var p = XrayImport.Parse(Vless).Profiles.Single();
            foreach (bool appsFirst in new[] { false, true })
            {
                policy.ApplicationsFirst = appsFirst;
                Expect(RoutePreview.Evaluate(new(), policy, p, both, PreviewStage.Connected).Route ==
                    (appsFirst ? PathChoice.Tunnel : PathChoice.Direct));
                Expect(policy.Decide(appOnly).Route == PathChoice.Tunnel);
                Expect(policy.Decide(domainOnly).Route == PathChoice.Direct);
                Expect(policy.Decide(neither).Route == PathChoice.Direct);
                var config = JsonNode.Parse(XrayConfig.Build(p, new(), policy))!;
                var rules = config["routing"]!["rules"]!.AsArray();
                var first = rules.First(r => r!["process"] != null || r!["domain"] != null)!;
                Expect(first["outboundTag"]!.ToString() == (appsFirst ? "vpn" : "direct"));
                Expect(first[appsFirst ? "process" : "domain"]![0]!.ToString() ==
                    (appsFirst ? app.Replace('\\', '/') : "domain:example.org"));
                Expect(config["inbounds"]![0]!["sniffing"]!["enabled"]!.GetValue<bool>());
            }
        });
        Check("Split lists preserve advanced rule order, old profiles and independent defaults", () =>
        {
            var policy = Sample();
            policy.DomainMode = SplitListMode.Only;
            Expect(policy.Decide(appOnly).Route == PathChoice.Tunnel && policy.Decide(domainOnly).Route == PathChoice.Tunnel);
            Expect(policy.Decide(neither).Route == PathChoice.Direct);
            policy.DomainMode = SplitListMode.Except;
            policy.ApplicationMode = SplitListMode.Except;
            Expect(policy.Decide(appOnly).Route == PathChoice.Direct && policy.Decide(domainOnly).Route == PathChoice.Direct);
            Expect(policy.Decide(neither).Route == PathChoice.Tunnel);
            policy.Items.Add(new() { Kind = RuleKind.Domain, Value = host, Action = PathChoice.Block });
            Expect(policy.Decide(both) is { Route: PathChoice.Block, Rule: 1 });
            policy.ApplicationMode = policy.DomainMode = SplitListMode.Off;
            Expect(policy.Effective().Count() == 1 && policy.Decide(appOnly).Route == PathChoice.Tunnel);
            policy.Mode = TrafficMode.Only;
            Expect(policy.Decide(appOnly).Route == PathChoice.Direct);
        });
        Check("Selective WFP cannot bypass unknown protected host for excluded executable", () =>
        {
            var policy = Sample();
            policy.ApplicationMode = SplitListMode.Except;
            policy.DomainMode = SplitListMode.Only;
            Expect(policy.Decide(both with { Domain = null }).Route == PathChoice.Block);
            Expect(!GuardRules.ProvenBypass(policy, false).Any());
            Expect(GuardRules.DuringRecovery(policy, both, false).Route == PathChoice.Block);
            policy.ApplicationsFirst = true;
            Expect(policy.Decide(both).Route == PathChoice.Direct);
            Expect(GuardRules.DuringRecovery(policy, both, false).Route == PathChoice.Direct);
        });
        Check("Split list persistence rejects malformed, empty active and oversized entries", () =>
        {
            var state = new ClientState { Rules = Sample() };
            state.Rules.Domains.Add("*.EXAMPLE.org");
            state.Rules.Applications.Add(app.ToLowerInvariant());
            StateValidation.Check(state);
            var copy = state.Copy(state.Rules);
            Expect(copy.HasLists && copy.Effective().Count() == 2 && copy.Decide(both).Route == PathChoice.Direct);
            state.Rules.Domains.Clear();
            Reject(() => StateValidation.Check(state));
            state.Rules.Domains = ["127.0.0.1"];
            Reject(() => StateValidation.Check(state));
            state.Rules.Domains = ["example.org"];
            state.Rules.Applications = ["bare.exe"];
            Reject(() => StateValidation.Check(state));
            state.Rules.Applications = [app];
            state.Rules.Domains = Enumerable.Range(1, 1024).Select(n => $"site{n}.example.org").ToList();
            Reject(() => StateValidation.Check(state));
            state.Rules.Domains = ["example.org"];
            state.Rules.DomainMode = (SplitListMode)42;
            Reject(() => StateValidation.Check(state));
        });
    }
}
