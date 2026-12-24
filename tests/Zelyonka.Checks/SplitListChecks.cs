using System.Net;
using System.Text.Json.Nodes;

static partial class Checks
{
    static void CheckSplitLists()
    {
        CheckDomainGroups();
        Check("Legacy domain lists migrate independently without changing profile overrides", () =>
        {
            var old = new ClientState { Rules = new() { DomainMode = SplitListMode.Only, Domains = ["Example.ORG"] } };
            var custom = XrayImport.Parse(Vless).Profiles.Single();
            custom.CustomRules = new RoutingPolicy
            {
                DomainMode = SplitListMode.Except, Domains = ["example.org"], ApplicationsFirst = true,
                OnFailure = FailPolicy.Strict
            };
            old.Add(custom);
            old.Add(XrayImport.Parse(Trojan).Profiles.Single());
            StateValidation.Check(old);
            Expect(old.DomainLists.Count == 2 && old.Rules.DomainListId != custom.CustomRules.DomainListId);
            var restored = old.Copy(old);
            StateValidation.Check(restored);
            Expect(restored.DomainLists.Count == 2 && restored.Rules.Domains.Single() == "example.org");
            Expect(restored.Profiles[0].CustomRules is { DomainMode: SplitListMode.Except, ApplicationsFirst: true, OnFailure: FailPolicy.Strict });
            Expect(restored.Profiles[1].CustomRules == null && restored.Policy(restored.Profiles[1]) == restored.Rules);
            var draft = restored.Copy(restored.Rules);
            var library = new DomainLibrary(restored);
            library.Save(draft, draft.DomainListId, "Работа", ["new.example.org"]);
            library.Publish(restored, null, draft);
            Expect(restored.Profiles[0].CustomRules!.Domains.Single() == "example.org");
            Expect(restored.Policy(restored.Profiles[1]).Domains.Single() == "new.example.org");
        });
        Check("Named domain list changes propagate only on save and keep a running session snapshot intact", () =>
        {
            var state = new ClientState();
            var first = XrayImport.Parse(Vless).Profiles.Single();
            var second = XrayImport.Parse(Trojan).Profiles.Single();
            state.Add(first);
            state.Add(second);
            var library = new DomainLibrary(state);
            var draft = new RoutingPolicy { DomainMode = SplitListMode.Only };
            library.Save(draft, null, "Работа", ["Example.org", "*.example.org"]);
            Expect(state.DomainLists.Count == 0 && state.Rules.Domains.Count == 0);
            library.Publish(state, null, draft);
            Guid id = state.DomainLists.Single().Id;
            Expect(id == state.Rules.DomainListId && state.Rules.Domains.Single() == "example.org");
            var local = new RoutingPolicy { DomainMode = SplitListMode.Except, OnFailure = FailPolicy.Strict };
            library = new DomainLibrary(state);
            library.Save(local, id, "Работа", state.Rules.Domains);
            library.Publish(state, first.Id, local);
            var session = state.Copy(state.Policy(first));
            var request = new Traffic(null, "old.example.org", null);
            Expect(session.Decide(request).Route == PathChoice.Direct);
            var edits = new DomainLibrary(state);
            var shared = state.Copy(state.Rules);
            edits.Save(shared, id, "Рабочие сервисы", ["new.example.net"]);
            Expect(edits.SharedChanges(null) == 1 && state.DomainLists.Single().Name == "Работа");
            Reject(() => edits.Remove(id, null, shared));
            edits.Publish(state, null, shared);
            Expect(state.DomainLists.Single().Name == "Рабочие сервисы");
            Expect(first.CustomRules is { DomainMode: SplitListMode.Except, OnFailure: FailPolicy.Strict });
            Expect(second.CustomRules == null && state.Policy(second).DomainMode == SplitListMode.Only);
            Expect(state.Policy(first).Decide(request).Route == PathChoice.Tunnel && session.Decide(request).Route == PathChoice.Direct);
            Expect(state.Policy(second).Decide(request).Route == PathChoice.Direct);
            StateValidation.Check(state);
            var copy = new DomainLibrary(state);
            var separate = state.Copy(first.CustomRules!);
            copy.Save(separate, null, "Отдельный", ["only.example.net"]);
            copy.Publish(state, first.Id, separate);
            Expect(state.DomainLists.Count == 2 && first.CustomRules!.DomainListId != id);
            var remove = new DomainLibrary(state);
            var original = state.Copy(state.Rules);
            remove.Remove(id, null, original);
            remove.Publish(state, null, original);
            Expect(state.Rules.DomainListId == null && state.Rules.DomainMode == SplitListMode.Off && state.Rules.Domains.Count == 0);
            Expect(state.DomainLists.Single().Name == "Отдельный" && first.CustomRules!.Domains.Single() == "only.example.net");
            StateValidation.Check(state);
        });
        Check("Invalid domains, duplicate names, broken links and overfull shared policies do not change saved lists", () =>
        {
            var state = new ClientState();
            var original = new RoutingPolicy { DomainMode = SplitListMode.Except };
            var edits = new DomainLibrary(state);
            Reject(() => edits.Save(original, null, "", ["domain.example.org"]));
            Reject(() => edits.Save(original, null, "Empty", []));
            Reject(() => edits.Save(original, null, "Invalid", ["https://bad.example.org/path"]));
            edits.Save(original, null, "Feeds", ["one.example.org"]);
            Reject(() => edits.Save(original, null, " FEEDS ", ["two.example.org"]));
            edits.Publish(state, null, original);
            var bound = state.Copy(original);
            bound.Items = Enumerable.Range(1, 1023).Select(i => new RouteRule
                { Kind = RuleKind.Domain, Value = $"host{i}.example.net" }).ToList();
            var profile = XrayImport.Parse(Vless).Profiles.Single();
            profile.CustomRules = bound;
            state.Add(profile);
            var changes = new DomainLibrary(state);
            var common = state.Copy(original);
            changes.Save(common, common.DomainListId, "Feeds", ["one.example.org", "two.example.org"]);
            Reject(() => changes.Publish(state, null, common));
            Expect(state.DomainLists.Single().Domains.Count == 1 && state.Rules.Domains.Count == 1 && bound.Domains.Count == 1);
            StateValidation.Check(state);
            var missing = state.Copy(state);
            missing.DomainLists.Clear();
            Reject(() => StateValidation.Check(missing));
            var different = state.Copy(state);
            different.Rules.Domains[0] = "other.example.org";
            Reject(() => StateValidation.Check(different));
        });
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
