using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

static partial class Checks
{
    static void CheckDomainGroups()
    {
        static ClientState Bound(DomainGroups groups)
        {
            var state = new ClientState();
            var library = new DomainLibrary(state);
            var draft = new RoutingPolicy();
            library.SaveGroups(draft, null, "Работа", groups);
            library.Publish(state, null, draft);
            StateValidation.Check(state);
            return state;
        }

        static Traffic Visit(string? domain) => new(null, domain, IPAddress.Parse("192.0.2.7"), "tcp", 443);

        Check("Specific domain groups precede parent routes in preview and Xray, even in All mode", () =>
        {
            var policy = Bound(new()
            {
                Direct = ["Example.ORG", "*.example.org"],
                Block = ["ads.example.org"],
                Proxy = ["api.ads.example.org"]
            }).Rules;
            var profile = XrayImport.Parse(Vless).Profiles.Single();
            profile.SniffRoutes = false;
            Expect(policy.Mode == TrafficMode.All && policy.HasLists && policy.Groups!.Count == 3);
            Expect(policy.Decide(Visit("example.org")).Route == PathChoice.Direct);
            Expect(policy.Decide(Visit("cdn.example.org")).Route == PathChoice.Direct);
            Expect(policy.Decide(Visit("track.ads.example.org")).Route == PathChoice.Block);
            Expect(policy.Decide(Visit("assets.api.ads.example.org")).Route == PathChoice.Tunnel);
            Expect(policy.Decide(Visit("notexample.org")).Route == PathChoice.Tunnel);
            Expect(RoutePreview.Evaluate(new(), policy, profile, Visit("ads.example.org"), PreviewStage.Connected).Route == PathChoice.Block);
            var config = JsonNode.Parse(XrayConfig.Build(profile, new(), policy))!;
            var rules = config["routing"]!["rules"]!.AsArray()
                .Where(r => r!["domain"]?[0]?.ToString().StartsWith("domain:", StringComparison.Ordinal) == true)
                .Select(r => (r!["domain"]![0]!.ToString(), r!["outboundTag"]!.ToString()));
            Expect(rules.SequenceEqual([("domain:api.ads.example.org", "vpn"), ("domain:ads.example.org", "block"), ("domain:example.org", "direct")]));
            Expect(config["inbounds"]![0]!["sniffing"]!["enabled"]!.GetValue<bool>());
            Expect(config["outbounds"]![0]!["tag"]!.ToString() == "block");
            policy.Items.Add(new() { Kind = RuleKind.Domain, Value = "api.ads.example.org", Action = PathChoice.Block });
            Expect(policy.Decide(Visit("api.ads.example.org")) is { Route: PathChoice.Block, Rule: 1 });
        });

        Check("Domain sets inherit the default, allow explicit fallback and keep selective WFP conservative", () =>
        {
            var policy = Bound(new() { Block = ["ads.example.org"], Direct = ["local.example.org"] }).Rules;
            var request = Visit("other.example.org");
            policy.Mode = TrafficMode.Only;
            Expect(policy.Decide(request).Route == PathChoice.Direct);
            var groups = policy.Groups!;
            groups.ProxyByDefault = true;
            Expect(policy.Decide(request).Route == PathChoice.Tunnel);
            policy.Mode = TrafficMode.All;
            groups.ProxyByDefault = false;
            Expect(policy.Decide(request).Route == PathChoice.Direct);
            Expect(policy.Decide(Visit(null)).Route == PathChoice.Block);
            Expect(!GuardRules.ProvenBypass(policy, false).Any());
            Expect(GuardRules.DuringRecovery(policy, Visit("local.example.org"), false).Route == PathChoice.Block);
            if (!OperatingSystem.IsWindows()) return;
            const string app = @"C:\Tools\Browser.exe";
            groups.ProxyByDefault = true;
            policy.ApplicationMode = SplitListMode.Only;
            policy.Applications = [app];
            var both = Visit("local.example.org") with { Application = app };
            Expect(policy.Decide(request).Route == PathChoice.Block); // Application identity is missing.
            Expect(policy.Decide(request with { Application = @"C:\Tools\Other.exe" }).Route == PathChoice.Direct);
            Expect(policy.Decide(both).Route == PathChoice.Direct);
            policy.ApplicationsFirst = true;
            Expect(policy.Decide(both).Route == PathChoice.Tunnel);
        });

        Check("Editing a legacy list keeps its previous route and default in the three-section editor", () =>
        {
            foreach (var mode in new[] { SplitListMode.Only, SplitListMode.Except })
            {
                var state = new ClientState { Rules = new() { DomainMode = mode, Domains = ["legacy.example.org"] } };
                StateValidation.Check(state);
                var library = new DomainLibrary(state);
                var draft = state.Copy(state.Rules);
                var saved = library.Lists.Single();
                var groups = library.ForEdit(saved, draft);
                var match = Visit("cdn.legacy.example.org");
                var expected = state.Rules.Decide(match).Route;
                var fallback = state.Rules.Default;
                library.SaveGroups(draft, saved.Id, saved.Name, groups);
                library.Publish(state, null, draft);
                StateValidation.Check(state);
                Expect(state.Rules.Groups!.Count == 1 && state.Rules.DomainListId == saved.Id);
                Expect(state.Rules.Decide(match).Route == expected && state.Rules.Default == fallback);
            }
        });

        Check("Domain sets reject normalized conflicts, invalid values and aggregate overflow atomically", () =>
        {
            var library = new DomainLibrary(new());
            var draft = new RoutingPolicy();
            Reject(() => library.SaveGroups(draft, null, "A", new() { Direct = ["*.Example.ORG."], Proxy = ["example.org"] }));
            Reject(() => library.SaveGroups(draft, null, "B", new() { Block = ["пример.рф"], Direct = ["xn--e1afmkfd.xn--p1ai"] }));
            Reject(() => library.SaveGroups(draft, null, "C", new() { Proxy = ["127.0.0.1"] }));
            var full = new DomainGroups
            {
                Direct = ["a.example.org"], Block = ["b.example.org"],
                Proxy = Enumerable.Range(1, 1022).Select(i => $"p{i}.example.org").ToList()
            };
            draft.Items.Add(new() { Kind = RuleKind.Domain, Value = "other.example.org" });
            Reject(() => library.SaveGroups(draft, null, "D", full));
            Expect(library.Lists.Count == 0 && draft.DomainListId == null && draft.Groups == null);
            draft.Items.Clear();
            library.SaveGroups(draft, null, "D", full);
            Expect(draft.Groups!.Count == 1024);
            var extra = new PolicyProposal { Items = [
                new() { Kind = RuleKind.DomainTree, Value = "overflow.example.net", Action = PathChoice.Block }
            ] };
            var edit = PolicyEdit.Analyze(draft, extra, true);
            Reject(() => edit.Apply(new ClientState(), new Profile { CustomRules = draft }));
            Expect(draft.Items.Count == 0);
        });

        Check("Converting a shared legacy list preserves opposite modes in other profiles", () =>
        {
            var state = new ClientState();
            var legacy = new DomainLibrary(state);
            var rules = new RoutingPolicy { DomainMode = SplitListMode.Except };
            legacy.Save(rules, null, "Общий", ["example.org"]);
            legacy.Publish(state, null, rules);
            var profile = XrayImport.Parse(Vless).Profiles.Single();
            profile.CustomRules = state.Copy(state.Rules);
            profile.CustomRules.DomainMode = SplitListMode.Only;
            state.Add(profile);
            StateValidation.Check(state);
            var library = new DomainLibrary(state);
            var saved = library.Lists.Single();
            var groups = library.ForEdit(saved, state.Rules);
            Expect(groups is { Direct: ["example.org"], ProxyByDefault: true });
            Expect(library.ForEdit(saved, profile.CustomRules) is { Proxy: ["example.org"], ProxyByDefault: false });
            var draft = state.Copy(state.Rules);
            groups.Block.Add("ads.example.org");
            library.SaveGroups(draft, saved.Id, saved.Name, groups);
            Reject(() => library.Publish(state, null, draft));
            Expect(state.Rules.Groups == null && state.DomainLists.Single().Groups == null);
            var copy = new DomainLibrary(state);
            copy.SaveGroups(draft, null, copy.SuggestName(saved.Name), groups);
            copy.Publish(state, null, draft);
            StateValidation.Check(state);
            Expect(state.DomainLists.Count == 2 && state.Rules.DomainListId != saved.Id);
            Expect(state.Rules.Decide(Visit("ads.example.org")).Route == PathChoice.Block);
            Expect(state.Policy(profile).Decide(Visit("ads.example.org")).Route == PathChoice.Tunnel);
            Expect(state.Rules.Default == PathChoice.Tunnel && state.Policy(profile).Default == PathChoice.Direct);
        });

        Check("Shared domain groups update together while serialized sessions and detached profiles stay isolated", () =>
        {
            var state = Bound(new() { Direct = ["a.example.org"], Proxy = ["b.example.org"], Block = ["c.example.org"] });
            var id = state.DomainLists.Single().Id;
            var profile = XrayImport.Parse(Vless).Profiles.Single();
            state.Add(profile);
            var bind = new DomainLibrary(state);
            var custom = new RoutingPolicy { OnFailure = FailPolicy.Strict };
            bind.Select(custom, id);
            bind.Publish(state, profile.Id, custom);
            var session = JsonSerializer.Deserialize<RoutingPolicy>(JsonSerializer.Serialize(state.Policy(profile)))!;
            var restored = JsonSerializer.Deserialize<ClientState>(JsonSerializer.Serialize(state))!;
            StateValidation.Check(restored);
            restored.Profiles.Single().CustomRules!.Groups!.Block.Clear();
            Expect(state.Policy(profile).Groups!.Block.Count == 1 && restored.DomainLists.Single().Groups!.Block.Count == 1);
            Reject(() => StateValidation.Check(restored));
            var change = new DomainLibrary(state);
            var shared = state.Copy(state.Rules);
            change.SaveGroups(shared, id, "Обновлённый", new() { Block = ["a.example.org"], ProxyByDefault = false });
            Expect(change.SharedChanges(null) == 1 && state.Rules.Groups!.Count == 3);
            Reject(() => change.Remove(id, null, shared));
            change.Publish(state, null, shared);
            Expect(state.Policy(profile).Decide(Visit("a.example.org")).Route == PathChoice.Block);
            Expect(state.Policy(profile).OnFailure == FailPolicy.Strict && state.Policy(profile).Default == PathChoice.Direct);
            Expect(session.Decide(Visit("a.example.org")).Route == PathChoice.Direct);
            var unbind = new DomainLibrary(state);
            var separate = state.Copy(profile.CustomRules!);
            DomainLibrary.Detach(separate);
            unbind.Publish(state, profile.Id, separate);
            Expect(state.Policy(profile).Groups == null && !state.Policy(profile).HasLists && state.Rules.Groups!.Count == 1);
            StateValidation.Check(state);
        });

        Check("Personal Direct, Block and Proxy groups override conflicting subscription domains without discarding unrelated routes", () =>
        {
            var state = Bound(new() { Direct = ["a.example.org"], Proxy = ["b.example.org"], Block = ["c.example.org"] });
            var source = new Subscription { Name = "Feed", Url = "https://feed.example.org/sub" };
            var input = XrayImport.Parse(Vless);
            var offer = new PolicyProposal { Items = [
                new() { Kind = RuleKind.DomainTree, Value = "a.example.org", Action = PathChoice.Tunnel },
                new() { Kind = RuleKind.DomainTree, Value = "b.example.org", Action = PathChoice.Direct },
                new() { Kind = RuleKind.DomainTree, Value = "test.c.example.org", Action = PathChoice.Direct },
                new() { Kind = RuleKind.DomainTree, Value = "c.example.org", Action = PathChoice.Block },
                new() { Kind = RuleKind.DomainTree, Value = "d.example.org", Action = PathChoice.Block }
            ] };
            var edit = PolicyEdit.Analyze(state.Rules, offer, true);
            Expect(edit.Conflicts == 3 && edit.Duplicates == 1 && edit.NewRules.Single().Value == "d.example.org");
            input.Proposals.Add(offer);
            Subscriptions.Merge(state, source, input);
            Subscriptions.Review(state, source, offer, false, true, true);
            var snapshot = state.Policy(state.Profiles.Single());
            Expect(snapshot.SubscriptionRuleCount == 1 && state.Rules.Items.Count == 0);
            Expect(snapshot.Decide(Visit("test.c.example.org")).Route == PathChoice.Block);
            Expect(snapshot.Decide(Visit("d.example.org")).Route == PathChoice.Block);
            Expect(state.Rules.Decide(Visit("d.example.org")).Route == PathChoice.Tunnel);
        });
    }
}
