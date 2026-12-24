using Zelyonka.Core;

static partial class Checks
{
    static void SubscriptionChecks()
    {
        FeedRoutingChecks();
        Check("Subscription credential rotation cannot steal an unchanged neighbour's policy", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            var other = Vless.Replace("12345678", "12345679");
            var rotated = Vless.Replace("12345678", "12345670");
            Subscriptions.Merge(state, source, XrayImport.Parse(Vless + "\n" + other));
            var one = state.Profiles[0];
            var two = state.Profiles[1];
            one.Alias = "Laptop";
            two.CustomRules = new RoutingPolicy { Mode = TrafficMode.Only };
            var stats = Subscriptions.Merge(state, source, XrayImport.Parse(rotated + "\n" + Vless));
            Expect(stats is { Added: 0, Updated: 1, Archived: 0 } && one.Payload.Contains("12345678") && one.Alias == "Laptop");
            Expect(two.Payload.Contains("12345670") && two.CustomRules?.Mode == TrafficMode.Only);
        });
        Check("A unique address change preserves the profile and a manual archive remains hidden", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            Subscriptions.Merge(state, source, XrayImport.Parse(Vless));
            var original = state.Profiles[0];
            original.Alias = "Work";
            var moved = Vless.Replace("vpn.example.org", "vpn2.example.org");
            Subscriptions.Merge(state, source, XrayImport.Parse(moved));
            Expect(state.Profiles.Count == 1 && state.Pick(0)?.Id == original.Id && original.Host == "vpn2.example.org" && original.Title == "Work");
            original.ArchivedByUser = original.Archived = true;
            Subscriptions.Merge(state, source, XrayImport.Parse(moved));
            Expect(state.Pick(0) == null && original.Archived && !state.Selected.ContainsKey(0));
        });
        Check("Ambiguous node rotations do not transfer local overrides", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            string Entry(int i) => Vless.Replace("12345678", "1234567" + i);
            Subscriptions.Merge(state, source, XrayImport.Parse(Entry(0) + "\n" + Entry(1)));
            state.Profiles[0].Alias = "Legacy";
            var stats = Subscriptions.Merge(state, source, XrayImport.Parse(Entry(2) + "\n" + Entry(3)));
            Expect(stats is { Added: 2, Archived: 2 } && state.Profiles.Where(p => !p.Archived).All(p => p.Alias.Length == 0));
        });
        Check("A provider label repeated on just one side cannot transfer local overrides", () =>
        {
            string Entry(int i) => Vless.Replace("12345678", "1234567" + i);
            string group = string.Join('\n', Entry(1), Entry(2), Entry(3));
            foreach (bool expanding in new[] { true, false })
            {
                var state = new ClientState();
                var source = new Subscription();
                Subscriptions.Merge(state, source, XrayImport.Parse(expanding ? Entry(0) : group));
                foreach (var old in state.Profiles) old.Alias = "Legacy";
                var stats = Subscriptions.Merge(state, source, XrayImport.Parse(expanding ? group : Entry(0)));
                Expect(stats.Updated == 0 && stats.Added == (expanding ? 3 : 1) && stats.Archived == (expanding ? 1 : 3));
                Expect(state.Profiles.All(p => p.Archived == (p.Alias == "Legacy")));
            }
        });
        Check("Mixed line endings preserve comments, routing links, warning positions and the node limit", () =>
        {
            var input = XrayImport.Parse($"# note\r    {Vless} \n\n #routing: happ://routing/off \r\nbad://node\r\t{Trojan}");
            Expect(input.Profiles.Count == 2 && input.Proposals.Single().Disable && input.RejectedNodes == 1);
            Expect(input.Warnings.Single().StartsWith("Узел 2.", StringComparison.Ordinal));
            Reject(() => XrayImport.Parse(string.Join('\r', Enumerable.Repeat(Trojan, 2049))));
        });
        Check("Repeated Xray policies mixed with Happ keep the first eight distinct proposals in order", () =>
        {
            string Config(int i) => SubscriptionJson.Replace("domain:example.org", $"domain:d{i}.example.org");
            string feed = string.Join(',', Enumerable.Range(1, 10).SelectMany(i => new[] { Config(i), Config(i) }));
            var parsed = XrayImport.Parse($"[{Config(0)},\"happ://routing/off\",{Config(0)},{feed}]");
            Expect(parsed.Profiles.Count == 1 && parsed.Proposals.Count == 8 && parsed.Proposals[1].Disable);
            Expect(parsed.Proposals.Where(p => !p.Disable).Select(p => p.Items.Single().Value)
                .SequenceEqual(Enumerable.Range(0, 7).Select(i => $"d{i}.example.org")));
        });
        Check("Skipped nodes preserve older entries independently of visible warnings", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            Subscriptions.Merge(state, source, XrayImport.Parse(Vless));
            var partial = XrayImport.Parse(Trojan + "\n" + Vless.Replace("tls", "none"));
            Expect(partial.RejectedNodes > 0);
            partial.Warnings.Clear();
            var result = Subscriptions.Merge(state, source, partial);
            Expect(result.Archived == 0 && state.Profiles.Count == 2);
        });
        Check("2048 reordered nodes keep their original profile IDs", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            string[] nodes = Enumerable.Range(1, 2048).Select(i => Vless.Replace("vpn.example.org", $"n{i}.example.org")).ToArray();
            Subscriptions.Merge(state, source, XrayImport.Parse(string.Join("\n", nodes)));
            var keys = state.Profiles.ToDictionary(x => x.Host, x => x.Id);
            var stats = Subscriptions.Merge(state, source, XrayImport.Parse(string.Join("\n", nodes.Reverse())));
            Expect(keys.Count == 2048 && stats is { Added: 0, Archived: 0, Updated: 0 } && state.Profiles.All(x => x.Id == keys[x.Host]));
        });
        Check("Subscription preview cannot change routes or DNS", () =>
        {
            var state = new ClientState();
            var sub = new Subscription();
            var result = XrayImport.Parse(SubscriptionJson);
            Subscriptions.Merge(state, sub, result);
            var view = PolicyReview.Describe(state, state.Profiles, result.Proposals.Single());
            Expect(view.Contains("1.1.1.1") && view.Contains("напрямую") && state.Rules.Mode == TrafficMode.All);
            var p = state.Profiles.Single();
            Expect(p.CustomRules == null && p.Dns == "");
            Subscriptions.Review(state, sub, result.Proposals.Single(), true, true, false);
            Expect(p.CustomRules == null && p.Dns == "" && sub.PendingPolicy == null);
            Expect(state.EffectiveProfile(p).Dns == "1.1.1.1" && state.Policy(p) == state.Rules);
        });
        Check("Approving a direct route does not revive dormant exclusions", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            var import = XrayImport.Parse(SubscriptionJson);
            Subscriptions.Merge(state, source, import);
            var item = state.Profiles.Single();
            state.Rules.Items.Add(new RouteRule { Kind = RuleKind.Network, Value = "192.0.2.0/24", Action = PathChoice.Direct });
            Expect(!state.Rules.Effective().Any());
            Subscriptions.Review(state, source, import.Proposals.Single(), false, false, true);
            var effective = state.Policy(item);
            Expect(item.CustomRules == null && effective.Mode == TrafficMode.Except && effective.Effective().Single().Value == "example.org");
            Expect(!effective.Items.First().Enabled && state.Rules.Items.First().Enabled && state.Rules.Mode == TrafficMode.All);
        });
        Check("Manual blocks, disabled exact rules and DNS over HTTPS win over proposals", () =>
        {
            var state = new ClientState();
            var result = XrayImport.Parse(SubscriptionJson);
            var p = result.Profiles.Single();
            p.DnsHttps = "https://resolver.example/dns-query";
            p.CustomRules = new RoutingPolicy
            {
                Mode = TrafficMode.Except,
                Items = [
                new(){Kind=RuleKind.DomainTree,Value="example.org",Action=PathChoice.Block},
                new(){Kind=RuleKind.Network,Value="192.0.2.0/24",Action=PathChoice.Direct,Enabled=false}
            ]
            };
            var changes = result.Proposals.Single();
            changes.Items.Add(new()
            {
                Kind = RuleKind.Domain,
                Value = "sub.example.org",
                Action = PathChoice.Direct
            });
            changes.Items.Add(new()
            {
                Kind = RuleKind.Network,
                Value = "192.0.2.0/24",
                Action = PathChoice.Direct
            });
            var before = PolicyReview.Describe(state, [p], changes);
            Expect(before.Contains("конфликты (3)"));
            PolicyReview.Apply(state, [p], changes, true, true, true);
            Expect(p.CustomRules.Items.Count == 2 && p.CustomRules.Effective().Single().Action == PathChoice.Block && p.Dns == "");
        });
        Check("A stale proposal cannot authorize changed server rules", () =>
        {
            var state = new ClientState();
            var source = new Subscription();
            var result = XrayImport.Parse(SubscriptionJson);
            Subscriptions.Merge(state, source, result);
            var choice = result.Proposals.Single();
            choice.Items[0].Value = "other.example.org";
            Reject(() => Subscriptions.Review(state, source, choice, true, true, true));
            Expect(source.PendingPolicy != null && state.Profiles[0].CustomRules == null);
            Subscriptions.Review(state, source, null, false, false, false);
            Expect(source.PendingPolicy == null && state.Profiles[0].Dns == "");
        });
        Check("Protected-only updates preserve the user's priority and mode", () =>
        {
            var state = new ClientState();
            var imported = XrayImport.Parse(SubscriptionJson);
            var proposal = imported.Proposals.Single();
            proposal.Items.Add(new()
            {
                Kind = RuleKind.Domain,
                Value = "blocked.example.net",
                Action = PathChoice.Block
            });
            var item = imported.Profiles.Single();
            PolicyReview.Apply(state, [item], proposal, false, true, false);
            PolicyReview.Apply(state, [item], proposal, false, true, false);
            Expect(item.CustomRules!.Items.Count == 1 && item.CustomRules!.Effective().Single().Value == "blocked.example.net");
            Expect(item.CustomRules.Mode == TrafficMode.All && state.Rules.Items.Count == 0);
        });
    }
}
