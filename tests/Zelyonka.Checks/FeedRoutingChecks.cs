using System.Net;
using System.Net.Http;
using Zelyonka.Core;

static partial class Checks
{
    static void FeedRoutingChecks()
    {
        static Subscription Feed(string name) => new() { Name = name, Url = "https://feed.example.org/" + name };
        static string Link(string json) => "happ://routing/onadd/" + Base64(json);
        const string rules = """
            {
                "Name": "Test policy",
                "RemoteDNSType": "DoH", "RemoteDNSDomain": "https://resolver.example.org/dns-query",
                "Geositeurl": "https://data.example.org/geosite.dat?token=hidden",
                "BlockSites": ["domain:ads.example.org"],
                "ProxySites": ["full:secure.example.org"],
                "DirectSites": ["domain:games.example.org", "geosite:ru"],
                "DirectIp": ["192.0.2.0/24"]
            }
            """;

        Check("A Happ routing header is reviewed once, separately from the servers and external databases", () =>
        {
            var feed = Feed("primary");
            using var handler = new OfflineHandler((_, _) =>
            {
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Base64(Vless)) };
                response.Headers.Add("routing", Link(rules));
                return Task.FromResult(response);
            });
            using var client = new HttpClient(handler);
            var input = Subscriptions.DownloadAsync(feed, client, default).GetAwaiter().GetResult();
            var proposal = input.Proposals.Single();
            Expect(handler.Count == 1 && proposal.Title == "Test policy" && proposal.GeoSkipped == 1);
            Expect(proposal.GeoSiteHost == "data.example.org" && !proposal.Summary().Contains("hidden"));
            Expect(proposal.Items.Count == 4 && proposal.DnsHttps == "https://resolver.example.org/dns-query");
            var state = new ClientState();
            Subscriptions.Merge(state, feed, input);
            var first = state.Profiles.Single();
            Expect(feed.Policy == null && state.Policy(first) == state.Rules && state.EffectiveProfile(first).DnsHttps == "");
            Expect(Subscriptions.DomainSources(feed).SelectMany(x => x.Domains).SequenceEqual(["ads.example.org", "games.example.org"]));
            StateValidation.Check(state);
            Subscriptions.Review(state, feed, proposal, true, true, false);
            Expect(state.Policy(first).Items.Count == 2 && state.Policy(first).Items.All(x => x.Action != PathChoice.Direct));
            Expect(Subscriptions.DomainSources(feed).Single().Domains.Single() == "ads.example.org");
            Expect(state.EffectiveProfile(first).DnsHttps == proposal.DnsHttps && first.DnsHttps == "" && first.CustomRules == null);
            StateValidation.Check(state);

            var link = Link(rules);
            var more = XrayImport.Parse(Vless + "\n" + Trojan + "\n" + link + "\n#routing: " + link);
            Expect(more.Proposals.Count == 1 && more.RejectedNodes == 0);
            Subscriptions.Merge(state, feed, more);
            var next = state.Profiles.Single(x => x.Id != first.Id);
            Expect(feed.PendingPolicy == null && state.EffectiveProfile(next).DnsHttps == proposal.DnsHttps);
            Expect(state.Policy(next).Items[0].Id == state.Policy(first).Items[0].Id);
            Subscriptions.Merge(state, Feed("other"), XrayImport.Parse(Vless));
            var other = state.Profiles.Single(x => x.SubscriptionId != feed.Id);
            Expect(state.Policy(other) == state.Rules && state.EffectiveProfile(other).DnsHttps == "");
            first.Dns = "9.9.9.9";
            first.CustomRules = new RoutingPolicy { Items = [
                new() { Action = PathChoice.Block, Kind = RuleKind.Domain, Value = "secure.example.org" }
            ] };
            Expect(state.EffectiveProfile(first).DnsHttps == "" && state.Policy(first).Items.All(r => r.Action == PathChoice.Block));
            feed.PolicyEnabled = false;
            Expect(state.Policy(first) == first.CustomRules && state.EffectiveProfile(next).DnsHttps == "");
            feed.PolicyEnabled = true;
            next.SubscriptionId = null;
            Expect(state.Policy(next) == state.Rules && state.EffectiveProfile(next).DnsHttps == "");
            StateValidation.Check(state);
        });

        Check("Rejected or malformed updates never disable an approved feed policy", () =>
        {
            var state = new ClientState();
            var feed = Feed("test");
            var input = XrayImport.Parse(Vless + "\n" + Link(rules));
            Subscriptions.Merge(state, feed, input);
            Subscriptions.Review(state, feed, input.Proposals.Single(), false, false, true);
            var profile = state.Profiles.Single();
            Expect(state.Policy(profile).Mode == TrafficMode.Except);
            var broken = XrayImport.Parse(Vless + "\nhapp://routing/add/!invalid");
            Expect(broken.Proposals.Count == 0 && broken.Warnings.Count > 0 && broken.RejectedNodes == 0);
            Subscriptions.Merge(state, feed, broken);
            Expect(state.Policy(profile).Mode == TrafficMode.Except);
            Subscriptions.Merge(state, feed, XrayImport.Parse(Vless + "\n" + Link(rules.Replace("games.", "extra."))));
            Subscriptions.Review(state, feed, null, false, false, false);
            Expect(state.Policy(profile).Items.Any(x => x.Value == "games.example.org"));
            var off = XrayImport.Parse(Vless + "\nhapp://routing/off");
            Subscriptions.Merge(state, feed, off);
            Expect(feed.PolicyEnabled && feed.PendingPolicy != null);
            Subscriptions.Review(state, feed, off.Proposals.Single(), false, false, false);
            Expect(!feed.PolicyEnabled && feed.Policy != null && state.Policy(profile) == state.Rules);
        });

        Check("Personal domain and application lists precede feed bypasses in session snapshots and recovery", () =>
        {
            var state = new ClientState();
            var feed = Feed("priority");
            var input = XrayImport.Parse(Vless + "\n" + Link(rules));
            Subscriptions.Merge(state, feed, input);
            var profile = state.Profiles.Single();
            state.Rules.DomainMode = SplitListMode.Only;
            state.Rules.Domains = ["personal.example.org"];
            Subscriptions.Review(state, feed, input.Proposals.Single(), false, false, true);
            var snapshot = state.Copy(state.Policy(profile));
            var ip = IPAddress.Parse("192.0.2.7");
            Expect(snapshot.SubscriptionRuleCount == 2 && state.Rules.SubscriptionRuleCount == 0);
            Expect(snapshot.Decide(new(null, "personal.example.org", ip)).Route == PathChoice.Tunnel);
            Expect(snapshot.Decide(new(null, "other.example.org", ip)).Route == PathChoice.Direct);
            Expect(!GuardRules.ProvenBypass(snapshot, false).Any());
            snapshot.SubscriptionRuleCount = 100;
            Reject(() => snapshot.Effective().ToArray());
            state.Rules.SubscriptionRuleCount = 1;
            Reject(() => StateValidation.Check(state));
            state.Rules.SubscriptionRuleCount = 0;
            if (!OperatingSystem.IsWindows()) return;
            const string app = @"C:\Games\client.exe";
            state.Rules.ApplicationMode = SplitListMode.Only;
            state.Rules.Applications = [app];
            state.Rules.DomainMode = SplitListMode.Except;
            state.Rules.ApplicationsFirst = true;
            var selected = state.Copy(state.Policy(profile));
            Expect(selected.Decide(new(app, "games.example.org", ip)).Route == PathChoice.Tunnel);
            Expect(selected.Decide(new(app, "personal.example.org", ip)).Route == PathChoice.Tunnel);
            selected.ApplicationsFirst = false;
            Expect(selected.Decide(new(app, "personal.example.org", ip)).Route == PathChoice.Direct);
            Expect(GuardRules.DuringRecovery(selected, new(app, "games.example.org", ip), false).Route == PathChoice.Block);
            StateValidation.Check(state);
        });

        Check("Approval and re-enabling respect alternate TUNs sharing a rule set with Xray TUN", () =>
        {
            foreach (var driver in new[] { TunDriver.SingBox, TunDriver.Tun2Proxy })
            {
                var state = new ClientState();
                var feed = Feed("adapters");
                var input = XrayImport.Parse(Vless + "\n" + Trojan + "\n" + Link(rules));
                Subscriptions.Merge(state, feed, input, automatic: true);
                var second = state.Profiles[1];
                second.Access = AccessMode.Adapter;
                second.Driver = driver;
                var proposal = input.Proposals.Single();
                Reject(() => Subscriptions.Review(state, feed, proposal, true, true, true));
                Expect(feed.PendingPolicy != null && feed.Policy == null && feed.ReviewedDigest == null);
                Subscriptions.Review(state, feed, proposal, true, true, false);
                Expect(feed.Policy != null && state.Policy(second).Items.All(r => r.Action != PathChoice.Direct));
                var previous = feed.Policy;
                var update = XrayImport.Parse(Vless + "\n" + Trojan + "\n" + Link(rules.Replace("games.", "extra.")));
                Subscriptions.Merge(state, feed, update, automatic: true);
                var changed = update.Proposals.Single();
                Reject(() => Subscriptions.Review(state, feed, changed, true, true, true));
                Expect(feed.PendingPolicy != null && feed.Policy == previous && feed.PolicyEnabled);
                second.Driver = TunDriver.Xray;
                Subscriptions.Review(state, feed, changed, true, true, true);
                SubscriptionPolicy.SetEnabled(state, feed, false);
                second.Driver = driver;
                Reject(() => SubscriptionPolicy.SetEnabled(state, feed, true));
                Expect(!feed.PolicyEnabled && state.Policy(second) == state.Rules);
                second.Driver = TunDriver.Xray;
                SubscriptionPolicy.SetEnabled(state, feed, true);
                Expect(state.Policy(second).Items.Any(x => x.Action == PathChoice.Direct));
            }
        });

        Check("Unknown protection rules cannot widen direct access or set private DNS", () =>
        {
            string unsafeLink = Link("""
                {"RemoteDNSType":"DoU","RemoteDNSIP":"127.0.0.1","BlockSites":["geosite:ads"],
                 "ProxySites":["domain:user.example.org"],"DirectSites":["domain:example.org"],"DirectIp":["0.0.0.0/0"]}
                """);
            var proposal = XrayImport.Parse(Trojan + "\n" + unsafeLink).Proposals.Single();
            Expect(proposal.Dns.Length == 0 && proposal.DnsHttps == null && proposal.GeoSkipped == 1);
            Expect(proposal.Items.Single().Action == PathChoice.Tunnel && proposal.Unsupported > 0);
            var plain = XrayImport.Parse(Trojan + "\n" + Link("""{"RemoteDNSType":"DoU","RemoteDNSIP":"1.1.1.1"}"""));
            Expect(plain.Proposals.Single().Dns.SequenceEqual(["1.1.1.1"]));
        });
    }
}
