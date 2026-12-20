using Zelyonka.Core;

static partial class Checks
{
    static void SubscriptionChecks()
    {
        Check("Subscription preview cannot change routes or DNS",()=>
        {
            var state=new ClientState();
            var sub=new Subscription();
            var result=XrayImport.Parse(SubscriptionJson);
            Subscriptions.Merge(state,sub,result);
            var view=PolicyReview.Describe(state,state.Profiles,result.Proposals.Single());
            Expect(view.Contains("1.1.1.1") && view.Contains("напрямую") && state.Rules.Mode==TrafficMode.All);
            var p=state.Profiles.Single();
            Expect(p.CustomRules==null&&p.Dns=="");
            Subscriptions.Review(state,sub,result.Proposals.Single(),true,true,false);
            Expect(p.CustomRules==null&&p.Dns=="1.1.1.1"&&sub.PendingPolicy==null);
        });
        Check("Approving a direct route does not revive dormant exclusions",()=>
        {
            var state=new ClientState();
            var source=new Subscription();
            var import=XrayImport.Parse(SubscriptionJson);
            Subscriptions.Merge(state,source,import);
            var item=state.Profiles.Single();
            state.Rules.Items.Add(new RouteRule{Kind=RuleKind.Network,Value="192.0.2.0/24",Action=PathChoice.Direct});
            Expect(!state.Rules.Effective().Any());
            Subscriptions.Review(state,source,import.Proposals.Single(),false,false,true);
            Expect(item.CustomRules is {Mode:TrafficMode.Except} && item.CustomRules.Effective().Single().Value=="example.org");
            Expect(!item.CustomRules!.Items.First().Enabled && state.Rules.Items.First().Enabled && state.Rules.Mode==TrafficMode.All);
        });
        Check("Manual blocks, disabled exact rules and DNS over HTTPS win over proposals",()=>
        {
            var state=new ClientState();
            var result=XrayImport.Parse(SubscriptionJson);
            var p=result.Profiles.Single();
            p.DnsHttps="https://resolver.example/dns-query";
            p.CustomRules=new RoutingPolicy{Mode=TrafficMode.Except,Items=[
                new(){Kind=RuleKind.DomainTree,Value="example.org",Action=PathChoice.Block},
                new(){Kind=RuleKind.Network,Value="192.0.2.0/24",Action=PathChoice.Direct,Enabled=false}
            ]};
            var changes=result.Proposals.Single();
            changes.Items.Add(new(){Kind=RuleKind.Domain,Value="sub.example.org",Action=PathChoice.Direct});
            changes.Items.Add(new(){Kind=RuleKind.Network,Value="192.0.2.0/24",Action=PathChoice.Direct});
            var before=PolicyReview.Describe(state,[p],changes);
            Expect(before.Contains("конфликты (3)"));
            PolicyReview.Apply(state,[p],changes,true,true,true);
            Expect(p.CustomRules.Items.Count==2 && p.CustomRules.Effective().Single().Action==PathChoice.Block && p.Dns=="");
        });
        Check("A stale proposal cannot authorize changed server rules",()=>
        {
            var state=new ClientState();var source=new Subscription();
            var result=XrayImport.Parse(SubscriptionJson);
            Subscriptions.Merge(state,source,result);
            var choice=result.Proposals.Single();
            choice.Items[0].Value="other.example.org";
            Reject(()=>Subscriptions.Review(state,source,choice,true,true,true));
            Expect(source.PendingPolicy!=null && state.Profiles[0].CustomRules==null);
            Subscriptions.Review(state,source,null,false,false,false);
            Expect(source.PendingPolicy==null && state.Profiles[0].Dns=="");
        });
        Check("Protected-only updates preserve the user's priority and mode",()=>
        {
            var state=new ClientState();
            var imported=XrayImport.Parse(SubscriptionJson);var proposal=imported.Proposals.Single();
            proposal.Items.Add(new(){Kind=RuleKind.Domain,Value="blocked.example.net",Action=PathChoice.Block});
            var item=imported.Profiles.Single();
            PolicyReview.Apply(state,[item],proposal,false,true,false);
            PolicyReview.Apply(state,[item],proposal,false,true,false);
            Expect(item.CustomRules!.Items.Count==1 && item.CustomRules!.Effective().Single().Value=="blocked.example.net");
            Expect(item.CustomRules.Mode==TrafficMode.All && state.Rules.Items.Count==0);
        });
    }
}
