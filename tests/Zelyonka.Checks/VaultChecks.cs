using Zelyonka.Core;

static partial class Checks
{
    static void CheckState()
    {
        static ClientState Example()
        {
            var state = new ClientState();
            var host = new Server { Name = "Local sample", Address = "203.0.113.1", Login = LoginKind.Password };
            state.Servers.Add(host);
            var sub = new Subscription { Name = "Example", Url = "https://feed.example.org/synthetic" };
            Subscriptions.Merge(state, sub, XrayImport.Parse(SubscriptionJson));
            state.Add(WireConfig.Parse(WireText(true)).CreateProfile("Sample AWG"));
            state.Add(ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.WireGuard, Name = "Sample VPN" }).Profile);
            var current = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc,
                Name = "Sample call",
                Meeting = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() }
            }).Profile;
            ManagedService.Reconcile(current, new(true, current.ServiceDigest));
            var changed = state.Copy(current);
            changed.Rtc!.Room = "12345678901235";
            ManagedService.Stage(current, changed);
            state.Add(current);
            state.Rules.Items.Add(new RouteRule { Kind = RuleKind.Network, Value = "192.0.2.0/24", Action = PathChoice.Block });
            return state;
        }
        Check("A mixed backup keeps pending service, pending policy and safe selection", () =>
        {
            var state = Example();
            var copy = state.Copy(state);
            copy.Selected[1] = Guid.NewGuid();
            StateValidation.Check(copy);
            Expect(!copy.Selected.ContainsKey(1) && copy.Pick(1) != null && copy.Pick(2)!.PendingMeeting != null &&
                copy.Subscriptions[0].PendingPolicy != null && copy.Pick(0)?.SubscriptionId == copy.Subscriptions[0].Id);
        });
        Check("Backups reject unknown routing, broken profile links and tampered pending operations", () =>
        {
            var state = Example();
            foreach (var edit in new Action<ClientState>[] {
                s=>s.Rules.OnFailure=(FailPolicy)7, s=>s.Rules.Items[0].Action=(PathChoice)20,
                s=>s.Rules.Items.Add(s.Rules.Items[0]), s=>s.Servers.Clear(),
                s=>s.Subscriptions.Clear(),s=>s.Subscriptions[0].Url="http://feed.example.org",
                s=>s.Profiles.Add(s.Profiles[0]),s=>s.Pick(0)!.Host="elsewhere.example.org",
                s=>s.Pick(2)!.PendingMeeting!.Settings.Room="wrong-room",
                s=>s.Pick(2)!.Rtc=null,s=>s.Settings.DefaultAccess=(AccessMode)5,
                s=>s.Servers[0].Login=(LoginKind)3,s=>s.Profiles.Add(null!)
            })
            {
                var copy = state.Copy(state);
                edit(copy);
                Reject(() => StateValidation.Check(copy));
            }
        });
        Check("SSH identity files must use a local drive path", () =>
        {
            foreach (var path in new[] { @"\\share\key", @"//host/key", @"/\host\key", @"C:\data:key", @"\\?\C:\key", "relative" })
                Reject(() => RemoteHost.ValidateServer(new Server { Name = "Sample", Address = "203.0.113.1", KeyPath = path }));
        });
        Check("Repeated WireGuard networks survive export and encrypted-state validation", () =>
        {
            string networks = string.Join("\n", Enumerable.Range(0, 2000).Select(n => $"AllowedIPs = 10.{n / 256}.{n % 256}.0/24"));
            string input = WireText().Replace("AllowedIPs = 0.0.0.0/0", networks);
            var cfg = WireConfig.Parse(input);
            var saved = cfg.Write();
            Expect(saved.Split('\n').All(l => l.TrimEnd().Length <= 8192));
            var restored = WireConfig.Parse(saved);
            Expect(restored.Allowed.Count() == 2001 && restored.Allowed.SequenceEqual(cfg.Allowed));
            var state = new ClientState();
            state.Add(cfg.CreateProfile("Long list"));
            StateValidation.Check(state);
        });
    }
}
