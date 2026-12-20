using System.Formats.Tar;
using System.Text;
using Zelyonka.Core;

static partial class Checks
{
    static partial void Additional(string[] args)
    {
        Server host = new()
        {
            Name = "VPS",
            Address = "203.0.113.1",
            Login = LoginKind.Password
        };
        const string output = "platform=debian 12\nforward=0\nroute=10.10.1.4/24\npackages=wireguard-tools iptables\nzv=checked";
        Check("VPS validation, preflight subnet and safe package list", () =>
        {
            var input = new DeployChoice { Engine = Engine.WireGuard, Name = "Synthetic service" };
            var plan = ProvisionPlan.Prepare(host, input);
            Expect(plan.Profile.TunnelName.Length <= 15);
            Expect(plan.Review(output).Packages.Length == 2);
            Reject(() => plan.Review(output.Replace("10.10.1.4", "10.77.0.2")));
            Reject(() => plan.Review(output.Replace("iptables", "iptables;id")));
            Reject(() => plan.Review(output.Replace("forward=0", "")));
            Reject(() => plan.Review(output.Replace("forward=0", "forward=0\nforward=1")));
            Reject(() => plan.Review(output.Replace("packages=", "unknown=")));
            Reject(() => plan.Review("platform=debian 12"));
            Reject(() => RemoteHost.Script("check.sh", "untrusted;id"));
            input.Subnet = "192.0.2.0/24";
            Reject(() => ProvisionPlan.Prepare(host, input));
            Reject(() => RemoteHost.ValidateServer(new Server { Name = "test", Address = "test.example", Username = "x;id" }));
            Reject(() => RemoteHost.ValidateServer(new Server { Name = "test", Address = "test.example", KeyPath = @"\\remote\key" }));
        });
        Profile Deployed()
        {
            var plan = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc,
                Name = "RTC",
                Meeting = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() }
            });
            var item = plan.Profile;
            ManagedService.Reconcile(item, new ServiceReport(true, item.ServiceDigest));
            return item;
        }
        void StageMeeting(Profile profile)
        {
            var next = new ClientState().Copy(profile);
            next.Rtc!.Room = "12345678901235";
            next.Rtc.Key = RtcConfig.NewKey();
            next.Alias = "Next";
            ManagedService.Stage(profile, next);
        }
        Check("A dropped SSH reply keeps both meeting keys until status proves the update", () =>
        {
            var item = Deployed();
            string prior = item.ServiceDigest;
            StageMeeting(item);
            var state = new ClientState().Copy(item);
            var proposal = state.PendingMeeting!;
            var cmd = ManagedService.Command(state, HostAction.ReplaceMeeting);
            Expect(!cmd.Contains(proposal.Settings.Key) && !cmd.Contains(proposal.Settings.Room) && cmd.Contains(prior));
            Expect(state.Rtc!.Room == "12345678901234" && state.ServiceDigest == prior);
            Reject(() => StageMeeting(state));
            var report = ServiceReport.Parse("zv=running\ndigest=" + proposal.Digest);
            Expect(ManagedService.Reconcile(state, report));
            Expect(state.ServiceDigest == proposal.Digest && state.Alias == "Next" && state.Rtc.Key == proposal.Settings.Key && state.PendingMeeting == null);
        });
        Check("Unrelated server config cannot replace either meeting", () =>
        {
            var item = Deployed();
            string prior = item.ServiceDigest;
            StageMeeting(item);
            Reject(() => ManagedService.Reconcile(item, new ServiceReport(true, new string('a', 64))));
            Expect(item.PendingMeeting != null && item.ServiceDigest == prior);
            Expect(!ManagedService.Reconcile(item, new ServiceReport(false, prior)));
            Expect(item.Rtc!.Room == "12345678901234" && item.PendingMeeting == null && !item.ServiceRunning);
        });
        Check("Only owned services allow explicit start, stop and restart", () =>
        {
            var item = Deployed();
            foreach (var verb in new[] { HostAction.Start, HostAction.Stop, HostAction.Restart, HostAction.Status })
            {
                var cmd = ManagedService.Command(item, verb);
                Expect(cmd.EndsWith(item.ServiceDigest) && cmd.Contains(" " + verb.ToString().ToLowerInvariant() + " none "));
                Expect(cmd.Contains("DropInPaths") && cmd.Contains("unit.sha256") && cmd.Contains("transition"));
                Expect(!cmd.Contains(item.Rtc!.Key) && !cmd.Contains(item.Rtc.Room));
            }
            Reject(() => ManagedService.Command(item, HostAction.ReplaceMeeting));
            Reject(() => ServiceReport.Parse("zv=running"));
            Reject(() => ServiceReport.Parse("zv=running\ndigest=" + item.ServiceDigest + "\nother"));
            item.Managed = false;
            Reject(() => ManagedService.Command(item, HostAction.Stop));
        });
        Further(args);
        if (args.Length < 2 || args[0] != "--cores")
            return;
        var kit = new CoreKit(args[1]);
        foreach (var engine in new[] { Engine.WireGuard, Engine.AmneziaWG, Engine.OlcRtc })
            Check($"Isolated VPS archive and matching client – {engine}", () =>
            {
                var opt = new DeployChoice { Engine = engine, Name = "Test; data only", Meeting = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() } };
                var plan = ProvisionPlan.Prepare(host, opt);
                var report = plan.Review(output.Replace("wireguard-tools iptables", ""));
                var data = plan.Package(kit, report);
                var cmd = plan.InstallCommand(data, report);
                Expect(!cmd.Contains(opt.Name) && !cmd.Contains(opt.Meeting.Key) && !cmd.Contains(opt.Meeting.Room));
                var files = new Dictionary<string, string>();
                using var reader = new TarReader(new MemoryStream(data));
                while (reader.GetNextEntry() is { } e)
                {
                    Expect(!e.Name.Contains('/') && e.EntryType == TarEntryType.RegularFile);
                    if (e.Name == "engine")
                    {
                        files.Add("engine", "binary");
                        continue;
                    }
                    using var stream = new StreamReader(e.DataStream!, Encoding.UTF8, leaveOpen: true);
                    files.Add(e.Name, stream.ReadToEnd());
                }
                Expect(files["unit"].Contains(plan.Profile.TunnelName) && files["owner"].Trim() == plan.Profile.Id.ToString("N"));
                Expect(!files["unit"].Contains(opt.Name) && !files["config"].Contains('\r'));
                Expect(ManagedService.Digest(files["config"]) == plan.Profile.ServiceDigest);
                if (engine == Engine.OlcRtc)
                {
                    Expect(files["config"].Contains(opt.Meeting.Key) && files.ContainsKey("engine") && !files.ContainsKey("network"));
                    Expect(files["unit"].Contains("DynamicUser=yes") && !files["unit"].Contains(opt.Meeting.Key));
                }
                else
                {
                    var cfg = WireConfig.Parse(plan.Profile.Payload);
                    string key = cfg.Interface["PrivateKey"];
                    Expect(!files["config"].Contains(key) && !cmd.Contains(key) && !System.Text.RegularExpressions.Regex.IsMatch(files["network"], "@[A-Z]+@"));
                    Expect(!files["network"].Contains("iptables -F") && files["network"].Contains("10.77.0.0/24"));
                    Expect(files["network"].Contains("awk -v net=") && files["unit"].Contains("network check"));
                    Expect(!ProvisionPlan.Resource("net-check.awk").Contains('\''));
                    Expect(cmd.Contains("unit.sha256") && cmd.Contains("DropInPaths") && cmd.Contains("/network\" check"));
                    var clientPublic = new Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters(Convert.FromBase64String(key), 0).GeneratePublicKey().GetEncoded();
                    Expect(files["config"].Contains(engine == Engine.WireGuard ? Convert.ToBase64String(clientPublic) : Convert.ToHexStringLower(clientPublic)));
                    if (engine == Engine.AmneziaWG)
                        Expect(files.ContainsKey("apply.py") && files.ContainsKey("engine") && cfg.AmneziaOptions().All(o => files["config"].Contains(o)));
                }
                string json = XrayConfig.Build(plan.Profile, new Preferences(), new RoutingPolicy(), LocalBridge.Ephemeral(18084), kit.Location(CoreKit.Rtc));
                kit.ValidateAsync(engine, json, CancellationToken.None).GetAwaiter().GetResult();
            });
    }
    static partial void Further(string[] args);
}
