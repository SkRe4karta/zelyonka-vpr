using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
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
        CheckRtcSharing(host);
        Check("A running service, a joined room and a verified exit have separate states", () =>
        {
            string response = "zv=running\ndigest=" + new string('a', 64);
            Expect(ServiceReport.Parse(response).Link == RoomLink.Unknown);
            Expect(ServiceReport.Parse(response + "\nlink=up").Link == RoomLink.Up);
            Expect(ServiceReport.Parse(response + "\nlink=connecting").Link == RoomLink.Connecting);
            Expect(ServiceReport.Parse(response + "\nlink=down") is { Running: true, Link: RoomLink.Down });
            Reject(() => ServiceReport.Parse(response + "\nlink=up\nkeys=secret"));
            Reject(() => ServiceReport.Parse(response.Replace("running", "stopped") + "\nlink=up"));
        });
        Check("VPS accounts isolate owner keys, survive refresh and block expired exports", () =>
        {
            foreach (var engine in new[] { Engine.WireGuard, Engine.AmneziaWG, Engine.OlcRtc })
            {
                var profile = ProvisionPlan.Prepare(host, new DeployChoice
                {
                    Name = "Example", Engine = engine, Meeting = new RtcOptions { Room = "owner-room", Key = RtcConfig.NewKey() }
                }).Profile;
                ManagedService.Reconcile(profile, new(true, profile.ServiceDigest));
                var u = AccessUser.Issue(profile, "Test", "another-room");
                var body = Encoding.UTF8.GetString(u.Request(profile));
                Expect(profile.Rtc == null ? !body.Contains(u.Secret) : !body.Contains(profile.Rtc.Key));
                string response = System.Text.Json.JsonSerializer.Serialize(new[] { new
                {
                    id = u.Id.ToString("N"), name = u.Name, identity = u.Identity, room = u.Room,
                    slot = profile.Rtc == null ? 3 : 0, used = 3, limit = 100, expires = 0, enabled = true, applied = true
                } });
                var saved = RemoteHost.ReadUsers(profile, [u], response).Single();
                var config = saved.Configuration(profile);
                Expect(config.Contains(u.Secret) && !config.Contains(profile.Rtc?.Key ??
                    WireConfig.Parse(profile.Payload).Interface["PrivateKey"]));
                Expect(RemoteHost.ReadUsers(profile, [], response).Single().Secret.Length == 0);
                Reject(() => RemoteHost.ReadUsers(profile, [u], response.Replace(u.Identity, new string('a', 64))));
                saved.Expires = 1;
                Reject(() => saved.Configuration(profile));
            }
        });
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
        Check("A wire deployment pins the single approved input chain and its chosen port", () =>
        {
            foreach (var engine in new[] { Engine.WireGuard, Engine.AmneziaWG })
            {
                var plan = ProvisionPlan.Prepare(host, new DeployChoice { Engine = engine, Name = "VPN", Port = 57432 });
                var report = plan.Review(output + "\ningress=service_filter/input");
                Expect(report.Summary(plan).Contains("inet service_filter input") && report.Summary(plan).Contains("UDP 57432"));
                Expect(report.Summary(plan) != plan.Review(output).Summary(plan));
                Expect(plan.CheckCommand().Contains("nft -j list chains"));
                string cmd = plan.InstallCommand([1], report);
                Expect(cmd.Contains("ingress=service_filter/input") && !cmd.Contains("@APPROVED_INGRESS@") &&
                    !cmd.Contains("@NFT_PROBE@") && cmd.Contains("iptables -w 5 -C INPUT") &&
                    cmd.Contains("ingress.py\" check") && cmd.Contains("ss -H -4 -uan"));
                string original = ProvisionPlan.NetworkScript(plan.Profile, report.Forwarding);
                string extended = ProvisionPlan.NetworkScript(plan.Profile, report.Forwarding, true);
                const string hook = "python3 -I \"$folder/ingress.py\" \"$op\" \"$unit\" \"$wan\" \"$port\"\n";
                Expect(extended.Contains("port=57432\n") && extended.Contains(hook) &&
                    extended.Replace(hook, "") == original && !original.Contains("ingress.py"));
                foreach (var bad in new[] { "nft", "a/b/c", "-a/b", "a/b;exit", "a/b\ningress=x/y", "a/$(id)", "a/", "" })
                    Reject(() => plan.Review(output + "\ningress=" + bad));
            }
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
        Check("A native firewall exception is limited to one named input chain and one UDP listener", () =>
        {
            string handler = RemoteHost.IngressScript("site_filter", "input");
            Expect(handler.Contains("site_filter") && handler.Contains("meta nfproto ipv4 udp dport") &&
                handler.Contains("iifname") && !handler.Contains("flush ruleset"));
            foreach (var bad in new[] { "host;exit", "input\n", "a/b", "-rule", "table\"", "inet filter", new string('x', 64) })
            {
                Reject(() => RemoteHost.IngressScript(bad, "input"));
                Reject(() => RemoteHost.IngressScript("filter", bad));
            }
        });
        Check("Lab channel sync needs matching profile, service digest, room and key", () =>
        {
            var profile = Deployed();
            var state = new ClientState { Profiles = [profile], Servers = [host] };
            string key = profile.Rtc!.Key;
            var next = state.Copy(profile);
            next.Rtc!.Transport = RtcTransport.Sei;
            next.Rtc.ServerIceAddress = host.Address;
            ManagedService.Stage(next, state.Copy(next));
            ManagedService.Reconcile(next, new(true, next.PendingMeeting!.Digest));
            var tuning = MeetingTuning.From(next);
            string json = System.Text.Json.JsonSerializer.Serialize(tuning);
            Expect(!json.Contains(key) && !json.Contains(profile.Rtc.Room));
            Reject(() => (tuning with { Frames = 19 }).Apply(state, host.Address));
            Reject(() => (tuning with { IceAddress = "10.0.0.4" }).Apply(state, host.Address));
            Expect(profile.PendingMeeting == null && profile.Rtc.Transport == RtcTransport.Vp8);
            tuning.Apply(state, host.Address);
            Expect(profile.Rtc.Key == key && profile.Rtc.Transport == RtcTransport.Sei &&
                profile.ServiceDigest == next.ServiceDigest && profile.PendingMeeting == null);
            var other = state.Copy(state);
            other.Profiles.Single().Rtc!.Key = RtcConfig.NewKey();
            Reject(() => tuning.Apply(other, host.Address));
        });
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
                Expect(cmd.Contains(" " + verb.ToString().ToLowerInvariant() + " none " + item.ServiceDigest));
                Expect(cmd.EndsWith(verb == HostAction.Stop ? item.ServiceDigest :
                    " rtc " + CoreKit.Digest(CoreKit.RtcServer).ToLowerInvariant()));
                Expect(cmd.Contains("DropInPaths") && cmd.Contains("unit.sha256") && cmd.Contains("transition"));
                Expect(!cmd.Contains(item.Rtc!.Key) && !cmd.Contains(item.Rtc.Room));
            }
            Reject(() => ManagedService.Command(item, HostAction.ReplaceMeeting));
            Reject(() => ServiceReport.Parse("zv=running"));
            Reject(() => ServiceReport.Parse("zv=running\ndigest=" + item.ServiceDigest + "\nother"));
            item.Managed = false;
            Reject(() => ManagedService.Command(item, HostAction.Stop));
        });
        Check("RTC operations pin 0.19 or verified 0.18 and isolate guest images", () =>
        {
            var item = Deployed();
            StageMeeting(item);
            var cmd = ManagedService.Command(item, HostAction.ReplaceMeeting);
            Expect(cmd.Contains(CoreKit.RtcServer100.ToLowerInvariant()) && !cmd.Contains("@RTC100@"));
            Expect(cmd.Contains(CoreKit.RtcServerRc5.ToLowerInvariant()) && !cmd.Contains("@RTCRC5@"));
            Expect(cmd.Contains(CoreKit.RtcServer019.ToLowerInvariant()) && !cmd.Contains("@RTC019@"));
            Expect(cmd.Contains(CoreKit.RtcServer018.ToLowerInvariant()) && !cmd.Contains("@RTC018@"));
            Expect(cmd.EndsWith(" rtc " + CoreKit.Digest(CoreKit.RtcServer).ToLowerInvariant()));
            item = Deployed();
            item.Rtc!.Transport = RtcTransport.TelemostWireGuard;
            string guest = " guest " + CoreKit.Digest(CoreKit.GuestServer).ToLowerInvariant();
            Expect(ManagedService.Command(item, HostAction.Restart).EndsWith(guest));
            Expect(ManagedService.Command(item, HostAction.Restart).Contains(CoreKit.GuestServerRc1.ToLowerInvariant()));
            Expect(!ManagedService.Command(item, HostAction.Status).Contains("@GUESTRC1@"));
            Expect(ManagedService.Command(item, HostAction.Status).EndsWith(guest + " " +
                CoreKit.GuestServerV1.ToLowerInvariant() + " " + CoreKit.GuestServerV2.ToLowerInvariant()));
        });
        GuestChecks(host, args, output);
        Further(args);
        if (args.Length < 2 || args[0] != "--cores")
            return;
        var kit = new CoreKit(args[1]);
        Check("Packaged Linux image validates before TAR upload and never falls back to a damaged copy", () =>
        {
            var dir = Directory.CreateTempSubdirectory("zv-image-");
            string path = Path.Combine(dir.FullName, CoreKit.AwgServer);
            try
            {
                var packed = new CoreKit(dir.FullName);
                using var original = kit.OpenVerified(CoreKit.AwgServer);
                var image = new byte[checked((int)original.Length)];
                original.ReadExactly(image);
                File.WriteAllBytes(path, image);
                void Pack(byte[] bytes)
                {
                    using var target = File.Create(path + ".br");
                    using var encoder = new BrotliStream(target, CompressionLevel.Fastest);
                    encoder.Write(bytes);
                }
                Pack(image);
                using (var verified = packed.OpenVerified(CoreKit.AwgServer))
                    Expect(verified.CanSeek && verified.Position == 0 &&
                        Convert.ToHexString(SHA256.HashData(verified)) == CoreKit.Digest(CoreKit.AwgServer));
                using (var archive = new DeployArchive())
                {
                    archive.AddText("config", "example");
                    archive.AddImage(packed, CoreKit.AwgServer);
                    using var tar = new TarReader(new MemoryStream(archive.Build()));
                    Expect(tar.GetNextEntry()?.Name == "config");
                    var entry = tar.GetNextEntry()!;
                    Expect(entry.Name == "engine" && Convert.ToHexString(SHA256.HashData(entry.DataStream!)) == CoreKit.Digest(CoreKit.AwgServer));
                    Expect(tar.GetNextEntry() == null);
                }
                image[0] ^= 1;
                Pack(image);
                Reject(() => packed.OpenVerified(CoreKit.AwgServer));
                Pack(new byte[image.Length + 1]);
                Reject(() => packed.OpenVerified(CoreKit.AwgServer));
                Pack([1, 2, 3]);
                Reject(() => packed.OpenVerified(CoreKit.AwgServer));
                File.WriteAllBytes(path + ".br", [0xff]);
                Reject(() => packed.OpenVerified(CoreKit.AwgServer));
                Reject(() => packed.StartInfo(CoreKit.AwgServer));
                Expect(packed.Location(CoreKit.Xray).EndsWith(CoreKit.Xray, StringComparison.Ordinal));
            }
            finally
            {
                File.Delete(path);
                File.Delete(path + ".br");
                dir.Delete();
            }
        });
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
                        var name = engine == Engine.OlcRtc ? CoreKit.RtcServer : CoreKit.AwgServer;
                        Expect(Convert.ToHexString(SHA256.HashData(e.DataStream!)) == CoreKit.Digest(name));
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
                    Reject(() => plan.Review(output + "\ningress=service_filter/input"));
                    Expect(!files.ContainsKey("ingress.py"));
                    Expect(files["config"].Contains(opt.Meeting.Key) && files.ContainsKey("engine") && !files.ContainsKey("network"));
                    Expect(files["unit"].Contains("DynamicUser=yes") && !files["unit"].Contains(opt.Meeting.Key));
                    Expect(files["unit"].Contains("After=network-online.target") &&
                        files["unit"].Contains("Restart=always\nRestartSec=5\n") &&
                        files["unit"].Contains("TimeoutStopSec=10s") && files["unit"].Contains("WantedBy=multi-user.target"));
                }
                else
                {
                    Expect(!files.ContainsKey("ingress.py") && !files["network"].Contains("ingress.py"));
                    var ingress = plan.Review(output + "\ningress=service_filter/input");
                    using var withFilter = new TarReader(new MemoryStream(plan.Package(kit, ingress)));
                    var hooks = new Dictionary<string, string>();
                    while (withFilter.GetNextEntry() is { } entry)
                    {
                        if (entry.Name is not ("network" or "ingress.py")) continue;
                        using var hook = new StreamReader(entry.DataStream!, Encoding.UTF8, leaveOpen: true);
                        hooks.Add(entry.Name, hook.ReadToEnd());
                    }
                    Expect(hooks["ingress.py"] == RemoteHost.IngressScript("service_filter", "input"));
                    Expect(hooks["network"] == ProvisionPlan.NetworkScript(plan.Profile, ingress.Forwarding, true));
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
