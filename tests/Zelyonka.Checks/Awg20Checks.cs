using Zelyonka.Core;

static partial class Checks
{
    static void CheckAwg20()
    {
        var host = new Server { Address = "203.0.113.1", Name = "VPS", Fingerprint = "SHA256:" + new string('A', 43) };
        static DeployChoice Options(string extras = "") => new()
        {
            Engine = Engine.AmneziaWG, Name = "AWG", Awg20 = true, AwgExtras = extras
        };
        Check("AWG 2.0 format is explicit and uses only the older UAPI fields", () =>
        {
            var plan = ProvisionPlan.Prepare(host, Options());
            var p = plan.Profile;
            var cfg = WireConfig.Parse(p.Payload);
            cfg.RequireAwg20();
            Expect(p.TypeLabel == "AmneziaWG 2.0" && p.Protocol == WireConfig.Awg20Protocol && plan.Kind == "awg");
            string[] keys = ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"];
            Expect(cfg.AmneziaOptions().Select(option => option.Split('=')[0]).SequenceEqual(keys));
            Expect(keys.Skip(7).All(key => cfg.Interface[key].Contains('-')));
            Expect(cfg.Peers.Single()["PersistentKeepalive"] == "25");
            string summary = plan.Review("platform=debian 12\nforward=0\npackages=\nzv=checked").Summary(plan);
            Expect(summary.Contains("AmneziaWG 2.0") && summary.Contains("amneziawg-go 3.1"));
            var current = ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.AmneziaWG, Name = "AWG" });
            Expect(WireConfig.Parse(current.Profile.Payload).Interface.ContainsKey("HeaderProtectionKey"));
            Expect(current.Profile.Protocol != WireConfig.Awg20Protocol && current.Profile.TypeLabel == "AmneziaWG 3.1");
        });
        Check("AWG 2.0 format rejects mixed configurations without dropping settings", () =>
        {
            var wrongEngine = Options();
            wrongEngine.Engine = Engine.WireGuard;
            Reject(() => ProvisionPlan.Prepare(host, wrongEngine));
            string defaults = ProvisionPlan.Awg20Extras();
            foreach (string value in new[] { "RandomTrailers = off", "DisableCookies = on", "RekeyTimeout = 4-5",
                "HeaderProtectionKey = " + NewKey(), "ContentPaddingAddition = 2", "PostUp = false" })
                Reject(() => ProvisionPlan.Prepare(host, Options(defaults + "\n" + value)));
            Reject(() => ProvisionPlan.Prepare(host, Options(ProvisionPlan.DefaultExtras())));
            Reject(() => ProvisionPlan.Prepare(host, Options("Jc = 5")));
            var state = new ClientState { Servers = [host] };
            var profile = ProvisionPlan.Prepare(host, Options(defaults + "\nI1 = <r 16>")).Profile;
            state.Add(profile);
            StateValidation.Check(state);
            var edited = WireConfig.Parse(profile.Payload);
            edited.Peers.Single()["PersistentKeepalive"] = "15-25";
            profile.Payload = edited.Write();
            Reject(() => StateValidation.Check(state));
        });
        Check("AWG 2.0 user keys and service metadata survive VPS rebinding", () =>
        {
            var profile = ProvisionPlan.Prepare(host, Options()).Profile;
            ManagedService.Reconcile(profile, new(true, profile.ServiceDigest));
            var state = new ClientState { Servers = [host], Profiles = [profile] };
            var owner = WireConfig.Parse(profile.Payload);
            var member = AccessUser.Issue(profile, "Peer");
            member.Slot = 3;
            member.Applied = true;
            member.Pending = false;
            var copy = state.Copy(host);
            copy.Address = "203.0.113.2";
            WireConfig.Rebind(state, host, copy);
            var exported = WireConfig.Parse(member.Configuration(profile));
            exported.RequireAwg20();
            Expect(exported.AmneziaOptions().SequenceEqual(owner.AmneziaOptions()));
            Expect(exported.Interface["PrivateKey"] == member.Secret && member.Secret != owner.Interface["PrivateKey"]);
            Expect(exported.Peers.Single()["PresharedKey"] == member.Psk &&
                exported.Peers.Single()["PublicKey"] == owner.Peers.Single()["PublicKey"]);
            Expect(exported.Peers.Single()["Endpoint"] == "203.0.113.2:51820");
            Expect(profile.Protocol == WireConfig.Awg20Protocol && profile.ServerId == host.Id);
            Expect(WireConfig.Parse(profile.Payload).Interface["PrivateKey"] == owner.Interface["PrivateKey"]);
        });
    }
}
