using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Zelyonka.Core;

static partial class Checks
{
    // One-use key and password from the child process. No personal keys,
    // agent, DNS lookups, external destinations or remote shell are involved.
    private sealed record SshFixture(int Port, string Fingerprint, string Password, string Key);
    private static void CheckSsh(CoreKit kit, string helper)
    {
        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(80));
        var token = cancel.Token;
        var start = new ProcessStartInfo(Path.GetFullPath(helper))
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8
        };
        using var fixture = Process.Start(start) ?? throw new InvalidOperationException();
        string Read() => fixture.StandardOutput.ReadLineAsync(token).AsTask().GetAwaiter().GetResult() ?? throw new InvalidOperationException("No fixture reply.");
        (int Auth, int Units) Counts()
        {
            fixture.StandardInput.WriteLine("counts");
            fixture.StandardInput.Flush();
            var parts = Read().Split(' ');
            return (int.Parse(parts[0]), int.Parse(parts[1]));
        }
        var dir = Directory.CreateTempSubdirectory("zv-ssh-sample-");
        var keyPath = Path.Combine(dir.FullName, "one-use.key");
        try
        {
            var data = JsonSerializer.Deserialize<SshFixture>(Read()) ?? throw new InvalidOperationException();
            var host = new Server
            {
                Name = "Fixture",
                Address = "127.0.0.1",
                Port = data.Port,
                Username = "fixture",
                EndpointOverride = "203.0.113.1",
                Login = LoginKind.Password
            };
            const int timeout = 10;
            var plan = ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.WireGuard, Name = "Sample" });
            HostReport CheckHost(ProvisionPlan choice) => RemoteHost.PreflightAsync(host, data.Password, timeout, choice, token).GetAwaiter().GetResult();
            ServiceReport Install(ProvisionPlan choice, HostReport report) =>
                RemoteHost.InstallAsync(host, data.Password, timeout, choice, report, kit, token).GetAwaiter().GetResult();
            ServiceReport Service(Profile profile, HostAction action) =>
                RemoteHost.ManageAsync(host, data.Password, timeout, profile, action, token).GetAwaiter().GetResult();

            Check("SSH host key probe and mismatch both stop before authentication", () =>
            {
                var value = RemoteHost.ProbeAsync(host, timeout, token).GetAwaiter().GetResult();
                Expect(value == data.Fingerprint && Counts() == (0, 0));
                host.Fingerprint = "SHA256:synthetic-untrusted-host";
                Reject(() => CheckHost(plan));
                Expect(Counts() == (0, 0));
            });
            host.Fingerprint = data.Fingerprint;
            Check("SSH password login and changed preview prevent an unapproved transfer", () =>
            {
                var expected = CheckHost(plan);
                Expect(expected.Platform == "debian 12" && expected.Warnings.Length == 1);
                var other = plan.Review("platform=debian 12\nforward=1\npackages=\nzv=checked");
                Reject(() => Install(plan, other));
                Expect(Counts().Units == 0);
                var collision = ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.WireGuard, Name = "Conflict", Port = 51822 });
                try
                {
                    CheckHost(collision);
                    throw new InvalidOperationException();
                }
                catch (ClientException e) { Expect(e.Message.Contains("51823")); }
            });
            Check("SSH transfer and verified status of synthetic WireGuard unit", () =>
            {
                var receipt = Install(plan, CheckHost(plan));
                Expect(receipt.Running && receipt.Digest == plan.Profile.ServiceDigest && Counts().Units == 1);
                ManagedService.Reconcile(plan.Profile, receipt);
                Expect(!plan.Profile.PendingInstall);
                Reject(() => CheckHost(plan));
                Expect(!Service(plan.Profile, HostAction.Stop).Running);
                Expect(!Service(plan.Profile, HostAction.Status).Running);
                Expect(Service(plan.Profile, HostAction.Start).Running);
                Expect(Service(plan.Profile, HostAction.Restart).Running);
                var corrupt = new ClientState().Copy(plan.Profile);
                corrupt.ServiceDigest = new string('a', 64);
                Reject(() => Service(corrupt, HostAction.Stop));
                Expect(Service(plan.Profile, HostAction.Status).Running);
            });
            host.KeyPath = keyPath;
            File.WriteAllText(keyPath, data.Key, new UTF8Encoding(false));
            host.Login = LoginKind.Key;
            RemoteHost.VerifyLoginAsync(host, new SshCredential(_ => (data.Password, System.Text.Encoding.UTF8.GetBytes(data.Key))),
                timeout, token).GetAwaiter().GetResult();
            Check("SSH encrypted key login and AmneziaWG package digest", () =>
            {
                var awg = ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.AmneziaWG, Name = "Sample AWG", Port = 51821 });
                var receipt = Install(awg, CheckHost(awg));
                Expect(receipt.Running && receipt.Digest == awg.Profile.ServiceDigest && Counts().Units == 2);
            });
            Check("SSH olcRTC package, meeting replacement and lost-reply recovery", () =>
            {
                var rtc = ProvisionPlan.Prepare(host, new DeployChoice
                {
                    Engine = Engine.OlcRtc,
                    Name = "Sample meeting",
                    Meeting = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() }
                });
                var receipt = Install(rtc, CheckHost(rtc));
                var current = rtc.Profile;
                ManagedService.Reconcile(current, receipt);
                Expect(receipt.Running && Counts().Units == 3);
                var other = new ClientState().Copy(current);
                other.Rtc!.Room = "12345678901235";
                ManagedService.Stage(current, other);
                _ = Service(current, HostAction.ReplaceMeeting);
                // Discard the write reply as if the GUI had been closed.
                var restored = new ClientState().Copy(current);
                var after = Service(restored, HostAction.Status);
                Expect(ManagedService.Reconcile(restored, after) && restored.Rtc!.Room == other.Rtc.Room && restored.PendingMeeting == null);
            });
            Check("SSH guest checks the live peer twice and deploys independently of olcRTC", () =>
            {
                var wire = plan.Profile;
                ProvisionPlan Guest(Profile peer) => ProvisionPlan.Prepare(host, new DeployChoice
                {
                    Engine = Engine.OlcRtc, Name = "Guest", GuestWire = peer,
                    Meeting = new RtcOptions
                    {
                        Room = "stand-guest", Key = RtcConfig.NewKey(), Transport = RtcTransport.TelemostWireGuard,
                        WireProfileId = peer.Id, WirePort = peer.Port, Udp = true, BatchSize = 8
                    }
                });
                var wrong = new ClientState().Copy(wire);
                wrong.ServiceDigest = new string('b', 64);
                Reject(() => CheckHost(Guest(wrong)));
                var guest = Guest(wire);
                var reviewed = CheckHost(guest);
                Expect(!Service(wire, HostAction.Stop).Running);
                Reject(() => Install(guest, reviewed));
                Expect(Counts().Units == 3 && Service(wire, HostAction.Start).Running);
                var result = Install(guest, reviewed);
                Expect(result.Running && result.Digest == guest.Profile.ServiceDigest && Counts().Units == 4);
                ManagedService.Reconcile(guest.Profile, result);
                Expect(Service(guest.Profile, HostAction.Restart).Running && Service(wire, HostAction.Status).Running);
            });
        }
        finally
        {
            fixture.StandardInput.Close();
            if (!fixture.WaitForExit(3000))
                fixture.Kill(true);
            if (File.Exists(keyPath))
                File.Delete(keyPath);
            dir.Delete(false);
        }
    }
}
