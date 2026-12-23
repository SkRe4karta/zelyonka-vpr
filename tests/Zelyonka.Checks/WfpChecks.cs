using Zelyonka.Windows;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

static partial class Checks
{
    static void WfpChecks()
    {
        Check("A UDP drop must match the test socket, time, direction and the broker DNS filter", () =>
        {
            var start = DateTimeOffset.Parse("2026-03-20T13:00:00Z");
            const string sample = """
                <netEvents><item>
                  <header><timeStamp>2026-03-20T13:00:00.025Z</timeStamp><ipProtocol>17</ipProtocol>
                    <remoteAddrV4>1.1.1.1</remoteAddrV4><localPort>52212</localPort><remotePort>53</remotePort>
                  </header><type>FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP</type>
                  <classifyDrop><filterId>45000</filterId><msFwpDirection>MS_FWP_DIRECTION_OUT</msFwpDirection>
                    <terminatingFiltersInfo><filterId>44444</filterId></terminatingFiltersInfo>
                  </classifyDrop>
                </item></netEvents>
                """;
            bool Match(string s, int port = 52212, ulong id = 45000) =>
                LabDrop.Matches(s, port, id, start, start.AddSeconds(1));
            Expect(Match(sample) && Match(sample.Replace("PUBLIC_", "")));
            Expect(!Match(sample, 52213) && !Match(sample, id: 44444) && !Match(sample, id: 0));
            foreach (string other in new[] { sample.Replace("1.1.1.1", "1.1.1.2"), sample.Replace(">17<", ">6<"),
                sample.Replace(">53<", ">853<"), sample.Replace("DROP", "ALLOW"), sample.Replace("_OUT", "_IN"),
                sample.Replace("00.025", "05.025"), sample.Replace("13:00", "12:59"),
                sample[..^5], "<!DOCTYPE netEvents>" + sample, sample + new string(' ', 33000) })
                Expect(!Match(other));
        });
        Check("An open session can stop acknowledging data and recover before the next poll", () =>
        {
            var signals = new MeetingSignals();
            void Feed(string text) => signals.ObserveAsync(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(text)))
                .GetAwaiter().GetResult();
            Feed("session opened (device=test) vp8channel: nothing acknow");
            Feed("ledged for 3s");
            Expect(signals.Phase == MeetingPhase.Open && signals.Repairing && signals.Interruptions == 1);
            Feed("vp8channel: the peer answers again after 4s");
            Expect(!signals.Repairing && signals.Interruptions == 1);
            Feed("client reconnect attempt=1");
            Feed("the peer answers again after 2s");
            Expect(signals.Repairing);
            Feed("session reopened (device=test)");
            Expect(!signals.Repairing && signals.Interruptions == 2);
            Feed("refused: reason=test");
            Feed("session reopened (device=test)");
            Expect(signals.Phase == MeetingPhase.Refused);
        });
        Check("Telemost requires working HTTPS before applying Windows networking", () =>
        {
            var profile = new Profile { Engine = Engine.OlcRtc, Rtc = new RtcOptions() };
            Expect(ExitCheck.NeedsProbe(profile));
            profile.Rtc.Service = ServiceKind.Jitsi;
            Expect(!ExitCheck.NeedsProbe(profile));
            profile.Engine = Engine.Xray;
            profile.Rtc.Service = ServiceKind.Telemost;
            Expect(!ExitCheck.NeedsProbe(profile));
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            using var proxy = new TcpListener(IPAddress.Loopback, 0);
            proxy.Start(1);
            var bridge = LocalBridge.Ephemeral(((IPEndPoint)proxy.LocalEndpoint).Port);
            var request = ExitCheck.RequireMeetingAsync(bridge, timeout.Token);
            using var peer = proxy.AcceptTcpClientAsync(timeout.Token).AsTask().GetAwaiter().GetResult();
            var stream = peer.GetStream();
            stream.ReadTimeout = 2000;
            Expect(stream.ReadByte() == 5);
            stream.Write([5, 255]); // The SOCKS listener is open but rejects the request.
            try { request.GetAwaiter().GetResult(); }
            catch (ClientException ex) when (!ex.CanRetry && ex.Message.Contains("HTTPS") && !ex.Message.Contains(bridge.Password)) { return; }
            throw new InvalidOperationException("Accepted a broken proxy");
        });
        Check("Meeting probes refuse direct targets and respect cancellation", () =>
        {
            try
            {
                ExitCheck.NoContentAsync(LocalBridge.Ephemeral(19117), new CancellationToken(true)).GetAwaiter().GetResult();
                throw new InvalidOperationException("Ignored 204 cancellation");
            }
            catch (OperationCanceledException) { }
            foreach (var endpoint in new[] { new DnsEndPoint("1.1.1.1", 443), new DnsEndPoint("127.0.0.1", 9999) })
            {
                try { ExitCheck.OpenBridge(endpoint, 19117, null, default).AsTask().GetAwaiter().GetResult().Dispose(); }
                catch (InvalidDataException) { continue; }
                throw new InvalidOperationException("Allowed a connection outside the bridge");
            }
            try { ExitCheck.RequireMeetingAsync(LocalBridge.Ephemeral(19117), new CancellationToken(true)).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { return; }
            throw new InvalidOperationException("Ignored cancellation");
        });
        Check("A trace response must contain one public IPv4 address", () =>
        {
            Expect(ExitCheck.Parse("fl=abc\nip=1.1.1.1\r\n").ToString() == "1.1.1.1");
            foreach (string input in new[] { "n/a", "ip=127.0.0.1", "ip=192.168.11.1", "ip=::1", "ip=1.1.1.1\nip=1.1.1.1", "ip=bad" })
            {
                try { ExitCheck.Parse(input); }
                catch (InvalidDataException) { continue; }
                throw new InvalidOperationException("Accepted an invalid trace");
            }
        });
        Check("A retired Wintun entry allows reconnect only for an unbound, inactive client adapter", () =>
        {
            bool Retired(string name = "zv123456789abcd", string desc = "zelyonka vpr Tunnel",
                OperationalStatus state = OperationalStatus.Down, int type = 53, bool v4 = false, bool v6 = false) =>
                AdapterSlot.Retired(name, desc, state, (NetworkInterfaceType)type, v4, v6);
            Expect(Retired() && Retired(desc: "zelyonka vpr Tunnel #2"));
            Expect(Retired(desc: "zelenoglasska Tunnel") && Retired(desc: "zelenoglasska Tunnel #2"));
            Expect(!Retired(desc: "zelenoglasska Tunnel", v4: true) && !Retired(desc: "zelenoglasska backup Tunnel"));
            Expect(!Retired(state: OperationalStatus.Up) && !Retired(state: OperationalStatus.Dormant));
            Expect(!Retired(type: 6) && !Retired(v4: true) && !Retired(v6: true));
            Expect(!Retired(name: "Wi-Fi") && !Retired(desc: "other Tunnel"));
        });
        static WfpException Failure(Action action)
        {
            try
            {
                action();
            }
            catch (WfpException e) { return e; }
            throw new InvalidOperationException("The failing filter was accepted");
        }

        // Pin these two fields independently of the builder. Both were
        // mistyped in 0.1.0, first on the core rule and then on attach.
        Guid program = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
        Guid local = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
        Guid next = new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
        foreach (var engine in Enum.GetValues<Engine>())
        {
            Check($"WFP offline {engine} uses SDK application and interface IDs on both families", () =>
            {
                var state = new WfpGuard.Model();
                using (var guard = WfpGuard.Create(state, new Profile { Engine = engine }, new(), new()))
                {
                    int baseline = state.Active.Count;
                    ulong dns = guard.DnsBlockV4;
                    Expect(state.Active[dns] is { Family: 4, Weight: 10, Action: 0x1001 });
                    guard.Attach("test");
                    foreach (int family in new[] { 4, 6 })
                    {
                        var rules = state.Active.Values.Where(x => x.Family == family).ToArray();
                        Expect(rules.Single(r => r.Weight == 0).Action == 0x1001);
                        Expect(rules.Count(r => r.Weight == (engine == Engine.OlcRtc ? 14 : 15) && r.Action == 0x1002 && r.Fields.SequenceEqual([program])) ==
                            (engine == Engine.OlcRtc ? 2 : 1));
                        if (engine is Engine.WireGuard or Engine.AmneziaWG)
                            Expect(rules.Single(r => r.Weight == 12).Action == 0x1001);
                        Expect(rules.Single(r => r.Weight == 13 && r.Action == 0x1002).Fields.SequenceEqual([local, next]));
                    }
                    guard.Detach();
                    guard.Detach();
                    Expect(state.Active.Count == baseline && state.Deletes == 2);
                    Expect(state.Active.ContainsKey(dns) && guard.DnsBlockV4 == dns);
                    guard.Attach("test");
                    Expect(state.Active.Count == baseline + 2);
                }
                Expect(state.Opens == 1 && state.Closes == 1 && state.Active.Count == 0);
            });
        }
        Check("WFP core condition refusal aborts activation and closes the dynamic session", () =>
        {
            var state = new WfpGuard.Model { Reject = entry => entry.Fields.Contains(program) };
            var ex = Failure(() => WfpGuard.Create(state, new Profile(), new(), new()));
            Expect(ex.Problem == new WfpProblem(0x80320002, WfpStep.Core, 4) && !ex.CanRetry);
            Expect(ex.Message.Contains("IPv4") && ex.Message.Contains("0x80320002") && !ex.Message.Contains("xray.exe"));
            Expect(state.Aborts == 1 && state.Active.Count == 0 && state.Closes == 1 && state.AppHandles == 0);
        });
        foreach (bool onCommit in new[] { false, true })
        {
            Check("WFP rolls back the full adapter pair after " + (onCommit ? "commit failure" : "IPv6 failure"), () =>
            {
                var state = new WfpGuard.Model();
                using var guard = WfpGuard.Create(state, new Profile(), new(), new());
                var baseline = state.Active.Keys.ToArray();
                state.RejectCommit = onCommit;
                state.Reject = entry => !onCommit && entry.Family == 6 && entry.Fields.Contains(next);
                var ex = Failure(() => guard.Attach("test"));
                Expect(ex.Problem == (onCommit ? new WfpProblem(5, WfpStep.Commit, 0) : new WfpProblem(0x80320002, WfpStep.Attach, 6)));
                guard.Detach();
                Expect(state.Aborts == 1 && state.Deletes == 0 && baseline.SequenceEqual(state.Active.Keys));
                state.RejectCommit = false;
                state.Reject = null;
                guard.Attach("test");
                guard.Detach();
                Expect(state.Deletes == 2 && baseline.SequenceEqual(state.Active.Keys));
            });
        }
        Check("QUIC compatibility uses the TUN sink and guards direct exceptions on both IP families", () =>
        {
            foreach (var engine in new[] { Engine.WireGuard, Engine.AmneziaWG, Engine.OlcRtc })
            {
                var p = new Profile { Engine = engine, Rtc = engine == Engine.OlcRtc ? new RtcOptions() : null };
                var model = new WfpGuard.Model();
                using var guard = WfpGuard.Create(model, p, new(), new());
                guard.Attach("test");
                foreach (var family in new[] { 4, 6 })
                {
                    var rules = model.Active.Values.Where(x => x.Family == family).ToArray();
                    var quic = rules.Single(r => r.Weight == 12 && r.Action == 0x1001);
                    Expect(quic.Fields.SequenceEqual([new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"),
                        new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")]));
                    Expect(rules.Any(r => r.Weight > quic.Weight && r.Fields.SequenceEqual([local, next])));
                    Expect(rules.Any(r => r.Weight > quic.Weight && r.Fields.SequenceEqual([program])));
                }
                guard.Detach();
                Expect(model.Active.Values.Count(r => r.Weight == 12) == 2);
            }
            var explicitBlock = new WfpGuard.Model();
            using (WfpGuard.Create(explicitBlock, new Profile { BlockQuic = true }, new(), new()))
                Expect(explicitBlock.Active.Values.Count(r => r.Weight == 14 && r.Action == 0x1001) == 2);
            var optOut = new WfpGuard.Model();
            using (WfpGuard.Create(optOut, new Profile { Engine = Engine.WireGuard, WireWebCompatibility = false }, new(), new()))
                Expect(optOut.Active.Values.All(r => r.Weight != 12));
        });
        Check("Selective WFP exceptions respect IPv6 and vanish in strict mode", () =>
        {
            var rules = new RoutingPolicy
            {
                Mode = TrafficMode.Except,
                Items = [
                    new() { Kind = RuleKind.Network, Value = "192.0.2.0/24", Action = PathChoice.Direct, Transport = "tcp", PortRange = "80-90" },
                    new() { Kind = RuleKind.Network, Value = "2001:db8::/32", Action = PathChoice.Direct, Transport = "udp", PortRange = "443" },
                    new() { Kind = RuleKind.Application, Value = Environment.ProcessPath!, Action = PathChoice.Direct },
                    new() { Kind = RuleKind.Domain, Value = "test.example.org", Action = PathChoice.Direct }
                ]
            };
            var state = new WfpGuard.Model();
            var profile = new Profile { BlockQuic = true };
            using (WfpGuard.Create(state, profile, rules, new Preferences()))
            {
                Expect(state.Active.Values.Count(r => r.Weight == 6) == 4);
                Expect(state.Active.Values.Count(r => r.Weight == 6 && r.Fields.Contains(program)) == 2);
            }
            using (WfpGuard.Create(state, profile, rules, new Preferences { UseIPv6 = false }))
                Expect(state.Active.Values.Where(r => r.Weight == 6).All(r => r.Family == 4));
            rules.OnFailure = FailPolicy.Strict;
            using (WfpGuard.Create(state, profile, rules, new Preferences { AllowLan = true }))
                Expect(state.Active.Values.All(r => r.Weight != 6));
        });
    }
}
