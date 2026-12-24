using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace Zelyonka.Windows;

// Real, explicit, bounded Windows adapter test. The broker owns the dynamic
// WFP session and job, so a client disconnect also cancels the VPN locally.
internal static class LabAdapter
{
    private static uint Route(string destination) => TransportHost.RouteIPv4(destination);

    internal static async Task<int> Test(SessionRequest request, string address, CancellationToken outer,
        bool transfer = false, bool loss = false, bool endurance = false, bool recovery = false,
        bool continuity = false, bool selected = false, bool web = false)
    {
        var profile = request.Profile;
        using var log = TextWriter.Synchronized(new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true });
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
        { log.WriteLine("admin=0"); return 40; }
        using var own = new Mutex(false, @"Local\zelyonka-vpr-" + WindowsIdentity.GetCurrent().User!.Value, out var created);
        if (!created) { log.WriteLine("client_busy=1"); return 41; }
        if (TransportHost.FindAdapter(profile.TunnelName) is { } existing)
        {
            log.WriteLine($"adapter_busy=1 state={existing.OperationalStatus} type={existing.NetworkInterfaceType} " +
                $"v4={Convert.ToInt32(existing.Supports(NetworkInterfaceComponent.IPv4))} v6={Convert.ToInt32(existing.Supports(NetworkInterfaceComponent.IPv6))}");
            return 41;
        }
        if (selected)
            log.WriteLine($"selected_guest=1 ipv6_setting={Convert.ToInt32(request.Settings.UseIPv6)} " +
                $"lan={Convert.ToInt32(request.Settings.AllowLan)} reconnect={Convert.ToInt32(request.Settings.AutoReconnect)}");
        var original = Route("1.1.1.1");
        var secondRoute = Route("9.9.9.9");
        log.WriteLine("if_before=" + original);
        IPAddress? before = null;
        try { before = await ExitCheck.ReadAsync(null, outer); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or FormatException or InvalidDataException)
        { log.WriteLine("baseline_https=0"); }
        if (before == null) return 42;
        using var end = CancellationTokenSource.CreateLinkedTokenSource(outer);
        end.CancelAfter(TimeSpan.FromSeconds(continuity ? 575 : endurance ? 395 : recovery ? 240 : 98));
        var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var lost = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
        var onlineAgain = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
        ulong initialFilter = 0;
        int awaitingLoss = 0;
        long repairTime = 0;
        int interruptions = 0, restoredMedia = 0;
        string? failure = null;
        string Reason(SessionReply update)
        {
            if (update.FilterError is { } w) return $"wfp={w.Code:X8} step={w.Step} family={w.Family}";
            var problem = update.Problem ?? "";
            if (MeetingSignals.ControlCounter(problem) is { } reason) return reason + "=1";
            if (problem.StartsWith(MeetingSignals.PeerTimeout, StringComparison.Ordinal)) return "guest_peer_timeout=1";
            if (problem.StartsWith(MeetingSignals.Socket, StringComparison.Ordinal)) return "guest_socket_failed=1";
            if (problem.StartsWith(MeetingSignals.Transport, StringComparison.Ordinal)) return "guest_connection_failed=1";
            if (problem.StartsWith(MeetingSignals.Disconnected, StringComparison.Ordinal)) return "guest_disconnected=1";
            if (problem.StartsWith(MeetingSignals.Certificate, StringComparison.Ordinal)) return "guest_certificate_error=1";
            if (problem.StartsWith("Второй гость", StringComparison.Ordinal)) return "guest_not_ready=1";
            if (problem.StartsWith("Адаптер с таким именем", StringComparison.Ordinal)) return "adapter_pending=1";
            if (problem.StartsWith("Сетевое ядро", StringComparison.Ordinal)) return "core_stopped=1";
            return profile.Engine == Engine.OlcRtc && problem.Contains("HTTPS", StringComparison.Ordinal) ? "rtc_https_failed=1" :
                problem.Contains("olcRTC", StringComparison.Ordinal) ? "rtc_failed=1" : "broker_failed=1";
        }
        void Observe(SessionReply update)
        {
            if (recovery && update.Stage == ConnectionStage.Starting && update.Caption == Broker.Rejoining)
                log.WriteLine("guest_recovery_doh=1");
            if (update.Stage == ConnectionStage.Running)
            {
                if (!ready.Task.IsCompleted) initialFilter = update.DnsBlockV4;
                else if (continuity)
                {
                    if (initialFilter == 0 || update.DnsBlockV4 != initialFilter || repairTime == 0)
                        failure = "guard_or_session_changed=1";
                    else
                    {
                        long elapsed = Environment.TickCount64 - repairTime;
                        Interlocked.Increment(ref restoredMedia);
                        log.WriteLine($"media_resumed={restoredMedia} same_filter=1 gap_ms={elapsed}");
                        Interlocked.Exchange(ref repairTime, 0);
                    }
                }
                if (recovery && lost.Task.IsCompleted) onlineAgain.TrySetResult(update.DnsBlockV4);
                ready.TrySetResult(true);
            }
            if (continuity && update.Stage == ConnectionStage.Repair && update.Caption == Broker.MediaRepair &&
                update.DnsBlockV4 != 0 && update.DnsBlockV4 == initialFilter && update.FilterError == null)
            {
                if (Interlocked.CompareExchange(ref repairTime, Environment.TickCount64, 0) != 0)
                    failure = "overlapping_repair=1";
                Interlocked.Increment(ref interruptions);
                log.WriteLine($"media_repair={interruptions}");
                return;
            }
            if (update.Stage == ConnectionStage.Repair && update.FilterError == null && Volatile.Read(ref awaitingLoss) == 1)
            {
                log.WriteLine("loss_reason " + Reason(update));
                if (recovery && onlineAgain.Task.IsCompleted)
                    failure = "lost_twice=1";
                else lost.TrySetResult(update.DnsBlockV4);
                if (recovery && update.DnsBlockV4 != 0) onlineAgain.TrySetResult(0);
                return;
            }
            if (update.Stage is ConnectionStage.Repair or ConnectionStage.Failed)
            {
                failure = Reason(update);
                ready.TrySetResult(false);
            }
        }
        var run = SessionController.Exchange(request, Observe, end.Token);
        async Task<int> ProbeRecovery(Func<bool> routed, IPAddress expected)
        {
            if (!routed() || initialFilter == 0) return 54;
            Volatile.Write(ref awaitingLoss, 1);
            log.WriteLine("awaiting_interrupt=1");
            if (await Task.WhenAny(lost.Task, run).WaitAsync(TimeSpan.FromSeconds(60), end.Token) != lost.Task) return 54;
            var elapsed = System.Diagnostics.Stopwatch.StartNew();
            log.WriteLine("repair=1");
            if (await Task.WhenAny(onlineAgain.Task, run).WaitAsync(TimeSpan.FromSeconds(135), end.Token) != onlineAgain.Task)
                return 55;
            if (await onlineAgain.Task != initialFilter || failure != null) return 55;
            log.WriteLine($"same_wfp_filter=1 rejoined_ms={elapsed.ElapsedMilliseconds}");
            var adapter = TransportHost.FindAdapter(profile.TunnelName);
            if (adapter == null || adapter.OperationalStatus != OperationalStatus.Up) return 56;
            int current = adapter.GetIPProperties().GetIPv4Properties().Index;
            bool ThroughTunnel() => current != original && Route("1.1.1.1") == current && Route("9.9.9.9") == current &&
                failure == null && !run.IsCompleted;
            for (int i = 0; i < 25 && !ThroughTunnel(); i++) await Task.Delay(200, end.Token);
            if (!ThroughTunnel() || !(await ExitCheck.ReadAsync(null, end.Token)).Equals(expected)) return 56;
            log.WriteLine("recovered_exit=1");
            var source = adapter.GetIPProperties().UnicastAddresses.Single(a =>
                a.Address.AddressFamily == AddressFamily.InterNetwork &&
                a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred);
            return await LabDns.Probe(source.Address, ThroughTunnel, log, end.Token) && ThroughTunnel() ? 0 : 57;
        }
        async Task<int> ProbeLoss(Func<bool> routed)
        {
            Volatile.Write(ref awaitingLoss, 1);
            if (!routed()) return 52;
            // The test coordinator stops its second participant. The client
            // never needs to kill another process or control a VPS service.
            log.WriteLine("awaiting_loss=1");
            var outcome = await Task.WhenAny(lost.Task, run).WaitAsync(TimeSpan.FromSeconds(55), end.Token);
            if (outcome != lost.Task) return 52;
            log.WriteLine("repair=1");
            bool Guarded() => !run.IsCompleted && failure == null && Route("1.1.1.1") == original &&
                TransportHost.FindAdapter(profile.TunnelName) is null or { OperationalStatus: OperationalStatus.Down };
            for (int i = 0; i < 20 && !Guarded(); i++) await Task.Delay(150, end.Token);
            if (!Guarded()) return 53;
            var tcp = await Denied(log, false, end.Token);
            if (!Guarded()) return 53;
            var udp = await Denied(log, true, end.Token, await lost.Task);
            if (!tcp || !udp || !Guarded()) return 53;
            log.WriteLine("guard_held=1");
            return 0;
        }

        int result = 43;
        try
        {
            var signal = await Task.WhenAny(ready.Task, run).WaitAsync(end.Token);
            if (signal == run) Observe(await run);
            if (signal == ready.Task && await ready.Task && initialFilter != 0)
            {
                log.WriteLine("broker=running wfp=attached");
                var adapter = TransportHost.FindAdapter(profile.TunnelName) ?? throw new NetworkInformationException();
                var index = adapter.GetIPProperties().GetIPv4Properties().Index;
                for (int i = 0; i < 25 && Route("1.1.1.1") != index; i++) await Task.Delay(200, end.Token);
                bool routed = Route("1.1.1.1") == index && Route("9.9.9.9") == index && index != original;
                log.WriteLine($"tun_route={Convert.ToInt32(routed)} if_tun={index}");
                result = 44;
                if (routed)
                {
                    result = 45;
                    var ip = await ExitCheck.ReadAsync(null, end.Token);
                    bool exitOk = profile.Engine == Engine.Xray ? !ip.Equals(before) : ip.Equals(IPAddress.Parse(address));
                    log.WriteLine($"https=1 exit_expected={Convert.ToInt32(exitOk)}");
                    result = 46;
                    using var dns = CancellationTokenSource.CreateLinkedTokenSource(end.Token);
                    dns.CancelAfter(TimeSpan.FromSeconds(12));
                    var answers = await Dns.GetHostAddressesAsync("one.one.one.one", AddressFamily.InterNetwork, dns.Token);
                    bool resolved = answers.Length > 0 && answers.All(Networks.IsPublic);
                    bool stable = Route("1.1.1.1") == index && !run.IsCompleted && failure == null;
                    log.WriteLine($"dns={Convert.ToInt32(resolved)} stable={Convert.ToInt32(stable)}");
                    if (exitOk && resolved && stable)
                    {
                        if (web)
                        {
                            result = 63;
                            using var http = new HttpClient(new SocketsHttpHandler
                            {
                                UseProxy = false, UseCookies = false, AllowAutoRedirect = false
                            }) { Timeout = TimeSpan.FromSeconds(15) };
                            async Task<bool> Google(string path, HttpStatusCode expected)
                            {
                                using var query = new HttpRequestMessage(HttpMethod.Get, "https://www.google.com/" + path)
                                {
                                    Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower
                                };
                                using var response = await http.SendAsync(query, HttpCompletionOption.ResponseHeadersRead, end.Token);
                                log.WriteLine($"google={(int)response.StatusCode} http={response.Version}");
                                return response.StatusCode == expected && response.Version.Major is 1 or 2 &&
                                    Route("1.1.1.1") == index && Route("9.9.9.9") == index && !run.IsCompleted && failure == null;
                            }
                            if (await Google("generate_204", HttpStatusCode.NoContent) &&
                                await Google("", HttpStatusCode.OK)) result = 0;
                        }
                        else if (!transfer && !loss && !endurance && !recovery && !continuity) result = 0;
                        else
                        {
                            bool Routed() => Route("1.1.1.1") == index && Route("9.9.9.9") == index &&
                                !run.IsCompleted && failure == null;
                            result = 51;
                            var source = adapter.GetIPProperties().UnicastAddresses.Single(a =>
                                a.Address.AddressFamily == AddressFamily.InterNetwork &&
                                a.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred);
                            if (continuity)
                            {
                                result = 62;
                                bool Rejoining() => Interlocked.Read(ref repairTime) != 0;
                                int Changes() => Volatile.Read(ref interruptions);
                                bool SameTunnel() => Routed() && initialFilter != 0 &&
                                    TransportHost.FindAdapter(profile.TunnelName) is { OperationalStatus: OperationalStatus.Up } live &&
                                    live.Id == adapter.Id && live.GetIPProperties().GetIPv4Properties().Index == index;
                                if (await Endurance(log, SameTunnel, source.Address, ip, end.Token, Rejoining, Changes) &&
                                    SameTunnel() && !Rejoining() && Changes() == Volatile.Read(ref restoredMedia))
                                {
                                    log.WriteLine($"same_tunnel=1 repairs={Changes()}");
                                    result = 0;
                                }
                            }
                            else if (endurance)
                            {
                                result = 58;
                                if (await Endurance(log, Routed, source.Address, ip, end.Token)) result = 0;
                            }
                            else if (await LabDns.Probe(source.Address, Routed, log, end.Token))
                            {
                                if (recovery)
                                {
                                    result = 54;
                                    result = await ProbeRecovery(Routed, ip);
                                }
                                else if (loss)
                                {
                                    result = 52;
                                    result = await ProbeLoss(Routed);
                                }
                                else
                                {
                                    result = 50;
                                    if (await Transfer(log, Routed, ip, end.Token)) result = 0;
                                }
                            }
                        }
                    }
                }
            }
        }
        catch (Exception e) { log.WriteLine("test_error=" + e.GetType().Name); }
        finally
        {
            end.Cancel();
            try
            {
                var final = await run.WaitAsync(TimeSpan.FromSeconds(24));
                if (final.Stage == ConnectionStage.Failed) Observe(final);
            }
            catch (Exception e) { log.WriteLine("stop_error=" + e.GetType().Name); result = 47; }
            if (failure != null)
            {
                log.WriteLine(failure);
                if (result == 0) result = 43;
            }
        }
        bool restored = false;
        for (int i = 0; i < 60; i++)
        {
            var remaining = TransportHost.FindAdapter(profile.TunnelName);
            uint after = Route("1.1.1.1");
            // PnP can retain an inactive Wintun object until this test process
            // leaves. Require the physical route, a down/absent tunnel, and
            // independently verify egress below. Report the PnP state as well.
            restored = (remaining == null || remaining.OperationalStatus == OperationalStatus.Down) &&
                after == original && Route("9.9.9.9") == secondRoute;
            if (i is 0 or 20 or 59 || restored)
                log.WriteLine($"if_after={after} adapter_after={remaining?.OperationalStatus.ToString() ?? "None"}");
            if (restored) break;
            await Task.Delay(250);
        }
        log.WriteLine($"restored={Convert.ToInt32(restored)}");
        try
        {
            using var check = new CancellationTokenSource(TimeSpan.FromSeconds(14));
            var outside = await ExitCheck.ReadAsync(null, check.Token);
            log.WriteLine($"after_https=1 original_exit={Convert.ToInt32(outside.Equals(before))}");
            if (!outside.Equals(before)) return 49;
        }
        catch (Exception) { log.WriteLine("after_https=0"); return 49; }
        return restored ? result : 48;
    }

    // Explicit --lab-loss only. A timeout, routing failure, or refused
    // connection is inconclusive. Require WSAEACCES or the exact WFP drop.
    private static async Task<bool> Denied(TextWriter log, bool udp, CancellationToken ct, ulong dnsFilter = 0)
    {
        string kind = udp ? "udp53" : "tcp443";
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(udp ? 10 : 4));
        using var socket = new Socket(AddressFamily.InterNetwork, udp ? SocketType.Dgram : SocketType.Stream,
            udp ? ProtocolType.Udp : ProtocolType.Tcp);
        var start = DateTimeOffset.UtcNow;
        try
        {
            await socket.ConnectAsync(IPAddress.Parse("1.1.1.1"), udp ? 53 : 443, limit.Token);
            if (udp) await socket.SendAsync(LabDns.Question(), SocketFlags.None, limit.Token);
        }
        catch (SocketException e)
        {
            log.WriteLine($"{kind}_socket={e.SocketErrorCode}");
            return e.SocketErrorCode == SocketError.AccessDenied;
        }
        if (!udp)
        {
            log.WriteLine("tcp443_allowed=1");
            return false;
        }
        // A successful UDP send can coexist with a local classify-drop.
        // Keep the socket and broker alive until the exact event is read.
        if (socket.LocalEndPoint is IPEndPoint source &&
            await LabDrop.WasBlocked(source.Port, dnsFilter, start, limit.Token))
        {
            log.WriteLine("udp53_wfp_drop=1");
            return true;
        }
        log.WriteLine("udp53_unconfirmed=1");
        return false;
    }

    // Measure both the first DNS datagram and any retry. Recheck the HTTPS
    // exit across several minutes of idle intervals and then transfer data.
    private static async Task<bool> Endurance(TextWriter log, Func<bool> routed, IPAddress source, IPAddress exit,
        CancellationToken ct, Func<bool>? repairing = null, Func<int>? changes = null)
    {
        var time = System.Diagnostics.Stopwatch.StartNew();
        int dnsOk = 0, httpsOk = 0;
        int rounds = repairing == null ? 17 : 25;
        async Task<bool> Online()
        {
            long start = Environment.TickCount64;
            while (repairing?.Invoke() == true)
            {
                if (!routed() || Environment.TickCount64 - start > 45000) return false;
                await Task.Delay(250, ct);
            }
            return routed();
        }
        for (int i = 0; i < rounds; i++)
        {
            var delay = TimeSpan.FromSeconds(i * 15) - time.Elapsed;
            if (delay > TimeSpan.Zero) await Task.Delay(delay, ct);
            if (!await Online()) return false;
            long start = time.ElapsedMilliseconds;
            int before = changes?.Invoke() ?? 0;
            bool answered = await LabDns.Probe(source, routed, log, ct);
            if (!answered && changes != null && before != changes() && await Online())
            {
                log.WriteLine("repeat_dns_after_repair=1");
                answered = await LabDns.Probe(source, routed, log, ct);
            }
            if (answered) dnsOk++;
            log.WriteLine($"sample={i + 1} dns_elapsed_ms={time.ElapsedMilliseconds - start}");
            if (!await Online()) return false;
            if (i % 4 == 0)
            {
                if (!(await ExitCheck.ReadAsync(null, ct)).Equals(exit) || !routed()) return false;
                httpsOk++;
                log.WriteLine($"verified_exit={httpsOk} elapsed_s={(int)time.Elapsed.TotalSeconds}");
            }
        }
        log.WriteLine($"dns_replies={dnsOk} samples={rounds} https_replies={httpsOk}");
        return await Transfer(log, routed, exit, ct) && dnsOk == rounds && httpsOk == 1 + (rounds - 1) / 4 && routed();
    }

    // Explicit transfer and continuity checks only. No local files, cookies, proxies or redirects.
    private static async Task<bool> Transfer(TextWriter log, Func<bool> routed, IPAddress exit, CancellationToken ct)
    {
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseCookies = false, UseProxy = false, AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(10), MaxResponseHeadersLength = 32
        }) { Timeout = TimeSpan.FromSeconds(48), MaxResponseContentBufferSize = 65536 };
        var buffer = new byte[8192];
        foreach (int size in new[] { 65536, 262144, 1048576 })
        {
            if (!routed()) return false;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            using var response = await http.GetAsync($"https://speed.cloudflare.com/__down?bytes={size}",
                HttpCompletionOption.ResponseHeadersRead, ct);
            response.EnsureSuccessStatusCode();
            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            int total = 0;
            while (total <= size)
            {
                int n = await stream.ReadAsync(buffer, ct);
                if (n == 0) break;
                total += n;
            }
            log.WriteLine($"download={total} duration_ms={clock.ElapsedMilliseconds}");
            if (total != size || !routed()) return false;
        }
        using var content = new ByteArrayContent(new byte[32768]);
        using var sent = await http.PostAsync("https://speed.cloudflare.com/__up", content, ct);
        log.WriteLine($"upload_status={(int)sent.StatusCode}");
        if (!sent.IsSuccessStatusCode || !routed()) return false;
        using var second = await http.GetAsync("https://www.google.com/generate_204", ct);
        log.WriteLine($"google_status={(int)second.StatusCode}");
        bool same = (await ExitCheck.ReadAsync(null, ct)).Equals(exit) && routed();
        log.WriteLine($"same_exit={Convert.ToInt32(same)}");
        return same && second.StatusCode == HttpStatusCode.NoContent;
    }
}
