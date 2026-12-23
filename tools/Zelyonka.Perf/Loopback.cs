using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static Zelyonka.Perf.Program;

namespace Zelyonka.Perf;

internal static class Loopback
{
    private sealed class LocalProxy(Uri uri, NetworkCredential auth) : IWebProxy
    {
        public ICredentials? Credentials { get; set; } = auth;
        public Uri GetProxy(Uri destination) => uri;
        public bool IsBypassed(Uri host) => false;
    }

    private static readonly byte[] Body = RandomNumberGenerator.GetBytes(64 * 1024);
    private static readonly byte[] Reply = Encoding.ASCII.GetBytes(
        $"HTTP/1.1 200 OK\r\nContent-Length: {Body.Length}\r\nConnection: close\r\n\r\n");
    private static readonly byte[] KeepAlive = Encoding.ASCII.GetBytes(
        $"HTTP/1.1 200 OK\r\nContent-Length: {Body.Length}\r\nConnection: keep-alive\r\n\r\n");

    // A localhost-only origin, serialized deliberately so no request can be
    // counted twice. Each response travels across an authenticated SOCKS socket.
    private static async Task Serve(TcpListener target, int count, CancellationToken ct)
    {
        using var remote = await target.AcceptTcpClientAsync(ct);
        using var stream = remote.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, false, 2048, true);
        for (int request = 0; request < count; ++request)
        {
            Require((await reader.ReadLineAsync(ct))?.StartsWith("GET /fixture ", StringComparison.Ordinal) == true, "method");
            for (int i = 0; ; ++i)
            {
                if (i == 32) throw new InvalidDataException();
                string? line = await reader.ReadLineAsync(ct);
                Require(line != null && !line.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase), "header");
                if (line!.Length == 0) break;
            }
            await stream.WriteAsync(request == count - 1 ? Reply : KeepAlive, ct);
            await stream.WriteAsync(Body, ct);
        }
    }

    private static async Task Request(HttpClient client, TcpListener target, CancellationToken ct, int count = 1)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(8 + count / 5));
        var receive = Serve(target, count, deadline.Token);
        try
        {
            for (int i = 0; i < count; ++i)
            {
                if (i != 0) await Task.Delay(50, deadline.Token);
                var response = await client.GetByteArrayAsync("fixture", deadline.Token);
                Require(response.AsSpan().SequenceEqual(Body), "payload");
            }
        }
        finally
        {
            await deadline.CancelAsync();
            await receive;
        }
    }

    private static object Footprint(Process self, Process engine)
    {
        self.Refresh();
        engine.Refresh();
        return new
        {
            processes = 2,
            hostMiB = Rounded(self.WorkingSet64 / 1048576d),
            xrayMiB = Rounded(engine.WorkingSet64 / 1048576d),
            managedHeapMiB = Rounded(GC.GetTotalMemory(false) / 1048576d),
            hostPrivateMiB = Rounded(self.PrivateMemorySize64 / 1048576d),
            xrayPrivateMiB = Rounded(engine.PrivateMemorySize64 / 1048576d),
            generation2 = GC.CollectionCount(2),
            combinedPrivateMiB = Rounded((self.PrivateMemorySize64 + engine.PrivateMemorySize64) / 1048576d),
            handles = self.HandleCount + engine.HandleCount
        };
    }

    private static string Config(LocalBridge proxy, int targetPort) => JsonSerializer.Serialize(new
    {
        log = new { loglevel = "none" },
        inbounds = new[] { new { listen = "127.0.0.1", port = proxy.Port, protocol = "socks",
            settings = new { auth = "password", udp = false, accounts = new[] { new { user = proxy.User, pass = proxy.Password } } } } },
        outbounds = new[] { new { protocol = "freedom", settings = new { redirect = "127.0.0.1:" + targetPort } } }
    });

    // Outside timed measurements, exercise cancellation with a live worker and
    // loss of either listener in a multi-worker job. Only this fixture's own
    // hidden processes can receive an interrupt. No adapter is created.
    private static async Task CheckFailures(CoreKit kit, Profile profile, int targetPort,
        Func<LocalBridge> free, List<string> checks, CancellationToken token)
    {
        var type = Desktop("TransportHost");
        var workers = type.GetField("children", Instance)!;
        var interrupt = type.GetMethod("InterruptOnlyThisConsole", System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Static)!.CreateDelegate<Func<Process, bool>>();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            await kit.ValidateAsync(Engine.Xray, "{", new CancellationToken(true));
            throw new InvalidDataException("pre-canceled validation");
        }
        catch (OperationCanceledException) { checks.Add("pre-canceled validation"); }
        try
        {
            await kit.ValidateAsync(Engine.Xray, "{", limit.Token);
            throw new InvalidDataException("invalid JSON accepted");
        }
        catch (ClientException) { checks.Add("invalid JSON rejected"); }
        var canceled = free();
        await using (var host = (IAsyncDisposable)Construct(type, kit, null))
        {
            var ready = Method<Func<Func<bool>, TimeSpan, string, CancellationToken, bool, bool, Task>>(host, "RequireReady");
            try
            {
                await ready(() => false, TimeSpan.FromMilliseconds(35), "timeout", limit.Token, true, false);
                throw new InvalidDataException("readiness timeout");
            }
            catch (ClientException ex) when (ex.Message == "timeout") { checks.Add("readiness timeout"); }
            // A transient SOCKS listener is insufficient to mark a meeting ready.
            int samples = 0;
            using (var probe = CancellationTokenSource.CreateLinkedTokenSource(limit.Token))
            {
                probe.CancelAfter(500);
                try
                {
                    await ready(() => ++samples > 0, TimeSpan.FromSeconds(4), "timeout", probe.Token, true, true);
                    throw new InvalidDataException("premature meeting readiness");
                }
                catch (OperationCanceledException) when (probe.IsCancellationRequested && !limit.IsCancellationRequested)
                {
                    Require(samples == 1, "meeting stability sample");
                    checks.Add("canceled meeting readiness");
                }
            }
            var start = Method<Func<Profile, string, int, CancellationToken, AlternateTun?, Task>>(host, "StartXray");
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(limit.Token);
            var pending = start(profile, Config(canceled, targetPort), canceled.Port, cancel.Token, null);
            Require(workers.GetValue(host) is List<Process> { Count: 1 }, "worker started");
            await cancel.CancelAsync();
            try { await pending; throw new InvalidDataException("canceled handshake"); }
            catch (OperationCanceledException) when (!limit.IsCancellationRequested) { }
        }
        checks.Add("canceled handshake releases listener");

        var first = free();
        await using (var host = (IAsyncDisposable)Construct(type, kit, null))
        {
            var start = Method<Func<Profile, string, int, CancellationToken, AlternateTun?, Task>>(host, "StartXray");
            await start(profile, Config(first, targetPort), first.Port, limit.Token, null);
            var second = free();
            await start(profile, Config(second, targetPort), second.Port, limit.Token, null);
            var children = (List<Process>)workers.GetValue(host)!;
            Require(children.Count == 2, "nested workers");
            var watch = Method<Func<Profile, CancellationToken, Func<bool, Task>?, Task>>(host, "Supervise");
            var monitored = watch(profile, limit.Token, null);
            Require(interrupt(children[0]), "private interrupt");
            try { await monitored; throw new InvalidDataException("missing worker not detected"); }
            catch (ClientException) when (children[0].HasExited && !children[1].HasExited) { }
        }
        checks.Add("worker loss detected and sibling released");
    }

    internal static async Task<object> Run(CoreKit kit, int seconds, int rounds)
    {
        using var self = Process.GetCurrentProcess();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90 + seconds + 35 * rounds));
        using var target = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        target.Start(4);
        int targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
        var hostType = Desktop("TransportHost");
        var reserve = hostType.GetMethod("NewBridge", System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Static)!.CreateDelegate<Func<int, LocalBridge>>();
        var verify = hostType.GetMethod("RequirePort", System.Reflection.BindingFlags.NonPublic |
            System.Reflection.BindingFlags.Static)!.CreateDelegate<Action<int>>();
        LocalBridge FreeSocket()
        {
            // Before 1.0, ephemeral TCP selection didn't exclude a busy UDP
            // port. Retry only fixture setup. Never retry a failed app launch.
            for (int attempt = 0; ; ++attempt)
            {
                var candidate = reserve(targetPort);
                try { verify(candidate.Port); return candidate; }
                catch (ClientException) when (attempt < 7) { }
            }
        }
        var profile = new Profile { Engine = Engine.Xray, Access = AccessMode.LocalProxy };
        var connections = new List<double>();
        var launches = new List<double>();
        var releases = new List<double>();
        var exits = new List<int>();
        var elapsed = new Stopwatch();
        int received = 0;
        var milestones = new List<object>();
        var reconnectSamples = new List<object>();
        double cpu = 0, actual = 0;
        int batch = seconds >= 300 ? 100 : 1;
        double? retainedBeforeMiB = null, retainedAfterMiB = null;
        int handlesBefore = self.HandleCount;
        int checkedExits = 0;
        var checks = new List<string>();
        var owner = Desktop("ListenerOwner").GetMethod("IsReady")!.CreateDelegate<Func<int, int, bool>>();
        Require(owner(targetPort, Environment.ProcessId), "fixture owner");
        try { owner(targetPort, -1); throw new InvalidDataException("accepted foreign owner"); }
        catch (ClientException) { }
        try { verify(targetPort); throw new InvalidDataException("accepted occupied port"); }
        catch (ClientException) { }
        Require(owner(targetPort, Environment.ProcessId), "occupied port still belongs to original process");
        checks.Add("ownership and occupied port");
        for (int round = 0; round < rounds; ++round)
        {
            var proxy = FreeSocket();
            string config = Config(proxy, targetPort);
            using var http = new HttpClient(new SocketsHttpHandler
            {
                UseProxy = true,
                Proxy = new LocalProxy(new Uri("socks5://127.0.0.1:" + proxy.Port), new NetworkCredential(proxy.User, proxy.Password)),
                UseCookies = false,
                AllowAutoRedirect = false,
                MaxConnectionsPerServer = 1
            }) { BaseAddress = new Uri($"http://127.0.0.1:{targetPort}/"), MaxResponseContentBufferSize = Body.Length };
            Process? monitor = null;
            try
            {
                var timer = Stopwatch.StartNew();
                await kit.ValidateAsync(Engine.Xray, config, timeout.Token);
                await using (var host = (IAsyncDisposable)Construct(hostType, kit, null))
                {
                    var launched = timer.Elapsed.TotalMilliseconds;
                    var start = Method<Func<Profile, string, int, CancellationToken, AlternateTun?, Task>>(host, "StartXray");
                    if (round == 0)
                    {
                        try
                        {
                            await start(profile, config, proxy.Port, new CancellationToken(true), null);
                            throw new InvalidDataException("canceled start");
                        }
                        catch (OperationCanceledException) { }
                        Require(hostType.GetField("children", Instance)!.GetValue(host) is List<Process> { Count: 0 },
                            "canceled start launched a child");
                        checks.Add("canceled start has no child");
                    }
                    await start(profile, config, proxy.Port, timeout.Token, null);
                    Require(hostType.GetField("children", Instance)!.GetValue(host) is List<Process> { Count: 1 }, "unexpected children");
                    var engine = ((List<Process>)hostType.GetField("children", Instance)!.GetValue(host)!).Single();
                    monitor = Process.GetProcessById(engine.Id);
                    _ = monitor.SafeHandle; // Pin this instance across PID reuse and disposal.
                    await Request(http, target, timeout.Token);
                    connections.Add(Rounded(timer.Elapsed.TotalMilliseconds));
                    launches.Add(Rounded(timer.Elapsed.TotalMilliseconds - launched));
                    if (round == rounds - 1)
                    {
                        using var supervision = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                        var supervise = Method<Func<Profile, CancellationToken, Func<bool, Task>?, Task>>(host, "Supervise");
                        var monitorTask = supervise(profile, supervision.Token, null);
                        // Force collections only outside the timed long run to
                        // distinguish retained memory from temporary allocations.
                        if (batch > 1) retainedBeforeMiB = Rounded(GC.GetTotalMemory(true) / 1048576d);
                        TimeSpan begin = self.TotalProcessorTime + engine.TotalProcessorTime;
                        elapsed.Restart();
                        while (elapsed.Elapsed < TimeSpan.FromSeconds(seconds))
                        {
                            if (received % 100 == 0) milestones.Add(Footprint(self, engine));
                            // Reuse connections in a long soak. Thousands of
                            // TIME_WAIT sockets would distort a live machine.
                            int take = Math.Clamp((int)((seconds - elapsed.Elapsed.TotalSeconds) * 16), 1, batch);
                            await Request(http, target, timeout.Token, take);
                            received += take;
                            // Fixed cadence avoids unbounded load and ephemeral port exhaustion.
                            await Task.Delay(50, timeout.Token);
                        }
                        actual = Rounded(elapsed.Elapsed.TotalSeconds);
                        cpu = Rounded((self.TotalProcessorTime + engine.TotalProcessorTime - begin).TotalSeconds * 100 / actual);
                        milestones.Add(Footprint(self, engine));
                        if (batch > 1) retainedAfterMiB = Rounded(GC.GetTotalMemory(true) / 1048576d);
                        await supervision.CancelAsync();
                        try { await monitorTask; throw new InvalidDataException("supervision returned unexpectedly"); }
                        catch (OperationCanceledException) when (!timeout.IsCancellationRequested) { }
                        checks.Add("session supervision cancels cleanly");
                    }
                    timer.Restart();
                }
                releases.Add(Rounded(timer.Elapsed.TotalMilliseconds));
                Require(monitor.HasExited, "child exit");
                exits.Add(monitor.ExitCode);
                Require(monitor.ExitCode == 0, "graceful exit");
                var listeners = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
                Require(!listeners.Any(e => e.Port == proxy.Port &&
                    (e.Address.Equals(IPAddress.Loopback) || e.Address.Equals(IPAddress.Any))), "listener cleanup");
                ++checkedExits;
            }
            finally { monitor?.Dispose(); }
            if (rounds >= 10 && (round + 1) % 10 == 0)
            {
                self.Refresh();
                reconnectSamples.Add(new { completed = round + 1, handles = self.HandleCount,
                    privateMiB = Rounded(self.PrivateMemorySize64 / 1048576d),
                    managedMiB = Rounded(GC.GetTotalMemory(false) / 1048576d) });
            }
        }
        if (rounds >= 3)
        {
            // A single busy run is possible. Consecutive 3.5 s timeouts on
            // reconnect mean the next worker inherited ignored interrupts.
            Require(releases.Skip(1).Any(ms => ms < 3500), "repeated forced-shutdown timeout");
            checks.Add("repeated graceful shutdown");
        }
        await CheckFailures(kit, profile, targetPort, FreeSocket, checks, timeout.Token);
        Require(owner(targetPort, Environment.ProcessId), "origin listener intact");
        self.Refresh();
        return new
        {
            rounds, checkedExits, exits, checks, connectMs = connections, launchMs = launches, closeMs = releases,
            requests = received, duration = actual, MiB = Rounded(received * Body.Length / 1048576d),
            batch, retainedBeforeMiB, retainedAfterMiB,
            oneCpuPercent = cpu, handlesBefore, handlesAfter = self.HandleCount, milestones, reconnectSamples
        };
    }
}
