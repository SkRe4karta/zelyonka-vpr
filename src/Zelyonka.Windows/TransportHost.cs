using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Zelyonka.Windows;

// Xray receives JSON on stdin. The olcRTC CLI accepts a path, so pass a private,
// one-shot named pipe and verify the actual reader before writing the room key.
internal sealed class TransportHost : IAsyncDisposable
{
    private readonly SafeFileHandle job;
    private readonly List<Process> children = [];
    private readonly List<FileStream> locks = [];
    private Process? meeting;
    private NativeTun? nativeTun;
    private readonly MeetingSignals signals = new();
    private Task? observations;
    private int meetingPort;
    private readonly List<ListenerOwner.Binding> listeners = [];
    private readonly CoreKit kit;
    private readonly LabSignals? metrics;
    private readonly List<Task> collectors = [];
    internal bool Exited => children.Any(p => p.HasExited) || nativeTun?.Exited == true;
    internal bool MeetingReady => meeting != null && !meeting.HasExited && ListenerOwner.IsReady(meetingPort, meeting.Id);
    internal TransportHost(CoreKit cores, LabSignals? diagnostic = null)
    {
        kit = cores;
        metrics = diagnostic;
        job = CreateJobObjectW(0, null);
        var limits = new ExtendedLimits { Basic = new BasicLimits { Flags = 0x2000 } };
        if (job.IsInvalid || !SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<ExtendedLimits>()))
        {
            job.Dispose();
            throw new ClientException("Windows не создала изолированную группу процессов.");
        }
    }
    private Process Start(string name, params string[] args) => StartCore(name, false, 0, args);
    private Process StartCore(string name, bool recoveryDns, uint uplink, params string[] args)
    {
        locks.Add(kit.OpenVerified(name));
        var info = kit.StartInfo(name, args);
        if (recoveryDns && name == CoreKit.Guest)
            info.Environment["ZV_TELEMOST_RECOVERY_DOH"] = "1";
        if (uplink != 0 && name == CoreKit.Guest)
            info.Environment["ZV_TELEMOST_UPLINK"] = uplink.ToString(System.Globalization.CultureInfo.InvariantCulture);
        // Keep the core's console private and invisible, including in an SSH session.
        info.CreateNoWindow = true;
        info.WindowStyle = ProcessWindowStyle.Hidden;
        var child = Process.Start(info) ?? throw new ClientException("Ядро не запустилось.");
        if (!AssignProcessToJobObject(job, child.SafeHandle))
        {
            try
            {
                if (!child.HasExited)
                    child.Kill();
            }
            finally { child.Dispose(); }
            throw new ClientException("Ядро не удалось привязать к сеансу. Запуск остановлен.");
        }
        children.Add(child);
        collectors.Add(metrics?.Collect(child.StandardOutput.BaseStream) ?? Drain(child.StandardOutput.BaseStream));
        if (name is CoreKit.Rtc or CoreKit.Guest)
        {
            meeting = child;
            observations = metrics?.Collect(child.StandardError.BaseStream) ?? signals.ObserveAsync(child.StandardError.BaseStream);
            collectors.Add(observations);
        }
        else
            collectors.Add(metrics?.Collect(child.StandardError.BaseStream) ?? Drain(child.StandardError.BaseStream));
        return child;
    }
    private static async Task Drain(Stream source)
    {
        // Keep only a small private buffer per pipe. Discard output without
        // copying it into a second stream or retaining it in the shared pool.
        byte[] buffer = new byte[8192];
        try { while (await source.ReadAsync(buffer).ConfigureAwait(false) != 0) { } }
        catch (Exception e) when (e is IOException or ObjectDisposedException) { }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }
    internal static LocalBridge NewBridge(int except)
    {
        for (int i = 0; i < 8; i++)
        {
            using var reservation = new TcpListener(IPAddress.Loopback, 0);
            reservation.ExclusiveAddressUse = true;
            reservation.Start(1);
            int port = ((IPEndPoint)reservation.LocalEndpoint).Port;
            if (port == except) continue;
            // Windows allocates ephemeral TCP and UDP ports independently.
            // A TCP-only reservation can leave a newly chosen port unusable
            // for the proxy's companion UDP listener.
            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };
            try { udp.Bind(new IPEndPoint(IPAddress.Loopback, port)); }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied) { continue; }
            return LocalBridge.Ephemeral(port);
        }
        throw new ClientException("Нет доступного локального порта для olcRTC.");
    }
    internal static void RequirePort(int port)
    {
        try
        {
            using var tcp = new TcpListener(IPAddress.Loopback, Validate.Port(port.ToString()));
            tcp.ExclusiveAddressUse = true;
            tcp.Start(1);
            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };
            udp.Bind(new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (SocketException) { throw new ClientException($"Порт {port} занят. Измените его в разделе «DNS и сеть»."); }
    }
    internal async Task StartRtc(Profile profile, LocalBridge bridge, CancellationToken cancel, Profile? wire = null, int reserved = 0,
        bool recoveryDns = false, uint uplink = 0)
    {
        cancel.ThrowIfCancellationRequested();
        var options = profile.Rtc ?? throw new ClientException("Проверьте параметры встречи.");
        LocalBridge socks = bridge;
        (Profile Profile, string Json)? inner = null;
        if (options.Guest)
        {
            GuestChannel.RequirePair(profile, wire);
            bridge = NewBridge(socks.Port);
            if (bridge.Port == reserved) throw new ClientException("Совпали локальные порты. Подключитесь ещё раз.");
            RequirePort(bridge.Port);
            inner = GuestChannel.Build(profile, wire!, socks, bridge.Port);
            await kit.ValidateAsync(Engine.WireGuard, inner.Value.Json, cancel);
        }
        string name = "zv-room-" + Guid.NewGuid().ToString("N");
        using var pipe = new NamedPipeServerStream(name, PipeDirection.Out, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly, 0, 8192);
        var process = StartCore(CoreKit.MeetingFile(profile), recoveryDns, uplink, @"\\.\pipe\" + name);
        meetingPort = bridge.Port;
        listeners.Add(new(meetingPort, process.Id));
        if (uplink == 0) process.StandardInput.Close();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            await pipe.WaitForConnectionAsync(timeout.Token);
            if (!ChannelIdentity.ClientIs(pipe, process.Id))
                throw new ClientException("Конфигурацию запросил посторонний процесс.");
            string text = RtcConfig.Build(options, bridge);
            if (metrics != null) text = text.Replace("\"debug\": false", "\"debug\": true", StringComparison.Ordinal);
            var config = Encoding.UTF8.GetBytes(text);
            try
            {
                await pipe.WriteAsync(config, timeout.Token);
                await pipe.FlushAsync(timeout.Token);
            }
            finally { CryptographicOperations.ZeroMemory(config); }
            pipe.Close();
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        {
            throw new ClientException("Ядро не прочитало параметры встречи.");
        }
        await RequireReady(() => ListenerOwner.IsReady(bridge.Port, process.Id), TimeSpan.FromSeconds(70),
            options.Guest ? "Второй гость Телемоста не ответил. Сверьте ключ, встречу и службу на VPS." :
            "Не удалось открыть канал olcRTC. Проверьте встречу и сервер.", cancel, stableMeeting: !options.Guest);
        if (inner is { } wg)
            await StartXray(wg.Profile, metrics == null ? wg.Json : LabSignals.DebugJson(wg.Json), socks.Port, cancel);
    }
    // The guest cannot attempt in-place re-entry before both the preflight
    // and the WFP transaction complete. No command listener is opened.
    internal void AuthorizeRejoin(int retries)
    {
        if (meeting == null || meeting.HasExited)
            throw new ClientException("Соединение с Телемостом закрылось при запуске.");
        using var input = meeting.StandardInput;
        if (retries is >= 1 and <= 10)
        {
            input.BaseStream.Write([(byte)'R', (byte)retries]);
            input.BaseStream.Flush();
        }
    }

    internal async Task StartXray(Profile profile, string json, int port, CancellationToken cancel, AlternateTun? capture = null)
    {
        cancel.ThrowIfCancellationRequested();
        bool adapter = profile.Access == AccessMode.Adapter;
        if (profile.SeparateTun != (capture != null))
            throw new ClientException("Для этого режима TUN нужен запуск из главного окна.");
        if (adapter)
        {
            locks.Add(kit.OpenVerified(CoreKit.Wintun));
            if (FindAdapter(profile.TunnelName) != null)
                throw new ClientException("Адаптер с таким именем уже существует. Подключение остановлено.");
        }
        else
            RequirePort(port);
        if (capture != null) RequirePort(capture.Socks.Port);
        cancel.ThrowIfCancellationRequested();
        var child = Start(CoreKit.EngineFile(profile.Engine), "run", "-format", "json", "-config", "stdin:");
        // Even cancellation while sending stdin must wait for our listener
        // to disappear before a reconnect can safely reuse this port.
        int proxyPort = capture?.Socks.Port ?? (adapter ? 0 : port);
        if (proxyPort != 0) listeners.Add(new(proxyPort, child.Id));
        await CoreKit.SendConfigAsync(child, json, cancel);
        if (capture != null)
        {
            await RequireReady(() => ListenerOwner.IsReady(proxyPort, child.Id), TimeSpan.FromSeconds(15),
                "Не удалось запустить внутренний SOCKS5 для TUN.", cancel, localListener: true);
            if (capture.SingBoxConfig is { } config)
            {
                var sing = Start(CoreKit.SingBox, "run", "-c", "stdin");
                await CoreKit.SendConfigAsync(sing, config, cancel);
            }
            else
            {
                locks.Add(kit.OpenVerified(CoreKit.Tun2Proxy));
                nativeTun = new NativeTun(kit, capture);
            }
        }
        await RequireReady(() => adapter ? FindAdapter(profile.TunnelName)?.OperationalStatus == OperationalStatus.Up : ListenerOwner.IsReady(port, child.Id),
            TimeSpan.FromSeconds(30), adapter ? "Не удалось запустить TUN. Проверьте права и Wintun." : "Не удалось создать локальный прокси.",
            cancel, localListener: !adapter);
    }
    [DllImport("iphlpapi.dll")]
    private static extern uint GetBestInterface(uint address, out uint index);

    internal static uint RouteIPv4(string destination)
    {
        var address = IPAddress.Parse(destination);
        if (address.AddressFamily != AddressFamily.InterNetwork ||
            GetBestInterface(BitConverter.ToUInt32(address.GetAddressBytes()), out uint index) != 0 || index == 0)
            throw new NetworkInformationException();
        return index;
    }

    // Ask before the tunnel exists, including after a retry. The index is
    // used by the guest's own HTTPS and WebSocket connections only.
    internal static uint GuestUplink(string upstream, string tunnel)
    {
        var index = upstream == "auto" ? RouteIPv4("1.1.1.1") :
            (uint)(FindAdapter(upstream)?.GetIPProperties().GetIPv4Properties().Index ?? 0);
        if (index == 0 || NetworkInterface.GetAllNetworkInterfaces().All(n =>
            n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
            n.Name.Equals(tunnel, StringComparison.OrdinalIgnoreCase) ||
            !n.Supports(NetworkInterfaceComponent.IPv4) || n.GetIPProperties().GetIPv4Properties().Index != index))
            throw new ClientException("Сетевой интерфейс для Телемоста недоступен. Проверьте подключение к интернету.");
        return index;
    }

    internal static NetworkInterface? FindAdapter(string alias) => NetworkInterface.GetAllNetworkInterfaces()
        .FirstOrDefault(n => n.Name.Equals(alias, StringComparison.OrdinalIgnoreCase) && !AdapterSlot.Retired(n));
    private async Task CheckMeetingExit(CancellationToken cancel)
    {
        if (meeting?.HasExited == true && observations != null)
            await Task.WhenAny(observations, Task.Delay(1000, cancel));
        signals.RequireLive();
    }
    private async Task RequireReady(Func<bool> ready, TimeSpan timeout, string error, CancellationToken cancel,
        bool localListener = false, bool stableMeeting = false)
    {
        var clock = Stopwatch.StartNew();
        // Local SOCKS listeners generally bind within tens of milliseconds.
        // Keep the longer stability window for devices and remote meetings.
        int backoff = localListener ? 15 : 170;
        while (!Exited && clock.Elapsed < timeout)
        {
            cancel.ThrowIfCancellationRequested();
            signals.RequireLive();
            if (ready())
            {
                // olcRTC can lose the peer immediately after binding SOCKS.
                await Task.Delay(stableMeeting ? 1500 : localListener ? 80 : 320, cancel);
                signals.RequireLive();
                if (!Exited && ready())
                {
                    cancel.ThrowIfCancellationRequested();
                    return;
                }
            }
            await Task.Delay(backoff, cancel);
            backoff = Math.Min(170, backoff * 2);
        }
        cancel.ThrowIfCancellationRequested();
        await CheckMeetingExit(cancel);
        throw new ClientException(error);
    }
    internal async Task Supervise(Profile profile, CancellationToken cancel, Func<bool, Task>? changed = null)
    {
        int lost = 0, bridgeLost = 0;
        var expected = listeners.ToArray();
        bool reconnecting = false;
        int observed = signals.Interruptions;
        var recovery = new Stopwatch();
        while (!Exited)
        {
            await Task.Delay(1100, cancel);
            if (Exited) break;
            bridgeLost = ListenerOwner.AreReady(expected) ? 0 : bridgeLost + 1;
            if (bridgeLost >= 3)
                throw new ClientException(meeting != null ? "Локальный канал olcRTC закрылся." : "Локальный прокси остановлен.");
            if (meeting != null)
            {
                signals.RequireLive();
                if (meeting.HasExited)
                    break;
                // A short interruption can begin and end between samples.
                // Still verify HTTPS before declaring the recovered channel up.
                int current = signals.Interruptions;
                bool repair = signals.Repairing;
                if (!reconnecting && current != observed && changed != null)
                {
                    await changed(true);
                    reconnecting = true;
                }
                observed = current;
                if (repair && profile.Rtc is { Guest: false })
                {
                    recovery.Start();
                    if (recovery.Elapsed >= TimeSpan.FromSeconds(60))
                        throw new ClientException("Сервер olcRTC не подтвердил передачу данных за минуту.");
                }
                else recovery.Reset();
                if (repair != reconnecting && changed != null)
                    await changed(repair);
                reconnecting = repair;
            }
            if (profile.Access == AccessMode.Adapter)
            {
                lost = FindAdapter(profile.TunnelName)?.OperationalStatus == OperationalStatus.Up ? 0 : lost + 1;
                if (lost >= 3)
                    throw new ClientException("Адаптер остановлен.");
            }
        }
        await CheckMeetingExit(cancel);
        throw new ClientException("Сетевое ядро завершило работу.");
    }
    public async ValueTask DisposeAsync()
    {
        try
        {
            if (nativeTun != null) await nativeTun.DisposeAsync().ConfigureAwait(false);
            foreach (var child in children.AsEnumerable().Reverse())
            {
                try
                {
                    if (child.HasExited)
                        continue;
                    if (!InterruptOnlyThisConsole(child))
                        continue; // No signal was sent. The private job below owns termination.
                    using var timeout = new CancellationTokenSource(3500);
                    await child.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is OperationCanceledException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
        }
        finally
        {
            // Closing a kill-on-close job initiates termination. Windows can
            // retain the listening socket until the process handle is signaled,
            // especially in a noninteractive OpenSSH session with no console.
            job.Dispose();
            try
            {
                using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                foreach (var child in children)
                {
                    if (!child.HasExited)
                        await child.WaitForExitAsync(stop.Token).ConfigureAwait(false);
                }
                // On Windows a listening socket can disappear slightly later
                // than its process. Never kill a process that reused the port.
                await ListenerOwner.WaitForRelease(listeners.Select(binding => binding.Port).ToArray(), stop.Token).ConfigureAwait(false);
                if (collectors.Count > 0) await Task.WhenAll(collectors).WaitAsync(stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw new ClientException("Windows не подтвердила завершение ядра или освобождение локального порта.", false);
            }
            finally
            {
                foreach (var child in children)
                {
                    // We took ownership via the synchronous stream getters.
                    // Release all pipes now, including guest stdin kept open
                    // for reconnect control, before dropping process handles.
                    try { child.StandardInput.Dispose(); }
                    catch (IOException) { }
                    child.StandardOutput.Dispose();
                    child.StandardError.Dispose();
                    child.Dispose();
                }
                foreach (var file in locks)
                    file.Dispose();
            }
        }
    }
    private delegate bool ControlHandler(uint control);
    // A null handler sets an inheritable process flag. Subsequent cores would
    // then ignore Ctrl+C and reach the forced-shutdown timeout on every retry.
    // A registered callback is local to this process and its attached console.
    private static readonly ManualResetEventSlim InterruptReceived = new();
    private static readonly ControlHandler IgnoreInterrupt = control =>
    {
        if (control != 0) return false;
        InterruptReceived.Set();
        return true;
    };
    private static readonly Lock ConsoleGate = new();
    private static bool InterruptOnlyThisConsole(Process child)
    {
        lock (ConsoleGate)
        {
            // Only a private console consisting of this helper and its single
            // child is eligible. Never signal an inherited or shared console.
            if (child.HasExited || !AttachConsole((uint)child.Id))
                return false;
            try
            {
                var processes = new uint[4];
                if (GetConsoleProcessList(processes, 4) != 2 || !processes.Contains((uint)Environment.ProcessId) ||
                    !processes.Contains((uint)child.Id) || child.HasExited ||
                    !SetConsoleCtrlHandler(IgnoreInterrupt, true))
                    return false;
                InterruptReceived.Reset();
                if (!GenerateConsoleCtrlEvent(0, 0))
                    return false;
                // Delivery is asynchronous. FreeConsole resets the handler
                // table, so keep our callback registered until it runs.
                InterruptReceived.Wait(TimeSpan.FromSeconds(2));
                return true;
            }
            finally { FreeConsole(); }
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        public long ProcessTime, JobTime; public uint Flags; public nuint MinWorkingSet, MaxWorkingSet; public uint Active; public nuint Affinity; public uint Priority, Schedule;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        public BasicLimits Basic; public ulong Read, Write, Other, BytesRead, BytesWritten, BytesOther; public nuint Process, Job, PeakProcess, PeakJob;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern SafeFileHandle CreateJobObjectW(nint attrs, string? name);
    [DllImport("kernel32.dll")] private static extern bool SetInformationJobObject(SafeFileHandle h, int category, ref ExtendedLimits data, uint size);
    [DllImport("kernel32.dll")] private static extern bool AssignProcessToJobObject(SafeFileHandle h, SafeProcessHandle process);
    [DllImport("kernel32.dll")] private static extern bool GenerateConsoleCtrlEvent(uint type, uint group);
    [DllImport("kernel32.dll")] private static extern bool AttachConsole(uint id);
    [DllImport("kernel32.dll")] private static extern bool FreeConsole();
    [DllImport("kernel32.dll")] private static extern bool SetConsoleCtrlHandler(ControlHandler handler, bool add);
    [DllImport("kernel32.dll")] private static extern uint GetConsoleProcessList([Out] uint[] ids, uint count);
}
