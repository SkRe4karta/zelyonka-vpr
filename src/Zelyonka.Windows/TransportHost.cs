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
    private int proxyPort;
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
        info.CreateNoWindow = false;
        info.WindowStyle = ProcessWindowStyle.Hidden;
        var child = Process.Start(info) ?? throw new ClientException("Ядро не запустилось.");
        if (!AssignProcessToJobObject(job, child.SafeHandle))
        {
            if (!child.HasExited)
                child.Kill();
            child.Dispose();
            throw new ClientException("Ядро не удалось привязать к сеансу. Запуск остановлен.");
        }
        children.Add(child);
        if (metrics != null)
            collectors.Add(metrics.Collect(child.StandardOutput.BaseStream));
        else
            _ = Drain(child.StandardOutput.BaseStream);
        if (name is CoreKit.Rtc or CoreKit.Guest)
        {
            meeting = child;
            observations = metrics?.Collect(child.StandardError.BaseStream) ?? signals.ObserveAsync(child.StandardError.BaseStream);
            if (metrics != null) collectors.Add(observations);
        }
        else if (metrics != null)
            collectors.Add(metrics.Collect(child.StandardError.BaseStream));
        else
            _ = Drain(child.StandardError.BaseStream);
        return child;
    }
    private static async Task Drain(Stream source)
    {
        try
        {
            await source.CopyToAsync(Stream.Null);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException) { }
    }
    internal static LocalBridge NewBridge(int except)
    {
        for (int i = 0; i < 8; i++)
        {
            using var reservation = new TcpListener(IPAddress.Loopback, 0);
            reservation.ExclusiveAddressUse = true;
            reservation.Start(1);
            int port = ((IPEndPoint)reservation.LocalEndpoint).Port;
            if (port != except)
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
        meetingPort = bridge.Port;
        await RequireReady(() => ListenerOwner.IsReady(bridge.Port, process.Id), TimeSpan.FromSeconds(70),
            options.Guest ? "Второй гость Телемоста не ответил. Сверьте ключ, встречу и службу на VPS." :
            "Не удалось открыть канал olcRTC. Проверьте встречу и сервер.", cancel);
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
        var child = Start(CoreKit.EngineFile(profile.Engine), "run", "-format", "json", "-config", "stdin:");
        await child.StandardInput.WriteAsync(json.AsMemory(), cancel);
        child.StandardInput.Close();
        if (capture != null)
        {
            proxyPort = capture.Socks.Port;
            await RequireReady(() => ListenerOwner.IsReady(proxyPort, child.Id), TimeSpan.FromSeconds(15),
                "Не удалось запустить внутренний SOCKS5 для TUN.", cancel);
            if (capture.SingBoxConfig is { } config)
            {
                var sing = Start(CoreKit.SingBox, "run", "-c", "stdin");
                await sing.StandardInput.WriteAsync(config.AsMemory(), cancel);
                sing.StandardInput.Close();
            }
            else
            {
                locks.Add(kit.OpenVerified(CoreKit.Tun2Proxy));
                nativeTun = new NativeTun(kit, capture);
            }
        }
        await RequireReady(() => adapter ? FindAdapter(profile.TunnelName)?.OperationalStatus == OperationalStatus.Up : ListenerOwner.IsReady(port, child.Id),
            TimeSpan.FromSeconds(30), adapter ? "Не удалось запустить TUN. Проверьте права и Wintun." : "Не удалось создать локальный прокси.", cancel);
        if (!adapter)
            proxyPort = port;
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
    private async Task RequireReady(Func<bool> ready, TimeSpan timeout, string error, CancellationToken cancel)
    {
        var clock = Stopwatch.StartNew();
        while (!Exited && clock.Elapsed < timeout)
        {
            cancel.ThrowIfCancellationRequested();
            signals.RequireLive();
            if (ready())
            {
                await Task.Delay(320, cancel);
                signals.RequireLive();
                if (!Exited && ready())
                    return;
            }
            await Task.Delay(170, cancel);
        }
        await CheckMeetingExit(cancel);
        throw new ClientException(error);
    }
    internal async Task Supervise(Profile profile, CancellationToken cancel, Func<bool, Task>? changed = null)
    {
        int lost = 0, bridgeLost = 0;
        bool reconnecting = false;
        while (!Exited)
        {
            await Task.Delay(1100, cancel);
            if (meeting != null)
            {
                signals.RequireLive();
                if (meeting.HasExited)
                    break;
                bridgeLost = ListenerOwner.IsReady(meetingPort, meeting.Id) ? 0 : bridgeLost + 1;
                if (bridgeLost >= 3)
                    throw new ClientException("Локальный канал olcRTC закрылся.");
                bool repair = signals.Phase == MeetingPhase.Recovering;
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
                    InterruptOnlyThisConsole(child);
                    using var timeout = new CancellationTokenSource(3500);
                    await child.WaitForExitAsync(timeout.Token);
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
                await ListenerOwner.WaitForRelease(proxyPort, meetingPort, stop.Token).ConfigureAwait(false);
                if (collectors.Count > 0) await Task.WhenAll(collectors).WaitAsync(stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw new ClientException("Windows не подтвердила завершение ядра или освобождение локального порта.");
            }
            finally
            {
                foreach (var child in children)
                    child.Dispose();
                foreach (var file in locks)
                    file.Dispose();
            }
        }
    }
    private static void InterruptOnlyThisConsole(Process child)
    {
        // Only a private console consisting of the helper and its single child is eligible.
        if (!AttachConsole((uint)child.Id))
            return;
        try
        {
            var processes = new uint[4];
            if (GetConsoleProcessList(processes, 4) == 2 && processes.Contains((uint)Environment.ProcessId) &&
                processes.Contains((uint)child.Id) && SetConsoleCtrlHandler(0, true))
                GenerateConsoleCtrlEvent(0, 0);
        }
        finally { FreeConsole(); }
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
    [DllImport("kernel32.dll")] private static extern bool SetConsoleCtrlHandler(nint handler, bool add);
    [DllImport("kernel32.dll")] private static extern uint GetConsoleProcessList([Out] uint[] ids, uint count);
}
