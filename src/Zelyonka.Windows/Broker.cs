using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Zelyonka.Windows;

internal sealed record SessionRequest(Profile Profile, Preferences Settings, RoutingPolicy Rules, bool Audit, Profile? GuestWire = null)
{
    // Both the power button and the opt-in lab check use the same immutable
    // selection of profiles. Never send local proxy credentials to a TUN.
    internal static SessionRequest Capture(ClientState state, Profile source)
    {
        var profile = state.EffectiveProfile(source);
        var settings = state.Copy(state.Settings);
        if (profile.Access != AccessMode.LocalProxy || !settings.ProxyAuthentication)
            settings.ProxyPassword = "";
        return new(profile, settings, state.Copy(state.Policy(source)), false, GuestChannel.Resolve(state, profile));
    }

    // Compare the frozen launch plan with what the next connection would use.
    // Keep view preferences, names, notes and usage statistics out of this check.
    internal bool PendingChanges(ClientState state)
    {
        var saved = state.Profiles.FirstOrDefault(x => x.Id == Profile.Id);
        if (saved == null || saved.Archived) return true;
        static byte[] Plan(SessionRequest r)
        {
            var p = r.Profile;
            var s = r.Settings;
            return System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new
            {
                p.Engine, p.Payload, p.Protocol, p.Host, p.Port, p.Dns, p.Mtu, p.Access, p.Driver,
                p.LocalResolver, p.WireWebCompatibility, p.Mux, p.MuxConcurrency, p.FragmentTls,
                p.FragmentBytes, p.FragmentDelayMs, p.TcpKeepAlive, p.BlockQuic, p.NodeTcpOnly,
                p.RouteOnly, p.GuestRecoveryDns, p.UseTcpDns, p.DisableDnsCache, p.DnsTimeout,
                p.DnsHttps, p.SplitDns, p.QueryStrategy, p.SniffRoutes, p.DomainStrategy, p.Rtc,
                r.Rules, Wire = r.GuestWire?.Payload, s.AutoReconnect, s.ReconnectLimit,
                s.AllowLan, s.UseIPv6, s.DefaultDns, s.GlobalDns, s.UpstreamInterface,
                Proxy = p.Access == AccessMode.Adapter ? null : new
                {
                    s.LocalPort, s.ProxyUdp, s.ProxyAuthentication, s.ProxyUser, s.ProxyPassword
                }
            });
        }
        byte[]? before = null, after = null;
        try
        {
            before = Plan(this);
            after = Plan(Capture(state, saved));
            return !before.AsSpan().SequenceEqual(after);
        }
        catch (ClientException) { return true; }
        finally
        {
            if (before != null) Array.Clear(before);
            if (after != null) Array.Clear(after);
        }
    }

    internal void ValidateConfiguration(CoreKit kit)
    {
        var bridge = Profile.Engine == Engine.OlcRtc
            ? LocalBridge.Ephemeral(Settings.LocalPort == 19117 ? 19118 : 19117) : null;
        _ = XrayConfig.Build(Profile, Settings, Rules, bridge, kit.Location(CoreKit.MeetingFile(Profile)));
    }
}
internal sealed record SessionReply(ConnectionStage Stage, string Caption, string? Problem = null, WfpProblem? FilterError = null,
    ulong DnsBlockV4 = 0);
internal enum ConnectionStage
{
    Idle, Starting, Running, Repair, Stopping, Checked, Failed
}

internal static class ChannelIdentity
{
    internal static bool ClientIs(NamedPipeServerStream pipe, int process) =>
        GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid) && pid == process;
    internal static bool TrustedOwner(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid))
            return false;
        using var owner = Process.GetProcessById((int)pid);
        using var current = Process.GetCurrentProcess();
        string? path = owner.MainModule?.FileName;
        return path != null && Environment.ProcessPath != null && owner.SessionId == current.SessionId &&
            string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) &&
            Path.GetFileName(path).Equals(ClientProduct.Executable, StringComparison.OrdinalIgnoreCase);
    }
    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle file, out uint process);
    [DllImport("kernel32.dll")] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle file, out uint process);
}

internal static class Broker
{
    internal const int EmergencyExit = 72;
    internal const string Rejoining = "Телемост · восстановление через DNS over HTTPS";
    internal const string MediaRepair = "Телемост · повторный вход с сохранением адаптера";
    internal delegate Task ReportStatus(ConnectionStage stage, string caption, string? problem, WfpProblem? filterError = null,
        ulong dnsBlockV4 = 0);
    private static readonly UTF8Encoding Utf8 = new(false, true);
    internal static int Run(string name)
    {
        if (!Guid.TryParseExact(name, "N", out _))
            return 2;
        try
        {
            return Task.Run(() => Serve(name)).GetAwaiter().GetResult();
        }
        catch { return 3; }
    }

    private static async Task<int> Serve(string name)
    {
        using var channel = new NamedPipeClientStream(".", "zv-session-" + name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        using var handshake = new CancellationTokenSource(15000);
        await channel.ConnectAsync(handshake.Token);
        if (!ChannelIdentity.TrustedOwner(channel))
            return 4;
        byte[] prefix = new byte[4];
        await channel.ReadExactlyAsync(prefix, handshake.Token);
        int length = BinaryPrimitives.ReadInt32LittleEndian(prefix);
        if (length is < 1 or > 4_194_304)
            return 5;
        var packet = new byte[length];
        SessionRequest request;
        try
        {
            await channel.ReadExactlyAsync(packet, handshake.Token);
            request = ProfileVault.Decrypt<SessionRequest>(packet);
        }
        finally { CryptographicOperations.ZeroMemory(packet); }
        using var shutdown = new CancellationTokenSource();
        var cancel = shutdown.Token;
        using var output = new StreamWriter(channel, Utf8, 4096, true) { AutoFlush = true };
        async Task Report(ConnectionStage stage, string caption, string? problem = null, WfpProblem? filterError = null,
            ulong dnsBlockV4 = 0) =>
            await output.WriteLineAsync(JsonSerializer.Serialize(new SessionReply(stage, caption, problem, filterError, dnsBlockV4)));
        // This is the dedicated per-session process. Arm its last-resort
        // shutdown only on a stop request or when the controller goes away.
        // Never set a wall-clock limit on a healthy or protected session.
        using var shutdownLimit = new System.Threading.Timer(_ => Environment.Exit(EmergencyExit), null,
            Timeout.Infinite, Timeout.Infinite);
        async Task Watch()
        {
            try
            {
                _ = await channel.ReadAsync(new byte[1], cancel);
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException) { }
            finally
            {
                shutdownLimit.Change(TimeSpan.FromSeconds(35), Timeout.InfiniteTimeSpan);
                shutdown.Cancel();
            }
        }
        var stop = Watch();
        try
        {
            await RunSession(request, Report, cancel);
            await Report(request.Audit ? ConnectionStage.Checked : ConnectionStage.Idle, request.Audit ? "Проверено" : "Отключено");
            return 0;
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            if (channel.IsConnected)
                await Report(ConnectionStage.Idle, "Отключено");
            return 0;
        }
        catch (Exception ex)
        {
            if (channel.IsConnected)
                await Report(ConnectionStage.Failed, "Ошибка", Feedback.Explain(ex), (ex as WfpException)?.Problem);
            return 6;
        }
        finally { shutdown.Cancel(); await stop; }
    }

    // A failed retry or even a failed filter transaction must not tear down
    // an already active dynamic WFP session. Its owner is the IPC session.
    internal static async Task WatchProtection(Func<Task> attempts, Func<ulong?> filter,
        ReportStatus report, CancellationToken cancel)
    {
        try { await attempts(); }
        catch (Exception ex) when (!cancel.IsCancellationRequested && filter() is ulong dnsId)
        {
            string caption = ex is WfpException ? "Сбой WFP · проверьте защиту" : "Защита активна · сеть ограничена";
            await report(ConnectionStage.Repair, caption, Feedback.Explain(ex) +
                " Отключите сеанс, чтобы снять защиту.", (ex as WfpException)?.Problem, dnsId);
            await Task.Delay(Timeout.Infinite, cancel);
        }
    }

    private static async Task RunSession(SessionRequest request, ReportStatus report, CancellationToken cancel)
    {
        var p = request.Profile;
        var settings = request.Settings;
        var policy = request.Rules;
        bool adapter = p.Access == AccessMode.Adapter;
        if (!request.Audit && (p.PendingInstall || p.PendingMeeting != null))
            throw new ClientException("Сначала проверьте статус службы на VPS.");
        var kit = new CoreKit(Path.Combine(AppContext.BaseDirectory, "cores"));
        using var core = kit.OpenVerified(CoreKit.EngineFile(p.Engine));
        using var dll = adapter ? kit.OpenVerified(CoreKit.Wintun) : null;
        using var tun = p.SeparateTun ? kit.OpenVerified(p.Driver == TunDriver.SingBox ? CoreKit.SingBox : CoreKit.Tun2Proxy) : null;
        using var rtc = p.Engine == Engine.OlcRtc ? kit.OpenVerified(CoreKit.MeetingFile(p)) : null;
        if (p.Rtc?.Guest == true)
            GuestChannel.RequirePair(p, request.GuestWire);
        var bridge = p.Engine == Engine.OlcRtc ? LocalBridge.Ephemeral(settings.LocalPort == 19117 ? 19118 : 19117) : null;
        var json = XrayConfig.Build(p, settings, policy, bridge, kit.Location(CoreKit.MeetingFile(p)));
        await report(ConnectionStage.Starting, "Проверка настроек", null);
        if (!request.Audit && p.Engine != Engine.OlcRtc)
        {
            await report(ConnectionStage.Starting, "Подготовка адресов сервера", null);
            json = await SessionBootstrap.PrepareAsync(json, p.Engine, System.Net.Dns.GetHostAddressesAsync, cancel,
                fromSubscription: p.SubscriptionId.HasValue);
        }
        AlternateTun? capture = null;
        if (p.SeparateTun && !request.Audit)
        {
            capture = new AlternateTun(p, settings, policy, json, TransportHost.NewBridge(settings.LocalPort).Port);
            json = capture.ProxyConfig;
        }
        await kit.ValidateAsync(p.Engine, json, cancel);
        if (request.Audit)
            return;
        if (adapter && !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new ClientException("Для создания адаптера нужны права администратора.");
        if (!adapter)
            TransportHost.RequirePort(settings.LocalPort);
        if (adapter && settings.UpstreamInterface != "auto" && (settings.UpstreamInterface == p.TunnelName ||
            TransportHost.FindAdapter(settings.UpstreamInterface)?.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up))
            throw new ClientException("Выбранный сетевой интерфейс Windows недоступен. Проверьте раздел «DNS и сеть».");
        if (adapter && TransportHost.FindAdapter(p.TunnelName) != null)
            throw new ClientException("Сетевой интерфейс уже существует.");
        int tries = settings.AutoReconnect ? Math.Clamp(settings.ReconnectLimit, 1, 10) : 0;
        bool protect = adapter && policy.OnFailure != FailPolicy.Off;
        bool telemost = ExitCheck.NeedsProbe(p);
        WfpGuard? guard = null;
        async Task Protect()
        {
            if (!protect || guard != null) return;
            await report(ConnectionStage.Starting, "Настройка защиты Windows", null);
            cancel.ThrowIfCancellationRequested();
            guard = new WfpGuard(kit, p, policy, settings);
        }
        SystemProxy.Snapshot? proxyBaseline = null;
        async Task Attempts()
        {
            // The first Telemost probe is performed with the user's original
            // network intact. Never release an existing guard during recovery.
            if (!telemost) await Protect();
            int attempt = 0;
            while (true)
            {
                cancel.ThrowIfCancellationRequested();
                var uptime = new Stopwatch();
                try
                {
                    await using var host = new TransportHost(kit);
                    System.Net.IPAddress? meetingExit = null;
                    async Task CheckMeeting(bool recovered = false)
                    {
                        if (!telemost) return;
                        bool allowRetry = p.Rtc?.Guest == true ? guard != null : recovered;
                        var observed = await ExitCheck.RequireMeetingAsync(bridge!, cancel, allowRetry);
                        if (ExitCheck.NeedsTunnelProbe(p, policy))
                        {
                            meetingExit = observed;
                            if (recovered) await CheckAdapter(observed);
                        }
                        if (!host.MeetingReady)
                            throw new ClientException("Канал olcRTC закрылся во время проверки HTTPS.", allowRetry);
                    }
                    async Task CheckAdapter(System.Net.IPAddress expected)
                    {
                        var adapterIps = TransportHost.FindAdapter(p.TunnelName)?.GetIPProperties();
                        var local = adapterIps?.UnicastAddresses.Select(ip => ip.Address)
                            .FirstOrDefault(ip => ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
                        if (local == null || adapterIps!.GetIPv4Properties().Index != TransportHost.RouteIPv4("1.1.1.1"))
                            throw new ClientException("Маршрут проверки HTTPS не проходит через адаптер Телемоста.");
                        await ExitCheck.RequireTunnelAsync(local, expected, cancel);
                    }
                    if (p.Engine == Engine.OlcRtc)
                    {
                        bridge = TransportHost.NewBridge(settings.LocalPort);
                        json = XrayConfig.Build(p, settings, policy, bridge, kit.Location(CoreKit.MeetingFile(p)));
                        bool recoveryDns = guard != null && GuestChannel.UseRecoveryDns(p, settings);
                        await report(ConnectionStage.Starting, recoveryDns ? Rejoining : "Подключение к встрече", null);
                        uint uplink = adapter && p.Rtc?.Guest == true
                            ? TransportHost.GuestUplink(settings.UpstreamInterface, p.TunnelName) : 0;
                        await host.StartRtc(p, bridge, cancel, request.GuestWire, settings.LocalPort, recoveryDns, uplink);
                        if (telemost)
                        {
                            await report(ConnectionStage.Starting, "Телемост · проверка HTTPS", null);
                            await CheckMeeting();
                            await Protect();
                        }
                    }
                    cancel.ThrowIfCancellationRequested();
                    await report(ConnectionStage.Starting, adapter ? "Настройка адаптера" : "Запуск прокси", null);
                    await host.StartXray(p, json, settings.LocalPort, cancel, capture);
                    guard?.Attach(p.TunnelName);
                    if (meetingExit != null)
                    {
                        await report(ConnectionStage.Starting, "Проверка HTTPS через адаптер", null);
                        await CheckAdapter(meetingExit);
                    }
                    if (adapter && p.Rtc?.Guest == true)
                        host.AuthorizeRejoin(guard != null && GuestChannel.UseRecoveryDns(p, settings) ? tries : 0);
                    // Release WinINet before the process relinquishes the port.
                    // Never reapply it over changes made between two attempts.
                    using var lease = p.Access == AccessMode.SystemProxy ? new SystemProxy(settings.LocalPort, proxyBaseline) : null;
                    proxyBaseline ??= lease?.Before;
                    uptime.Start();
                    string caption = p.Access switch
                    {
                        AccessMode.Adapter => p.Driver switch
                        {
                            TunDriver.SingBox => "sing-box TUN активен", TunDriver.Tun2Proxy => "tun2proxy активен",
                            _ => "Адаптер активен"
                        },
                        AccessMode.SystemProxy => "Прокси Windows включён",
                        _ => "SOCKS5 + HTTP · " + settings.LocalPort
                    };
                    await report(ConnectionStage.Running, caption, null, null, guard?.DnsBlockV4 ?? 0);
                    await host.Supervise(p, cancel, async recovering =>
                    {
                        if (recovering)
                            await report(ConnectionStage.Repair, p.Rtc?.Guest == true ? MediaRepair : "olcRTC · восстановление канала",
                                null, null, guard?.DnsBlockV4 ?? 0);
                        else
                        {
                            await CheckMeeting(recovered: true);
                            lease?.RequireOwnership();
                            await report(ConnectionStage.Running, caption, null, null, guard?.DnsBlockV4 ?? 0);
                        }
                    });
                }
                catch (Exception ex) when (!cancel.IsCancellationRequested)
                {
                    guard?.Detach();
                    if (uptime.Elapsed > TimeSpan.FromMinutes(2))
                        attempt = 0;
                    if (ex is not (ClientException or IOException or TimeoutException or System.ComponentModel.Win32Exception)
                        || ex is ClientException { CanRetry: false } || attempt++ >= tries)
                        throw;
                    string retry = $"Повтор {attempt} из {tries}";
                    if (proxyBaseline != null) retry += " · прокси приостановлен";
                    await report(ConnectionStage.Repair, retry, Feedback.Explain(ex), (ex as WfpException)?.Problem);
                    await Task.Delay(TimeSpan.FromSeconds(Math.Min(1 << attempt, 30)), cancel);
                }
            }
        }
        try { await WatchProtection(Attempts, () => guard?.DnsBlockV4, report, cancel); }
        finally { guard?.Dispose(); }
    }
}
