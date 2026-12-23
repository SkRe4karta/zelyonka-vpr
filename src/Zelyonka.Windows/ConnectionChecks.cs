using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // Never persist traces, IP addresses, timings or credentials.
    private sealed record ProbeResult(string Label, string Message, bool Success = false, bool Skipped = false);
    private readonly Dictionary<(Guid Id, bool Ping), (int Revision, long At, ProbeResult Result)> measurements = [];
    private const long ProbeLifetimeMs = 300_000;
    private long nextProbeSweep;

    private void RemoveExpiredProbes(long now)
    {
        if (measurements.Count == 0 || now < nextProbeSweep) return;
        nextProbeSweep = now + 60_000;
        int before = measurements.Count;
        foreach (var item in measurements)
            if (now - item.Value.At >= ProbeLifetimeMs)
                measurements.Remove(item.Key);
        if (before >= 128 && measurements.Count < before / 4)
            measurements.TrimExcess();
    }

    private static IEnumerable<int[]> ProbeGroups(IReadOnlyList<Profile> targets, bool icmp)
    {
        var indices = Enumerable.Range(0, targets.Count);
        // Only a direct ICMP echo measures the host alone. A proxy or HTTPS
        // check must use the exact profile, even for an identical address.
        return icmp
            ? indices.GroupBy(i => targets[i].Host, StringComparer.OrdinalIgnoreCase).Select(group => group.ToArray())
            : indices.Select(i => new[] { i });
    }

    private static int ProbeRevision(Profile p) =>
        HashCode.Combine(p.Host, p.Port, p.Payload, p.Rtc?.Room, p.Rtc?.Service, p.Rtc?.Transport, p.Rtc?.Key, p.PendingInstall);

    private FrameworkElement? ProbeResults(Profile p)
    {
        if (measurements.Count == 0) return null;
        StackPanel? labels = null;
        ReadOnlySpan<bool> kinds = [true, false];
        foreach (bool ping in kinds)
        {
            if (!measurements.TryGetValue((p.Id, ping), out var saved) ||
                saved.Revision != ProbeRevision(p) || Environment.TickCount64 - saved.At >= ProbeLifetimeMs) continue;
            labels ??= V();
            var result = saved.Result;
            string text = (ping ? "Пинг " : "HTTPS ") + result.Label;
            if (ping && result.Success && result.Label.EndsWith(" мс", StringComparison.Ordinal))
            {
                var bars = H();
                if (int.TryParse(result.Label[..^3].TrimStart('<'), out int ms))
                {
                    int level = ms switch { <= 40 => 4, <= 90 => 3, <= 180 => 2, _ => 1 };
                    for (int i = 0; i < 4; i++)
                        bars.AddViews(new Border
                        {
                            Width = 2.5, Height = 4 + 3 * i, Margin = new Thickness(0, 0, 1.5, 0),
                            Background = Ink(i >= level ? "Disabled" : level < 3 ? "Warn" : "Accent"),
                            VerticalAlignment = VerticalAlignment.Bottom, CornerRadius = new CornerRadius(1)
                        });
                }
                labels.AddViews(H(bars, Gap(5), Txt(result.Label, 12.5, "Ink", true)).Tip(text + " · " + result.Message));
            }
            else labels.AddViews(Txt(text, 12, result.Success ? "Accent" : result.Skipped ? "Muted" : "Warn", true)
                .Tip(text + " · " + result.Message));
        }
        return labels?.MarginOf(5, 0, 5, 0);
    }

    private FrameworkElement ProbeActions(int index, bool compactHome = false)
    {
        Button Make(string title, string icon, string hint, bool ping)
        {
            var b = ActionButton(title, () => Safe(() => ProbeBatch(index, ping, compactHome)), icon, "line");
            b.ToolTip = hint;
            System.Windows.Automation.AutomationProperties.SetHelpText(b, hint);
            b.MinHeight = 34;
            b.Padding = new Thickness(9, 4, 9, 4);
            return b;
        }
        var latency = index == 2 || session.Busy ? "Задержка HTTPS до Cloudflare через профиль" : "ICMP до серверов без запуска VPN";
        var actions = H(Make("Пинг", "speed", latency + (session.Busy ? " · активный профиль" : " · все страницы выбранного списка"), true), Gap(4),
            Make("Проверить", "globe", session.Busy ? "Проверка HTTPS через активный профиль" : "Проверка HTTPS у Cloudflare через каждый профиль выбранного списка", false));
        var scope = Txt(session.Busy ? "Активный профиль" : "Весь список", 12.5, "Muted");
        return Between(scope, actions).MarginOf(compactHome ? 4 : 20, 0, compactHome ? 8 : 20, 0);
    }

    private static ProbeResult? ProbeUnavailable(Profile p, SessionStatus state)
    {
        if (p.Archived || p.PendingInstall || p.PendingMeeting != null)
            return new("Пропуск", "Сначала проверьте состояние профиля и службы на VPS.", Skipped: true);
        if (state.Busy && (state.ProfileId != p.Id || state.Stage != ConnectionStage.Running))
            return new("Занято", "VPN активен. Чтобы проверить остальные профили отдельно, сначала отключите VPN.", Skipped: true);
        return null;
    }

    private void ProbeBatch(int index, bool ping, bool compactHome)
    {
        if (Previewing) { if (demo) DemoInfo(); return; }
        if (operation != null || tab != index) return;
        var state = Data;
        var status = session.Status;
        var targets = FilteredProfiles(index, ProfilesOnTab(index), compactHome);
        if (targets.Count == 0) { Toast("В выбранном списке нет профилей."); return; }

        bool icmp = ping && index != 2 && !status.Busy;
        void Start()
        {
            if (!ReferenceEquals(status, session.Status) || !ReferenceEquals(state, Data) ||
                !targets.SequenceEqual(FilteredProfiles(index, ProfilesOnTab(index), compactHome)))
                throw new ClientException("Список или подключение изменились. Повторите проверку.");
            var results = new ProbeResult?[targets.Count];
            int completed = 0;
            string ProgressText(int done) => (icmp ? "Пинг" : "Проверка HTTPS") + $" · {done} из {targets.Count}";
            var label = Txt(ProgressText(0), 16, "Ink", true, true);
            IProgress<int> progress = new Progress<int>(n => label.Text = ProgressText(n));
            Work(label.Text, async ct =>
            {
                var options = new ParallelOptions
                {
                    CancellationToken = ct,
                    MaxDegreeOfParallelism = status.Busy || index == 2 ? 1 : icmp ? 6 : index == 0 ? 2 : 1
                };
                try
                {
                    await Parallel.ForEachAsync(ProbeGroups(targets, icmp), options, async (group, token) =>
                    {
                        ProbeResult? measured = null;
                        foreach (var i in group)
                        {
                            token.ThrowIfCancellationRequested();
                            var p = targets[i];
                            results[i] = ProbeUnavailable(p, status) ??
                                (measured ??= await MeasureProfile(state, status, p, ping, icmp, token));
                            int done = Interlocked.Increment(ref completed);
                            if (targets.Count < 100 || done % 10 == 0 || done == targets.Count)
                                progress.Report(done);
                        }
                    });
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                return ct.IsCancellationRequested;
            }, cancelled =>
            {
                if (!ReferenceEquals(status, session.Status) || !ReferenceEquals(state, Data))
                {
                    Toast("Список или подключение изменились. Повторите проверку.", true);
                    return;
                }
                int ok = 0, skipped = 0;
                for (int i = 0; i < targets.Count; i++)
                {
                    var p = targets[i];
                    var result = results[i] ?? new ProbeResult("Отмена", "Проверка отменена.", Skipped: true);
                    measurements[(p.Id, ping)] = (ProbeRevision(p), Environment.TickCount64, result);
                    if (result.Success) ok++;
                    if (result.Skipped) skipped++;
                }
                RenderBody();
                if (targets.Count == 1 && results[0] is { } only) Toast(only.Message, !only.Success);
                else Toast((cancelled ? "Отменено. " : "") + $"Успешно {ok} из {targets.Count} · ошибок {targets.Count - ok - skipped} · пропущено {skipped}.");
            }, progressText: label);
        }

        string info = status.Busy ? "Через активный VPN проверяется только его профиль. Остальные будут отмечены как пропущенные." :
            icmp ? "Клиент отправит ICMP-запросы на публичные адреса серверов без запуска VPN." :
            index == 2 ? "Клиент по очереди войдёт в каждую встречу, проверит HTTPS у Cloudflare (1.1.1.1) и выйдет." :
            "Клиент откроет временные подключения и проверит HTTPS у Cloudflare (1.1.1.1) через каждый профиль.";
        if (targets.Count > 1 || index == 2 && !status.Busy)
            Confirm(ping ? "Измерить пинг по списку?" : "Проверить подключения?",
                $"Профилей в выбранном списке — {targets.Count}, включая все страницы. " + info +
                " Системные маршруты и прокси Windows не изменятся.", "Проверить", Start);
        else Start();
    }

    private async Task<ProbeResult> MeasureProfile(ClientState state, SessionStatus status, Profile p, bool ping,
        bool icmp, CancellationToken ct)
    {
        if (!ReferenceEquals(status, session.Status))
            return new("Пропуск", "Состояние VPN изменилось.", Skipped: true);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(icmp ? 8 : status.Busy ? 20 : p.Engine == Engine.OlcRtc ? 105 : 40));
        try
        {
            if (icmp) return await PingServer(p, state.Settings, limit.Token);
            var request = status.Busy
                ? session.RunningRequest is { } running && running.Profile.Id == p.Id ? running
                    : throw new ClientException("Сеанс изменился. Повторите проверку.")
                : SessionRequest.Capture(state, p);
            var sample = status.Busy ? await ProbeRunning(request, status, limit.Token) :
                await ProbeDetached(request, limit.Token);
            string label = $"{sample.Ms} мс";
            string message = $"HTTPS через профиль · {label}.";
            if (!ping)
            {
                var target = p.Managed || request.GuestWire != null
                    ? state.Servers.SingleOrDefault(x => x.Id == p.ServerId)?.Address : null;
                if (IPAddress.TryParse(target, out var expected) && expected.AddressFamily == AddressFamily.InterNetwork)
                {
                    if (!sample.Address.Equals(expected))
                        return new("Другой IP", "HTTPS работает, но внешний адрес отличается от IP сервера. Проверьте NAT и маршрут.");
                    message += " Адрес выхода совпал с VPS.";
                }
                else message += " Получен внешний IPv4. Сравнение с VPS недоступно.";
            }
            return new(label, message, true);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new("Таймаут", "Время проверки истекло.");
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OutOfMemoryException)
        {
            return new("Ошибка", ex is ClientException ? Feedback.Explain(ex) : icmp ?
                "Не удалось определить доступный адрес сервера." : "HTTPS через профиль не отвечает. Проверьте настройки и доступ к 1.1.1.1.");
        }
    }

    private static async Task<ProbeResult> PingServer(Profile p, Preferences pref, CancellationToken ct)
    {
        string host = Validate.Host(p.Host);
        IPAddress[] answers;
        if (IPAddress.TryParse(host, out var address)) answers = [address];
        else
        {
            if (!host.Contains('.') || host.EndsWith(".local") || host.EndsWith(".localhost") || host.EndsWith(".home.arpa"))
                throw new ClientException("Для пинга нужен внешний адрес сервера.");
            answers = await Dns.GetHostAddressesAsync(host, ct);
        }
        var ip = answers.FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork) ??
            (pref.UseIPv6 ? answers.FirstOrDefault() : null);
        if (ip == null || !answers.All(Networks.IsPublic))
            throw new ClientException("Не удалось выбрать публичный IP сервера.");
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(ip, TimeSpan.FromSeconds(3), cancellationToken: ct);
            if (reply.Status == IPStatus.Success)
            {
                string label = reply.RoundtripTime == 0 ? "<1 мс" : $"{reply.RoundtripTime} мс";
                return new(label, $"ICMP до сервера · {label}. Для проверки VPN нажмите «Проверить».", true);
            }
        }
        catch (PingException) { }
        return new("Нет ответа", "Сервер может блокировать ICMP. Нажмите «Проверить» для теста HTTPS.");
    }

    private async Task<(IPAddress Address, long Ms)> ProbeDetached(SessionRequest request, CancellationToken ct)
    {
        var p = request.Profile;
        var proxy = TransportHost.NewBridge(0);
        await using var worker = new TransportHost(kit);
        if (p.Engine == Engine.OlcRtc)
            await worker.StartRtc(p, proxy, ct, request.GuestWire);
        else
        {
            // Use the copy captured before leaving the UI. No system proxy, TUN, WFP or direct route.
            p.Access = AccessMode.LocalProxy;
            var settings = request.Settings;
            settings.LocalPort = proxy.Port;
            settings.ProxyAuthentication = true;
            settings.ProxyUser = proxy.User;
            settings.ProxyPassword = proxy.Password;
            settings.ProxyUdp = settings.AllowLan = false;
            var config = XrayConfig.Build(p, settings, new RoutingPolicy { Mode = TrafficMode.All });
            config = await SessionBootstrap.PrepareAsync(config, p.Engine, Dns.GetHostAddressesAsync, ct, p.SubscriptionId != null);
            var json = JsonNode.Parse(config)!;
            var inbound = json["inbounds"]!.AsArray().Single()!;
            if (inbound["listen"]!.ToString() != "127.0.0.1" || inbound["protocol"]!.ToString() != "socks" ||
                inbound["settings"]!["auth"]!.ToString() != "password" || json["outbounds"]![0]!["tag"]!.ToString() != "vpn" ||
                json["routing"]!["rules"]!.AsArray().Any(r => r!["outboundTag"]?.ToString() == "direct"))
                throw new ClientException("Не удалось изолировать тестовое подключение.");
            await kit.ValidateAsync(p.Engine, config, ct);
            await worker.StartXray(p, config, proxy.Port, ct);
        }
        var timer = Stopwatch.StartNew();
        var address = await ExitCheck.ReadAsync(proxy, ct);
        if (worker.Exited || p.Engine == Engine.OlcRtc && !worker.MeetingReady)
            throw new ClientException("Канал закрылся во время проверки.");
        return (address, timer.ElapsedMilliseconds);
    }

    private async Task<(IPAddress Address, long Ms)> ProbeRunning(SessionRequest request, SessionStatus status, CancellationToken ct)
    {
        var p = request.Profile;
        var destination = IPAddress.Parse("1.1.1.1");
        var flow = new Traffic(Environment.ProcessPath, null, destination, "tcp", 443);
        if (p.Access != status.Access || !ReferenceEquals(status, session.Status))
            throw new ClientException("Сеанс изменился. Повторите проверку.");
        if (RoutePreview.Evaluate(request.Settings, request.Rules, p, flow, PreviewStage.Connected).Route != PathChoice.Tunnel)
            throw new ClientException("Текущие правила не направляют проверку 1.1.1.1 через VPN. Для отдельной проверки отключите сеанс.");

        bool adapter = status.Access == AccessMode.Adapter;
        using var sockets = new SocketsHttpHandler
        {
            UseCookies = false, AllowAutoRedirect = false, UseProxy = !adapter,
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        if (adapter)
        {
            // Pin the socket to the VPN, even if a disconnect changes the Windows route mid-probe.
            var network = TransportHost.FindAdapter(p.TunnelName);
            if (network?.OperationalStatus != OperationalStatus.Up)
                throw new ClientException("Адаптер VPN недоступен.");
            int index = network.GetIPProperties().GetIPv4Properties().Index;
            sockets.ConnectCallback = async (context, token) =>
            {
                if (context.DnsEndPoint is not { Host: "1.1.1.1", Port: 443 } ||
                    !ReferenceEquals(status, session.Status) || TransportHost.RouteIPv4("1.1.1.1") != index)
                    throw new InvalidDataException();
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    const SocketOptionName ipUnicastIf = (SocketOptionName)31;
                    socket.SetSocketOption(SocketOptionLevel.IP, ipUnicastIf, IPAddress.HostToNetworkOrder(index));
                    await socket.ConnectAsync(destination, 443, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch { socket.Dispose(); throw; }
            };
        }
        else
        {
            var proxy = new WebProxy($"socks5://127.0.0.1:{status.Port}");
            if (status.Access == AccessMode.LocalProxy && request.Settings.ProxyAuthentication)
                proxy.Credentials = new NetworkCredential(request.Settings.ProxyUser, request.Settings.ProxyPassword);
            sockets.Proxy = proxy;
            sockets.ConnectCallback = async (context, token) =>
            {
                // Check the connected listener before allowing any SOCKS credentials to leave the client.
                var stream = await ExitCheck.OpenBridge(context.DnsEndPoint, status.Port, null, token);
                try
                {
                    if (!ReferenceEquals(status, session.Status) || !ProbeListenerOwned(p.Engine, status.Port))
                        throw new InvalidDataException();
                    return stream;
                }
                catch { await stream.DisposeAsync(); throw; }
            };
        }
        using var client = new HttpClient(sockets) { MaxResponseContentBufferSize = 8192 };
        var clock = Stopwatch.StartNew();
        var address = ExitCheck.Parse(await client.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct));
        return (address, clock.ElapsedMilliseconds);
    }

    private bool ProbeListenerOwned(Engine engine, int port)
    {
        string name = CoreKit.EngineFile(engine);
        var candidates = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(name));
        try
        {
            foreach (var process in candidates)
            {
                try
                {
                    if (string.Equals(process.MainModule?.FileName, kit.Location(name), StringComparison.OrdinalIgnoreCase) &&
                        ListenerOwner.IsReady(port, process.Id) && !process.HasExited)
                        return true;
                }
                catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception or ClientException) { }
            }
            return false;
        }
        finally { foreach (var process in candidates) process.Dispose(); }
    }
}
