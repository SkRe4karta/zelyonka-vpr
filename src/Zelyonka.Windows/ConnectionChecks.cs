using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // Volatile UI feedback only. Never persist an address, a trace or credentials.
    private readonly Dictionary<Guid, (int Revision, long At, string Label)> measurements = [];
    private static int ProbeRevision(Profile p) => HashCode.Combine(p.Host, p.Port, p.Payload, p.Rtc?.Room, p.Rtc?.Service);
    private string ProbeLabel(Profile p) =>
        measurements.TryGetValue(p.Id, out var saved) && saved.Revision == ProbeRevision(p) &&
        Environment.TickCount64 - saved.At < 300_000 ? saved.Label : "";

    private FrameworkElement ProbeActions(Profile p)
    {
        bool icmp = !session.Busy && p.Engine != Engine.OlcRtc;
        Button Make(string title, string icon, string hint, bool ping)
        {
            var b = ActionButton(title, () => ProbeProfile(p, ping), icon, "text");
            b.ToolTip = hint;
            System.Windows.Automation.AutomationProperties.SetHelpText(b, hint);
            b.MinHeight = 30;
            b.Padding = new Thickness(9, 4, 9, 4);
            b.IsEnabled = !session.Busy || session.Status.Stage == ConnectionStage.Running && session.ProfileId == p.Id;
            return b;
        }
        var result = H(Make("Пинг", "speed", icmp ? "ICMP до сервера без запуска VPN" :
                "Задержка HTTPS через подключение до Cloudflare (1.1.1.1)", true),
            Gap(6), Make("Проверить", "globe", "Проверка HTTPS через профиль и адреса выхода у Cloudflare (1.1.1.1)", false));
        if (ProbeLabel(p) is { Length: > 0 } label)
            result.AddViews(Gap(5), Badge(label));
        return result.Centered();
    }

    private void ProbeProfile(Profile p, bool pingOnly) => Safe(() =>
    {
        if (Previewing) { DemoInfo(); return; }
        if (operation != null) return;
        var status = session.Status;
        if (status.Busy && status.ProfileId != p.Id)
            throw new ClientException("Сначала отключите другой профиль.");
        if (status.Busy && status.Stage != ConnectionStage.Running)
            throw new ClientException("Дождитесь подключения.");
        if (p.Archived || p.PendingInstall || p.PendingMeeting != null)
            throw new ClientException("Сначала проверьте состояние профиля.");
        bool rtc = p.Engine == Engine.OlcRtc;
        bool icmp = pingOnly && !status.Busy && !rtc;
        var request = SessionRequest.Capture(Data, p);
        var target = p.Managed || request.GuestWire != null
            ? Data.Servers.SingleOrDefault(x => x.Id == p.ServerId)?.Address : null;

        void Start()
        {
            if (!ReferenceEquals(status, session.Status))
                throw new ClientException("Состояние подключения изменилось. Повторите проверку.");
            Work(icmp ? "Измеряю пинг до сервера…" : "Проверяю HTTPS через профиль…", async ct =>
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(TimeSpan.FromSeconds(icmp ? 8 : status.Busy ? 20 : rtc ? 105 : 40));
                try
                {
                    if (icmp) return await PingServer(request.Profile, request.Settings, limit.Token);
                    var sample = status.Busy
                        ? await ProbeRunning(request, status, limit.Token)
                        : await ProbeDetached(request, limit.Token);
                    var label = $"{sample.Ms} мс";
                    var message = $"HTTPS через профиль · {label}.";
                    if (!pingOnly)
                    {
                        if (IPAddress.TryParse(target, out var expected) && expected.AddressFamily == AddressFamily.InterNetwork)
                        {
                            if (!sample.Address.Equals(expected))
                                throw new ClientException("HTTPS работает, но внешний адрес отличается от IP сервера. Проверьте NAT и маршрут.");
                            message += " Адрес выхода совпал с VPS.";
                        }
                        else message += " Получен внешний IPv4. Сравнение с VPS недоступно.";
                    }
                    return (Label: label, Message: message);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new ClientException("Время проверки истекло. Повторите попытку.");
                }
                catch (Exception ex) when (ex is HttpRequestException or SocketException or InvalidDataException or IOException)
                {
                    throw new ClientException(icmp ? "Не удалось определить доступный адрес сервера." :
                        "HTTPS через профиль не отвечает. Проверьте сервер, маршрут и доступ к 1.1.1.1.");
                }
            }, sample =>
            {
                if (!ReferenceEquals(status, session.Status))
                {
                    Toast("Состояние подключения изменилось. Повторите проверку.", true);
                    return;
                }
                measurements[p.Id] = (ProbeRevision(request.Profile), Environment.TickCount64, sample.Label);
                RenderBody();
                Toast(sample.Message);
            }, failed: _ =>
            {
                if (measurements.Remove(p.Id)) RenderBody();
            });
        }
        if (rtc && !status.Busy)
            Confirm("Проверить канал встречи?", "Клиент временно войдёт во встречу, проверит HTTPS у Cloudflare (1.1.1.1) и выйдет. Сеть Windows останется без изменений.", "Проверить", Start);
        else Start();
    });

    private static async Task<(string Label, string Message)> PingServer(Profile p, Preferences pref, CancellationToken ct)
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
                return (label, $"ICMP до сервера · {label}. Для проверки VPN нажмите «Проверить».");
            }
        }
        catch (PingException) { }
        throw new ClientException("Нет ответа ICMP. Сервер может блокировать пинг. Нажмите «Проверить» для теста HTTPS.");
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
