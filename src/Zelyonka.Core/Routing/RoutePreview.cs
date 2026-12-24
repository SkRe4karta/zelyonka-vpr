using System.Net;
using System.Net.Sockets;

namespace Zelyonka.Core;

public enum PreviewStage
{
    Connected, ServerUnavailable, Restarting
}

/// <summary>Local explanation only. No DNS queries, socket probes or guessed application identity.</summary>
public static class RoutePreview
{
    internal static readonly string[] LocalPrefixes =
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"];
    private static readonly IPNetwork[] LocalNetworks = LocalPrefixes.Select(IPNetwork.Parse).ToArray();
    public static bool IsLan(IPAddress address) => LocalNetworks.Any(prefix => prefix.Contains(address));

    public static RouteDecision Evaluate(Preferences settings, RoutingPolicy policy, Profile? profile,
        Traffic flow, PreviewStage stage)
    {
        bool adapter = profile == null || profile.Access == AccessMode.Adapter;
        if (stage == PreviewStage.Restarting && !adapter)
            return new(PathChoice.Block, "Локальный прокси остановлен. У других приложений может сохраниться прямой доступ.");
        if (!adapter && flow.Transport == "udp" && (profile?.Access != AccessMode.LocalProxy || !settings.ProxyUdp))
            return new(PathChoice.Block, "Выбранный прокси не принимает UDP. Приложения могут отправлять его в обход прокси.");
        if (stage == PreviewStage.Restarting && policy.OnFailure == FailPolicy.Off)
            return new(PathChoice.Direct, "Фильтры защиты отключены. До запуска адаптера возможен прямой выход.");
        if (flow.Ip?.AddressFamily == AddressFamily.InterNetworkV6 && !settings.UseIPv6)
            return new(PathChoice.Block, "IPv6 отключён в параметрах сети.");
        if (profile?.RejectClientQuic == true && flow is { Transport: "udp", Port: 443 })
            return new(PathChoice.Block, "В профиле заблокирован UDP на порту 443.");
        if (stage == PreviewStage.Restarting)
            return GuardRules.DuringRecovery(policy, flow, settings.AllowLan);
        bool lost = stage == PreviewStage.ServerUnavailable;
        bool intercept = !string.IsNullOrWhiteSpace(settings.GlobalDns) || profile != null && DnsPlan.Intercept(profile);
        if ((adapter || intercept) && flow.Port == 53)
        {
            if (lost)
                return new(PathChoice.Block, "Туннельный DNS недоступен.");
            return new(PathChoice.Tunnel, intercept
                ? "DNS на порту 53 обрабатывается резолвером профиля. Поддерживаются A и AAAA."
                : "DNS на порту 53 направляется в туннель до обработки пользовательских правил.");
        }
        var allowed = profile?.Tab == 1 ? WireConfig.Parse(profile.Payload).Allowed.ToArray() : null;
        // Server reachability does not remove a working adapter, and does
        // not cause Xray to replace the selected outbound with freedom.
        var answer = policy.Decide(flow, false, allowed, settings.AllowLan);
        if (lost && answer.Route == PathChoice.Tunnel)
            return new(PathChoice.Block, "Сервер недоступен. Ядро не переводит этот запрос на прямой выход.", answer.Rule);
        if (lost && answer.Route == PathChoice.Direct)
            return new(PathChoice.Direct, "Ядро работает и сохраняет прямой маршрут. " + answer.Reason, answer.Rule);
        if (answer.Route == PathChoice.Tunnel && flow.Transport == "udp" &&
            (profile?.NodeTcpOnly == true || profile?.Engine == Engine.OlcRtc && profile.Rtc?.Udp != true))
            return new(PathChoice.Block, "Профиль разрешает только TCP. Прямой выход для этого потока закрыт.", answer.Rule);
        return answer;
    }

    public static string? CoverageWarning(Profile profile, Preferences settings)
    {
        if (profile.Tab != 1)
            return null;
        var cfg = WireConfig.Parse(profile.Payload);
        var allowed = cfg.Allowed.ToArray();
        var addresses = Validate.List(cfg.Interface["Address"]);
        bool v4 = addresses.Any(a => !a.Contains(':')) && Covers(allowed, IPNetwork.Parse("0.0.0.0/0"));
        bool v6 = addresses.Any(a => a.Contains(':')) && Covers(allowed, IPNetwork.Parse("::/0"));
        var warning = new List<string>();
        if (!v4)
            warning.Add("IPv4");
        if (settings.UseIPv6 && !v6)
            warning.Add("IPv6");
        if (warning.Count == 0)
            return null;
        return "Туннель не охватывает все адреса " + string.Join(" и ", warning) +
            ". Для трафика через VPN действуют адреса интерфейса и AllowedIPs. Недоступные направления не переключаются на прямой выход.";
    }

    public static bool Covers(IEnumerable<IPNetwork> allowed, IPNetwork requested)
    {
        // Compare sorted intervals, including a split default route expressed as two /1 ranges.
        static (UInt128 Start, UInt128 End) Bounds(IPNetwork range)
        {
            UInt128 start = 0;
            var bytes = range.BaseAddress.GetAddressBytes();
            foreach (var b in bytes)
                start = (start << 8) | b;
            int bits = bytes.Length * 8 - range.PrefixLength;
            return (start, start | (bits == 128 ? UInt128.MaxValue : ((UInt128)1 << bits) - 1));
        }
        var (cursor, last) = Bounds(requested);
        var intervals = allowed.Where(a => a.BaseAddress.AddressFamily == requested.BaseAddress.AddressFamily)
            .Select(Bounds).OrderBy(n => n.Start);
        foreach (var (start, end) in intervals)
        {
            if (start > cursor)
                return false;
            if (end < cursor)
                continue;
            if (end >= last)
                return true;
            cursor = end + 1;
        }
        return false;
    }
}
