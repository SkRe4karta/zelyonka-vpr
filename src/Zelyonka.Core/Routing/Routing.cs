using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace Zelyonka.Core;

public enum SplitListMode { Off, Only, Except }

public sealed class RoutingPolicy
{
    public TrafficMode Mode
    {
        get; set;
    }
    public FailPolicy OnFailure { get; set; } = FailPolicy.Selective;
    public List<RouteRule> Items { get; set; } = [];
    // Only session snapshots contain the approved rules at the end of Items.
    // Keep the boundary when the snapshot crosses the broker's JSON channel.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public int SubscriptionRuleCount { get; set; }
    public SplitListMode ApplicationMode { get; set; }
    public SplitListMode DomainMode { get; set; }
    public List<string> Applications { get; set; } = [];
    // A session carries its own expanded copy. Named lists are edited in the
    // client vault and never looked up by an already running broker.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? DomainListId { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DomainGroups? Groups { get; set; }
    // Kept for single-action lists saved by 1.0.2 and earlier.
    public List<string> Domains { get; set; } = [];
    public bool ApplicationsFirst { get; set; }
    [JsonIgnore] public int DomainCount => Groups?.Count ?? Domains.Count;
    [JsonIgnore] public bool HasDomains => Groups != null || DomainMode != SplitListMode.Off;
    [JsonIgnore] public bool HasLists => ApplicationMode != SplitListMode.Off || HasDomains;
    [JsonIgnore] public string ListSummary
    {
        get
        {
            var parts = new List<string>();
            if (ApplicationMode != SplitListMode.Off)
                parts.Add((ApplicationMode == SplitListMode.Only ? "Только приложения" : "Кроме приложений") + $" ({Applications.Count})");
            if (Groups != null)
                parts.Add($"Домены ({Groups.Count})");
            else if (DomainMode != SplitListMode.Off)
                parts.Add((DomainMode == SplitListMode.Only ? "Только домены" : "Кроме доменов") + $" ({Domains.Count})");
            return string.Join(" · ", parts);
        }
    }

    // Both positive lists form a union. An explicit exclusion can override
    // a positive match according to the user's choice of the first list.
    public PathChoice Default
    {
        get
        {
            if (ApplicationMode == SplitListMode.Only || DomainMode == SplitListMode.Only) return PathChoice.Direct;
            if (Groups?.ProxyByDefault is bool proxy) return proxy ? PathChoice.Tunnel : PathChoice.Direct;
            if (ApplicationMode == SplitListMode.Except || DomainMode == SplitListMode.Except) return PathChoice.Tunnel;
            return Mode == TrafficMode.Only ? PathChoice.Direct : PathChoice.Tunnel;
        }
    }
    public bool Active(RouteRule rule) => rule.Enabled && (Mode != TrafficMode.All || rule.Action != PathChoice.Direct);

    public static List<string> NormalizeList(IEnumerable<string> source, bool applications)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var value in source)
        {
            var rule = new RouteRule { Kind = applications ? RuleKind.Application : RuleKind.DomainTree, Value = value };
            rule.Normalize();
            if (seen.Add(rule.Value)) result.Add(rule.Value);
            if (result.Count > 1024) throw new ClientException("Список превысит 1024 правила.");
        }
        return result;
    }

    public void NormalizeLists()
    {
        if (!Enum.IsDefined(ApplicationMode) || !Enum.IsDefined(DomainMode) || Applications == null || Domains == null)
            throw new ClientException("Проверьте списки маршрутизации.");
        Applications = NormalizeList(Applications, true);
        Domains = NormalizeList(Domains, false);
        if (Groups != null)
        {
            if (DomainMode != SplitListMode.Off || Domains.Count != 0)
                throw new ClientException("Нельзя одновременно применить набор и старый список доменов.");
            Groups = Groups.Normalized();
        }
        if (ApplicationMode != SplitListMode.Off && Applications.Count == 0)
            throw new ClientException("Добавьте приложение или выключите список приложений.");
        if (DomainMode != SplitListMode.Off && Domains.Count == 0)
            throw new ClientException("Добавьте домен или выключите список доменов.");
        if (Items.Count + Applications.Count + DomainCount > 1024)
            throw new ClientException("Суммарный предел для списков и расширенных правил — 1024.");
    }

    internal IEnumerable<RouteRule> DomainRules()
    {
        if (Groups != null) return Groups.Rules();
        if (DomainMode == SplitListMode.Off) return [];
        return Domains.Select(value => new RouteRule
        {
            Kind = RuleKind.DomainTree, Value = value,
            Action = DomainMode == SplitListMode.Only ? PathChoice.Tunnel : PathChoice.Direct
        });
    }

    // Compile once in the same order for Xray, the WFP proof and the preview.
    // Keep the original numbers of advanced rules, including disabled rows.
    private IEnumerable<(RouteRule Rule, int? Number)> Ordered()
    {
        if (SubscriptionRuleCount < 0 || SubscriptionRuleCount > Items.Count)
            throw new ClientException("Неверное количество правил подписки.");
        int personal = Items.Count - SubscriptionRuleCount;
        for (int i = 0; i < personal; i++)
            if (Active(Items[i]))
                yield return (Items[i], i + 1);
        if (HasLists)
        {
            foreach (bool apps in new[] { ApplicationsFirst, !ApplicationsFirst })
            {
                if (!apps)
                {
                    foreach (var rule in DomainRules()) yield return (rule, null);
                    continue;
                }
                if (ApplicationMode == SplitListMode.Off) continue;
                foreach (var value in Applications)
                    yield return (new RouteRule
                    {
                        Kind = RuleKind.Application,
                        Action = ApplicationMode == SplitListMode.Only ? PathChoice.Tunnel : PathChoice.Direct,
                        Value = value
                    }, null);
            }
        }
        for (int i = personal; i < Items.Count; i++)
            if (Active(Items[i]))
                yield return (Items[i], i + 1);
    }
    public IEnumerable<RouteRule> Effective() => Ordered().Select(entry => entry.Rule);

    public RouteDecision Decide(Traffic flow, bool lost = false, IEnumerable<IPNetwork>? allowed = null, bool allowLan = false)
    {
        if (lost && OnFailure == FailPolicy.Strict)
            return new(PathChoice.Block, "Строгая защита при обрыве");
        bool uncertain = false, maybeBlocked = false;
        foreach (var (item, index) in Ordered())
        {
            bool? match = item.Matches(flow);
            if (match is false)
                continue;
            if (match is null)
            {
                if (item.Action != PathChoice.Direct)
                    uncertain = true;
                if (item.Action == PathChoice.Block)
                    maybeBlocked = true;
                continue;
            }
            var label = index != null ? $"Правило {index}" :
                item.Kind == RuleKind.Application ? "Список приложений" : "Список доменов";
            return Finish(item.Action, $"{label} · {item.Value}", index);
        }
        if (allowLan && flow.Ip != null && RoutePreview.IsLan(flow.Ip))
            return Finish(PathChoice.Direct, "Разрешён доступ к локальной сети.", null);
        return Finish(Default, "Действие по умолчанию", null);

        RouteDecision Finish(PathChoice route, string why, int? rule)
        {
            if (route == PathChoice.Block)
                return new(route, why, rule);
            if (maybeBlocked || (uncertain && route == PathChoice.Direct))
                return new(PathChoice.Block, "Недостаточно данных для безопасного выбора маршрута.", rule);
            if (route == PathChoice.Tunnel && allowed != null &&
                (flow.Ip == null || !allowed.Any(net => net.Contains(flow.Ip))))
                return new(PathChoice.Block, "Адрес не входит в AllowedIPs или ещё неизвестен.", rule);
            if (lost && route == PathChoice.Tunnel)
                return OnFailure == FailPolicy.Off
                    ? new(PathChoice.Direct, "Защита при обрыве отключена.", rule)
                    : new(PathChoice.Block, "VPN недоступен. " + why, rule);
            return new(route, why, rule);
        }
    }
}

public sealed record Traffic(string? Application, string? Domain, IPAddress? Ip, string? Transport = null, int? Port = null);
public sealed record RouteDecision(PathChoice Route, string Reason, int? Rule = null);

public sealed class RouteRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public bool Enabled { get; set; } = true;
    public RuleKind Kind
    {
        get; set;
    }
    public string Value { get; set; } = "";
    public PathChoice Action
    {
        get; set;
    }
    public string Transport { get; set; } = "";
    public string PortRange { get; set; } = "";

    public void Normalize()
    {
        Value = Validate.Text(Value, "Значение", 1024);
        switch (Kind)
        {
            case RuleKind.Domain:
            case RuleKind.DomainTree:
                Value = Validate.Host(Value.StartsWith("*.") && Kind == RuleKind.DomainTree ? Value[2..] : Value);
                if (IPAddress.TryParse(Value, out _))
                    throw new ClientException("Для IP выберите правило сети.");
                break;
            case RuleKind.Network:
                Value = Networks.Parse(Value).ToString();
                break;
            case RuleKind.Application:
                Value = Value.Replace('/', '\\');
                if (!Value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !Path.IsPathFullyQualified(Value) ||
                    !char.IsAsciiLetter(Value[0]) || Value[1] != ':' || Value[2] != '\\' ||
                    Value.AsSpan(2).Contains(':') || Value.IndexOfAny(['*', '?', '"', '|', '<', '>']) >= 0)
                    throw new ClientException("Выберите локальный исполняемый файл .exe по полному пути.");
                Value = Path.GetFullPath(char.ToUpperInvariant(Value[0]) + Value[1..]);
                break;
            default:
                throw new ClientException("Неизвестный тип правила.");
        }
        Transport = Transport.Trim().ToLowerInvariant();
        if (Transport is not ("" or "tcp" or "udp"))
            throw new ClientException("Допустимы TCP и UDP.");
        PortRange = PortRange.Trim();
        if (PortRange.Length > 0)
            _ = Ports();
    }

    public bool Covers(RouteRule other)
    {
        if (!Enabled || Transport != "" && other.Transport != Transport)
            return false;
        if (PortRange != "")
        {
            if (other.PortRange == "")
                return false;
            var (low, high) = Ports();
            var (a, b) = other.Ports();
            if (low > a || high < b)
                return false;
        }
        if (Kind == RuleKind.DomainTree && other.Kind is RuleKind.Domain or RuleKind.DomainTree)
            return Value == other.Value || other.Value.EndsWith("." + Value, StringComparison.Ordinal);
        if (Kind != other.Kind)
            return false;
        if (Kind != RuleKind.Network)
            return Value.Equals(other.Value, StringComparison.OrdinalIgnoreCase);
        var left = Networks.Parse(Value);
        var right = Networks.Parse(other.Value);
        return left.PrefixLength <= right.PrefixLength && left.Contains(right.BaseAddress);
    }

    public (int Low, int High) Ports()
    {
        var v = PortRange.Split('-', StringSplitOptions.TrimEntries);
        int start = Validate.Port(v[0]), end = Validate.Port(v[^1]);
        if (v.Length > 2 || start > end)
            throw new ClientException("Укажите порт или диапазон, например 443 или 5000-5100.");
        return (start, end);
    }

    public bool? Matches(Traffic flow)
    {
        bool? result = Kind switch
        {
            RuleKind.Application when !string.IsNullOrEmpty(flow.Application) =>
                Value.Equals(flow.Application, StringComparison.OrdinalIgnoreCase),
            RuleKind.Network when flow.Ip != null => Networks.Parse(Value).Contains(flow.Ip),
            RuleKind.Domain or RuleKind.DomainTree when !string.IsNullOrEmpty(flow.Domain) =>
                Validate.Host(flow.Domain) is var domain &&
                (domain == Value || Kind == RuleKind.DomainTree && domain.EndsWith("." + Value, StringComparison.Ordinal)),
            _ => null
        };
        if (result == false)
            return false;
        if (Transport.Length > 0)
        {
            if (string.IsNullOrEmpty(flow.Transport))
                result = null;
            else if (!Transport.Equals(flow.Transport, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        if (PortRange.Length > 0)
        {
            var (low, high) = Ports();
            if (flow.Port is null)
                result = null;
            else if (flow.Port < low || flow.Port > high)
                return false;
        }
        return result;
    }
}

public static class Networks
{
    public static IPNetwork Parse(string cidr, bool requirePrefix = false)
    {
        var split = cidr.Trim().Split('/');
        if (split.Length > 2 || (requirePrefix && split.Length != 2) ||
            !IPAddress.TryParse(split[0], out var address) || split[0].Contains('%'))
            throw new ClientException("Нужен IP или подсеть в формате CIDR.");
        _ = Validate.Host(split[0]);
        int bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        int prefix = split.Length == 1 ? bits : Validate.Number(split[1], "Префикс", 0, bits);
        var bytes = address.GetAddressBytes();
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] &= (byte)(255 << Math.Clamp(8 * i + 8 - prefix, 0, 8));
        return new IPNetwork(new IPAddress(bytes), prefix);
    }

    public static bool Intersects(IPNetwork left, IPNetwork right) =>
        left.Contains(right.BaseAddress) || right.Contains(left.BaseAddress);

    private static readonly IPNetwork[] Reserved = new[] {
        "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12",
        "192.0.0.0/24","192.0.2.0/24","192.88.99.0/24","192.168.0.0/16","198.18.0.0/15",
        "198.51.100.0/24","203.0.113.0/24","224.0.0.0/3","::/96","::1/128","64:ff9b::/96",
        "64:ff9b:1::/48","100::/64","2001::/23","2001:db8::/32","2002::/16","fc00::/7",
        "fe80::/10","ff00::/8"
    }.Select(IPNetwork.Parse).ToArray();

    public static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !IPNetwork.Parse("2000::/3").Contains(ip))
            return false;
        return !Reserved.Any(n => n.Contains(ip));
    }
}
