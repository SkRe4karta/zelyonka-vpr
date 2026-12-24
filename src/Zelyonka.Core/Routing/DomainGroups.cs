using System.Text.Json.Serialization;

namespace Zelyonka.Core;

// Each suffix has exactly one destination. Session snapshots carry their
// own copy so editing a reusable set cannot alter a running connection.
public sealed class DomainGroups
{
    public List<string> Direct { get; set; } = [];
    public List<string> Block { get; set; } = [];
    public List<string> Proxy { get; set; } = [];
    public bool? ProxyByDefault { get; set; }
    [JsonIgnore] public int Count => Direct.Count + Block.Count + Proxy.Count;

    public DomainGroups Copy() => new()
    {
        Direct = [.. Direct], Block = [.. Block], Proxy = [.. Proxy], ProxyByDefault = ProxyByDefault
    };

    internal bool SameAs(DomainGroups? other) => other != null && ProxyByDefault == other.ProxyByDefault &&
        Direct.SequenceEqual(other.Direct) && Block.SequenceEqual(other.Block) && Proxy.SequenceEqual(other.Proxy);

    public DomainGroups Normalized()
    {
        if (Direct == null || Block == null || Proxy == null)
            throw new ClientException("В наборе отсутствует раздел доменов.");
        var used = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        List<string> Normalize(List<string> source, string label)
        {
            var result = RoutingPolicy.NormalizeList(source, false);
            foreach (var host in result)
            {
                if (!used.TryAdd(host, label))
                    throw new ClientException($"{host} указан в {used[host]} и {label}. Оставьте его в одном разделе.");
                if (used.Count > 1024) throw new ClientException("В одном наборе может быть до 1024 доменов.");
            }
            return result;
        }
        var valid = new DomainGroups
        {
            Direct = Normalize(Direct, "Direct"), Block = Normalize(Block, "Block"),
            Proxy = Normalize(Proxy, "Proxy"), ProxyByDefault = ProxyByDefault
        };
        if (valid.Count == 0) throw new ClientException("Добавьте хотя бы один домен.");
        return valid;
    }

    internal IEnumerable<RouteRule> Rules()
    {
        static IEnumerable<RouteRule> Entries(List<string> hosts, PathChoice action) =>
            hosts.Select(host => new RouteRule { Kind = RuleKind.DomainTree, Value = host, Action = action });
        // A more specific suffix is always longer than the parent it overrides.
        return Entries(Block, PathChoice.Block).Concat(Entries(Direct, PathChoice.Direct))
            .Concat(Entries(Proxy, PathChoice.Tunnel)).OrderByDescending(rule => rule.Value.Length);
    }
}
