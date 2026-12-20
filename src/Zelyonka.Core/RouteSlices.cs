namespace Zelyonka.Core;

[Flags]
internal enum Evidence
{
    None = 0, Process = 1, Domain = 2, Address = 4
}

internal readonly record struct RouteSlice(string Transport, int Low, int High, Evidence Needs)
{
    internal string Ports => Low == 1 && High == 65535 ? "" : Low == High ? Low.ToString() : $"{Low}-{High}";
}

// Higher-priority rules can require evidence (SNI, IP or process path) that is
// not available on every flow. Restrict those requirements to overlapping ports
// and transports. In particular a TCP web rule must not suppress all UDP.
internal static class RouteSlices
{
    internal static Evidence Kind(RouteRule rule) => rule.Kind switch
    {
        RuleKind.Application => Evidence.Process,
        RuleKind.Network => Evidence.Address,
        _ => Evidence.Domain
    };

    internal static IEnumerable<RouteSlice> Split(string transport, string ports, IEnumerable<RouteRule> earlier)
    {
        int start = 1, end = 65535;
        if (ports.Length != 0)
            (start, end) = new RouteRule { PortRange = ports }.Ports();
        var restrictions = earlier.ToArray();
        if (restrictions.Length == 0)
        {
            yield return new(transport, start, end, Evidence.None);
            yield break;
        }
        List<RouteSlice> ForProtocol(string protocol)
        {
            // Ordered boundary changes give at most 2n+1 intervals. Count
            // overlapping requirements of the same kind rather than toggling.
            var changes = new List<(int At, Evidence Kind, int Delta)>();
            foreach (var r in restrictions)
            {
                if (r.Transport != "" && r.Transport != protocol)
                    continue;
                (int lo, int hi) = r.PortRange == "" ? (1, 65535) : r.Ports();
                lo = Math.Max(start, lo);
                hi = Math.Min(end, hi);
                if (lo > hi)
                    continue;
                changes.Add((lo, Kind(r), 1));
                changes.Add((hi + 1, Kind(r), -1));
            }
            changes.Add((end + 1, Evidence.None, 0));
            changes.Sort((a, b) => a.At.CompareTo(b.At));
            var result = new List<RouteSlice>();
            var count = new int[5];
            int cursor = start;
            Evidence active = Evidence.None;
            foreach (var (where, kind, delta) in changes)
            {
                if (cursor < where)
                {
                    if (result.Count > 0 && result[^1].Needs == active)
                        result[^1] = result[^1] with
                        {
                            High = where - 1
                        };
                    else
                        result.Add(new(protocol, cursor, where - 1, active));
                    cursor = where;
                }
                if (kind == Evidence.None)
                    continue;
                if ((count[(int)kind] += delta) > 0)
                    active |= kind;
                else
                    active &= ~kind;
            }
            return result;
        }
        if (transport != "")
        {
            foreach (var part in ForProtocol(transport))
                yield return part;
            yield break;
        }
        var tcp = ForProtocol("tcp");
        var udp = ForProtocol("udp");
        if (tcp.Count == udp.Count && tcp.Zip(udp).All(pair => (pair.First with { Transport = "udp" }) == pair.Second))
        {
            foreach (var part in tcp)
                yield return part with
                {
                    Transport = ""
                };
            yield break;
        }
        foreach (var part in tcp)
            yield return part;
        foreach (var part in udp)
            yield return part;
    }
}
