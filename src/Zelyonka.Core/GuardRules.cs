namespace Zelyonka.Core;

// WFP can prove an executable path or an address at the connection layer,
// but cannot safely disambiguate host names behind a shared address.
public static class GuardRules
{
    public static IEnumerable<RouteRule> ProvenBypass(RoutingPolicy policy, bool allowLan)
    {
        if (policy.OnFailure != FailPolicy.Selective)
            yield break;
        var earlier = new List<RouteRule>();
        IEnumerable<RouteRule> effective = policy.Effective();
        if (allowLan)
            effective = effective.Concat(RoutePreview.LocalPrefixes
            .Select(cidr => new RouteRule { Kind = RuleKind.Network, Action = PathChoice.Direct, Value = cidr }));
        foreach (var rule in effective)
        {
            rule.Normalize();
            if (rule.Action != PathChoice.Direct)
            {
                earlier.Add(rule);
                continue;
            }
            if (rule.Kind is not (RuleKind.Application or RuleKind.Network))
                continue;
            var overlaps = earlier.Where(previous => !Disjoint(previous, rule));
            foreach (var part in RouteSlices.Split(rule.Transport, rule.PortRange, overlaps))
            {
                if (part.Needs != Evidence.None)
                    continue;
                yield return new RouteRule
                {
                    Id = rule.Id,
                    Kind = rule.Kind,
                    Action = PathChoice.Direct,
                    Value = rule.Value,
                    Transport = part.Transport,
                    PortRange = part.Ports
                };
            }
        }
    }

    public static RouteDecision DuringRecovery(RoutingPolicy policy, Traffic flow, bool allowLan)
    {
        if (policy.OnFailure == FailPolicy.Off)
            return policy.Decide(flow, true);
        if (policy.OnFailure == FailPolicy.Strict || flow.Port is 53 or 853)
            return new(PathChoice.Block, "Защита не разрешает этот запрос вне адаптера.");
        var exception = ProvenBypass(policy, allowLan).FirstOrDefault(x => x.Matches(flow) == true);
        if (exception != null)
            return new(PathChoice.Direct, "Прямое исключение WFP · " + exception.Value);
        return new(PathChoice.Block, "При остановке ядра нет подтверждённого исключения для этого приложения или IP.");
    }

    internal static bool Disjoint(RouteRule a, RouteRule b)
    {
        if (a.Transport != "" && b.Transport != "" && a.Transport != b.Transport)
            return true;
        if (a.PortRange != "" && b.PortRange != "")
        {
            var p = a.Ports();
            var q = b.Ports();
            if (p.High < q.Low || q.High < p.Low)
                return true;
        }
        if (a.Kind == RuleKind.Network && b.Kind == RuleKind.Network)
            return !Networks.Intersects(Networks.Parse(a.Value), Networks.Parse(b.Value));
        if (a.Kind == RuleKind.Application && b.Kind == RuleKind.Application)
            return !a.Value.Equals(b.Value, StringComparison.OrdinalIgnoreCase);
        return false;
    }
}
