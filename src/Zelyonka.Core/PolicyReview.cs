using System.Text;

namespace Zelyonka.Core;

// A proposed route is always appended below the user's rules. Preview and commit use the same plan.
public sealed record PolicyEdit(IReadOnlyList<RouteRule> NewRules, int Conflicts, int Duplicates,
    int InactiveDirect, bool EnableExceptions)
{
    internal static PolicyEdit Analyze(RoutingPolicy current, PolicyProposal choice, bool allowDirect, bool allowProtected = true)
    {
        int conflicts = 0, duplicates = 0;
        var added = new List<RouteRule>();
        var domainList = current.DomainMode == SplitListMode.Off ? [] :
            current.Domains.Select(value => new RouteRule { Kind = RuleKind.DomainTree, Value = value,
                Action = current.DomainMode == SplitListMode.Only ? PathChoice.Tunnel : PathChoice.Direct }).ToArray();
        foreach (var route in choice.Items)
        {
            if (route.Action == PathChoice.Direct ? !allowDirect : !allowProtected)
                continue;
            route.Normalize();
            if (route.Kind == RuleKind.Application || !Enum.IsDefined(route.Action) || !route.Enabled)
                throw new ClientException("Подписка содержит недопустимое правило.");
            var earlier = current.Items.Concat(added).FirstOrDefault(existing =>
                existing.Kind == route.Kind && existing.Value == route.Value &&
                existing.PortRange == route.PortRange && existing.Transport == route.Transport ||
                current.Active(existing) && existing.Covers(route));
            if (earlier != null)
            {
                if (earlier.Action == route.Action && current.Active(earlier))
                    duplicates++;
                else
                    conflicts++;
                continue;
            }
            // Skip redundant or conflicting entries whenever personal domains already settle a match.
            if (domainList.FirstOrDefault(x => x.Covers(route) || route.Covers(x)) is { } personal)
            {
                if (personal.Action == route.Action && personal.Covers(route)) duplicates++;
                else conflicts++;
                continue;
            }
            added.Add(route);
        }
        bool switches = current.Mode == TrafficMode.All && added.Any(x => x.Action == PathChoice.Direct);
        int dormant = switches ? current.Items.Count(x => x.Action == PathChoice.Direct && x.Enabled) : 0;
        return new PolicyEdit(added, conflicts, duplicates, dormant, switches);
    }

    internal void Apply(ClientState state, Profile target, bool preserveIds = false)
    {
        if (NewRules.Count == 0)
            return;
        var policy = target.CustomRules ??= state.Copy(state.Rules);
        if (policy.Items.Count + policy.Applications.Count + policy.Domains.Count + NewRules.Count > 1024)
            throw new ClientException("Будет превышен лимит 1024 правил на профиль. Уменьшите число правил.");
        if (EnableExceptions)
        {
            // Moving away from All must never revive old direct routes without approval.
            foreach (var old in policy.Items.Where(x => x.Action == PathChoice.Direct))
                old.Enabled = false;
            policy.Mode = TrafficMode.Except;
        }
        foreach (var route in NewRules)
        {
            var copy = state.Copy(route);
            if (!preserveIds || copy.Id == Guid.Empty)
                copy.Id = Guid.NewGuid();
            policy.Items.Add(copy);
        }
    }
}

public static class PolicyReview
{
    public static string Describe(ClientState state, IEnumerable<Profile> targets, PolicyProposal proposal, bool subscription = false)
    {
        if (proposal.Disable)
            return subscription ? "Правила останутся в подписке. Их можно будет включить заново." : "Без изменений.";
        var items = targets.ToList();
        if (items.Count == 0)
            return "Нет выбранных профилей.";
        var message = new StringBuilder();
        if (subscription && (proposal.DnsHttps != null || proposal.Dns.Length > 0))
            message.AppendLine($"Профилей без собственного DNS — {items.Count(x => x.DnsHttps == "" && x.Dns == "")}.");
        if (!subscription && proposal.DnsHttps != null)
            message.AppendLine($"DNS over HTTPS для профилей без собственного DoH — {items.Count(x => x.DnsHttps == "")}. Уже настроенные DoH останутся без изменений.");
        if (!subscription && proposal.Dns.Length > 0)
        {
            var before = items.Where(p => p.DnsHttps == "").Select(p => p.Dns == "" ? state.Settings.DefaultDns : p.Dns)
                .GroupBy(s => s).ToArray();
            string requested = string.Join(", ", proposal.Dns);
            foreach (var group in before.Take(4))
                message.AppendLine(group.Key == requested
                    ? $"DNS уже совпадает. Профилей с таким адресом — {group.Count()}."
                    : $"DNS · {group.Key}  →  {requested} ({group.Count()})");
            if (before.Length > 4)
                message.AppendLine($"Других вариантов DNS — {before.Length - 4}.");
            int secure = items.Count(p => p.DnsHttps != "");
            if (secure > 0)
                message.AppendLine($"Профили с DoH сохранят свой DNS — {secure}.");
        }
        if (proposal.Items.Count != 0)
        {
            int added = 0, direct = 0, conflicts = 0, duplicates = 0, changed = 0, inactive = 0;
            foreach (var group in items.GroupBy(p => p.CustomRules ?? state.Rules))
            {
                var edit = PolicyEdit.Analyze(group.Key, proposal, true);
                int count = group.Count();
                added += count * edit.NewRules.Count;
                direct += count * edit.NewRules.Count(x => x.Action == PathChoice.Direct);
                conflicts += count * edit.Conflicts;
                duplicates += count * edit.Duplicates;
                if (edit.EnableExceptions)
                    changed += count;
                inactive += count * edit.InactiveDirect;
            }
            message.AppendLine($"Новых правил во всех профилях — {added}. Из них напрямую — {direct}.");
            if (conflicts + duplicates > 0)
                message.AppendLine($"Пропустим конфликты ({conflicts}) и повторы ({duplicates}).");
            if (changed > 0)
                message.AppendLine($"Профилей, которые перейдут в режим с исключениями, — {changed}.");
            if (inactive > 0)
                message.AppendLine($"Прежние неактивные исключения останутся выключены ({inactive}).");
        }
        return message.Length == 0 ? "Совместимых изменений нет." : message.ToString().TrimEnd();
    }

    public static void Apply(ClientState state, IEnumerable<Profile> targets, PolicyProposal proposal, bool dns, bool routes, bool direct)
    {
        string? servers = dns && proposal.Dns.Length > 0 ? string.Join(", ", Validate.Dns(string.Join(",", proposal.Dns))) : null;
        var plans = new Dictionary<RoutingPolicy, PolicyEdit>();
        foreach (var target in targets)
        {
            if (dns && proposal.DnsHttps != null && target.DnsHttps == "")
            {
                target.DnsHttps = DnsPlan.HttpsEndpoint(proposal.DnsHttps, state.Settings.UseIPv6);
                DnsPlan.Check(target, state.Settings);
            }
            else if (servers != null && target.DnsHttps == "")
            {
                target.Dns = servers;
                DnsPlan.Check(target, state.Settings);
            }
            if ((!routes && !direct) || proposal.Items.Count == 0)
                continue;
            var current = target.CustomRules ?? state.Rules;
            if (!plans.TryGetValue(current, out var edit))
                plans[current] = edit = PolicyEdit.Analyze(current, proposal, direct, routes);
            edit.Apply(state, target);
        }
    }
}
