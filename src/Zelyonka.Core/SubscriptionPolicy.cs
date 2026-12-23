using System.Net;
using System.Text.Json;

namespace Zelyonka.Core;

public static class SubscriptionPolicy
{
    private static PolicyProposal? Active(ClientState state, Profile profile) =>
        profile is { Engine: Engine.Xray, SubscriptionId: Guid id } ?
            state.Subscriptions.SingleOrDefault(x => x.Id == id && x.PolicyEnabled)?.Policy : null;

    // Launch from a snapshot. Detaching a profile or turning off its feed
    // policy must immediately restore all original settings, including DNS.
    public static Profile EffectiveProfile(this ClientState state, Profile source)
    {
        var copy = state.Copy(source);
        if (string.IsNullOrWhiteSpace(state.Settings.GlobalDns) && Active(state, source) is { } policy)
            ApplyDns(copy, policy, state.Settings);
        return copy;
    }

    private static void ApplyDns(Profile copy, PolicyProposal policy, Preferences settings)
    {
        if (copy.DnsHttps.Length != 0 || copy.Dns.Length != 0) return;
        if (policy.DnsHttps != null)
            copy.DnsHttps = DnsPlan.HttpsEndpoint(policy.DnsHttps, settings.UseIPv6);
        else if (policy.Dns.Length != 0)
        {
            copy.Dns = string.Join(", ", policy.Dns);
            copy.LocalResolver = true;
        }
        else return;
        DnsPlan.Check(copy, settings);
    }

    internal static RoutingPolicy Resolve(ClientState state, Profile source)
    {
        var personal = source.CustomRules ?? state.Rules;
        var active = Active(state, source);
        return active == null ? personal : Combine(state, personal, active);
    }

    private static RoutingPolicy Combine(ClientState state, RoutingPolicy personal, PolicyProposal active)
    {
        if (active.Items.Count == 0) return personal;
        var edit = PolicyEdit.Analyze(personal, active, true);
        if (edit.NewRules.Count == 0) return personal;
        var merged = state.Copy(personal);
        var scratch = new Profile { CustomRules = merged };
        edit.Apply(state, scratch, preserveIds: true);
        merged.SubscriptionRuleCount = edit.NewRules.Count;
        return merged;
    }

    internal static void Approve(ClientState state, Subscription source, PolicyProposal choice, bool dns, bool routes, bool direct)
    {
        if (choice.Disable)
        {
            source.PolicyEnabled = false;
            return;
        }
        var approved = state.Copy(choice);
        if (!dns)
        {
            approved.DnsHttps = null;
            approved.Dns = [];
        }
        approved.Items.RemoveAll(r => r.Action == PathChoice.Direct ? !direct : !routes);
        foreach (var rule in approved.Items) rule.Id = Guid.NewGuid();
        ValidateOffer(approved, active: true);
        ValidateActivation(state, source, approved);
        source.Policy = approved;
        source.PolicyAccepted = DateTimeOffset.UtcNow;
        source.PolicyEnabled = true;
    }

    public static void SetEnabled(ClientState state, Subscription source, bool enabled)
    {
        if (enabled && source.Policy is { } policy)
            ValidateActivation(state, source, policy);
        source.PolicyEnabled = enabled;
    }

    private static void ValidateActivation(ClientState state, Subscription source, PolicyProposal approved)
    {
        // A bad update must not overwrite a working policy. Validate shared
        // rule sets only once even for a subscription with thousands of nodes.
        var dnsModes = new HashSet<(string, int, string, bool, bool)>();
        var profiles = state.Profiles.Where(p => p.SubscriptionId == source.Id && !p.Archived);
        foreach (var group in profiles.GroupBy(p => p.CustomRules ?? state.Rules))
        {
            var combined = Combine(state, group.Key, approved);
            foreach (var profile in group)
            {
                if (profile.SeparateTun) AlternateTun.Check(profile, state.Settings, combined);
                if (profile.DnsHttps == "" && profile.Dns == "" &&
                    dnsModes.Add((profile.SplitDns, profile.DnsTimeout, profile.QueryStrategy, profile.UseTcpDns, profile.DisableDnsCache)))
                    ApplyDns(state.Copy(profile), approved, state.Settings);
            }
        }
    }

    internal static void ValidateOffer(PolicyProposal? offer, bool active)
    {
        static ClientException Invalid() => new("Проверьте правила и DNS подписки.");
        if (offer == null || offer.Items == null || offer.Items.Count > 256 || offer.Dns == null ||
            offer.Dns.Length > 8 || offer.Unsupported < 0 || offer.GeoSkipped < 0 ||
            offer.Dns.Length > 0 && offer.DnsHttps != null ||
            offer.Disable && (offer.Items.Count > 0 || offer.Dns.Length != 0 || offer.DnsHttps != null) ||
            active && (offer.Disable || offer.Items.Count == 0 && offer.Dns.Length == 0 && offer.DnsHttps == null))
            throw Invalid();
        if (offer.Title != null) Validate.Text(offer.Title, "Название", 100);
        foreach (string? host in new[] { offer.GeoIpHost, offer.GeoSiteHost })
            if (host != null && !Subscriptions.IsExternalHost(Validate.Host(host))) throw Invalid();
        foreach (string server in offer.Dns)
            if (server == null || !IPAddress.TryParse(server, out var address) || !Networks.IsPublic(address) ||
                Validate.Host(server) != address.ToString()) throw Invalid();
        if (offer.DnsHttps != null)
            _ = DnsPlan.HttpsEndpoint(offer.DnsHttps, true);
        var ids = new HashSet<Guid>();
        foreach (var rule in offer.Items)
        {
            if (rule == null || !rule.Enabled || !Enum.IsDefined(rule.Action) || rule.Kind == RuleKind.Application ||
                rule.PortRange != "" || rule.Transport != "" ||
                active && (rule.Id == Guid.Empty || !ids.Add(rule.Id)))
                throw Invalid();
            rule.Normalize();
        }
    }

    internal static IEnumerable<(string Label, string[] Domains)> DomainSources(Subscription source)
    {
        static IEnumerable<(string, string[])> From(Subscription feed, PolicyProposal offer, string status)
        {
            foreach (var group in offer.Items.Where(r => r.Kind == RuleKind.DomainTree && r.Enabled).GroupBy(r => r.Action))
            {
                var action = group.Key switch { PathChoice.Block => "Блокировка", PathChoice.Direct => "Напрямую", _ => "VPN" };
                string title = offer.DisplayTitle is { } name ? " · " + name : "";
                yield return ($"{feed.DisplayName} · {status}{title} · {action}",
                    group.Select(r => r.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToArray());
            }
        }
        if (source.Policy != null)
            foreach (var item in From(source, source.Policy, source.PolicyEnabled ? "Действует" : "Выключено"))
                yield return item;
        if (source.PendingPolicy == null) yield break;
        var offers = JsonSerializer.Deserialize<List<PolicyProposal>>(source.PendingPolicy)!;
        for (int i = 0; i < offers.Count; i++)
            foreach (var item in From(source, offers[i], offers.Count > 1 ? $"На проверке {i + 1}" : "На проверке"))
                yield return item;
    }
}
