using System.Text.Json;

namespace Zelyonka.Core;

// DPAPI protects the file contents. A decrypted file still has to be a
// structurally consistent client state before it can replace the active vault.
public static class StateValidation
{
    private static readonly JsonSerializerOptions ProposalOptions = new()
    {
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true
    };

    private static ClientException Invalid() =>
        new("В копии есть повреждённые или несовместимые настройки. Выберите другую версию.");

    public static void Check(ClientState state)
    {
        if (state.Version != 1 || state.Profiles == null || state.Servers == null || state.Subscriptions == null ||
            state.Selected == null || state.Settings == null || state.Rules == null)
            throw Invalid();
        var value = state.Settings;
        if (value.LastTab is < 0 or > 3 || value.LastProtocolTab is < 0 or > 2 || !Enum.IsDefined(value.DefaultService) ||
            !Enum.IsDefined(value.Theme) || !Enum.IsDefined(value.DefaultAccess) ||
            value.DefaultStrategy is not ("AsIs" or "IPIfNonMatch" or "IPOnDemand") ||
            value.LocalPort is < 1024 or > 65535 || value.SubscriptionHours is < 1 or > 168)
            throw Invalid();
        if (value.ProxyAuthentication)
            XrayConfig.CheckProxyLogin(value.ProxyUser, value.ProxyPassword);
        Validate.Dns(value.DefaultDns);
        if (value.GlobalDns == null) throw Invalid();
        DnsPlan.NormalizeGlobal(value.GlobalDns, value.UseIPv6);
        CheckRules(state.Rules);
        var hosts = new HashSet<Guid>();
        var providers = new HashSet<Guid>();
        var profiles = new Dictionary<Guid, Profile>(state.Profiles.Count);
        foreach (var host in state.Servers)
        {
            if (host == null || host.Id == Guid.Empty || !hosts.Add(host.Id) || !Enum.IsDefined(host.Login))
                throw Invalid();
            RemoteHost.ValidateServer(host);
        }
        foreach (var source in state.Subscriptions)
        {
            if (source == null || source.Id == Guid.Empty || !providers.Add(source.Id) ||
                source.RefreshHours is < 1 or > 168 || source.History == null || source.History.Count > RefreshHistory.Limit ||
                source.History.Any(e => e == null || !Enum.IsDefined(e.Status)))
                throw Invalid();
            Subscriptions.CheckUrl(source.Url);
            if (source.Policy != null)
                SubscriptionPolicy.ValidateOffer(source.Policy, active: true);
            if (source.PendingPolicy == null)
                continue;
            var proposals = JsonSerializer.Deserialize<List<PolicyProposal>>(source.PendingPolicy, ProposalOptions);
            if (proposals == null || proposals.Count is < 1 or > 8)
                throw Invalid();
            foreach (var offer in proposals)
                SubscriptionPolicy.ValidateOffer(offer, active: false);
        }
        foreach (var profile in state.Profiles)
        {
            if (profile == null || profile.Id == Guid.Empty || !profiles.TryAdd(profile.Id, profile) ||
                !Enum.IsDefined(profile.Engine) || !Enum.IsDefined(profile.Access) || !Enum.IsDefined(profile.Driver) ||
                profile.ServerId is { } server && !hosts.Contains(server) ||
                profile.SubscriptionId is { } sub && (!providers.Contains(sub) || profile.Engine != Engine.Xray) ||
                profile.Managed && (profile.ServerId == null || profile.Engine == Engine.Xray) ||
                (profile.PendingInstall || profile.PendingMeeting != null) && !profile.Managed)
                throw Invalid();

            if (profile.CustomRules is { } rules)
                CheckRules(rules);
            if (profile.Managed)
                _ = ManagedService.Command(profile, HostAction.Status);
            if (profile.PendingMeeting != null)
            {
                if (profile.Engine != Engine.OlcRtc || profile.PendingInstall)
                    throw Invalid();
                var pending = profile.PendingMeeting;
                RtcConfig.Check(pending.Settings);
                if (ManagedService.Digest(ManagedService.Config(pending.Settings)) != pending.Digest)
                    throw Invalid();
            }
            switch (profile.Engine)
            {
                case Engine.OlcRtc:
                    RtcConfig.Check(profile.Rtc ?? throw Invalid());
                    break;
                case Engine.Xray:
                    var parsed = XrayImport.Parse(profile.Payload);
                    if (parsed.Profiles.Count != 1 || parsed.Warnings.Count != 0 ||
                        parsed.Profiles[0].Protocol != profile.Protocol || parsed.Profiles[0].Host != profile.Host ||
                        parsed.Profiles[0].Port != profile.Port)
                        throw Invalid();
                    break;
                default:
                    var config = WireConfig.Parse(profile.Payload);
                    if (profile.Protocol == WireConfig.Awg20Protocol) config.RequireAwg20();
                    if (config.Amnezia && profile.Engine != Engine.AmneziaWG)
                        throw Invalid();
                    break;
            }
        }
        DomainLibrary.ValidateAndMigrate(state);
        if (state.Users == null || state.Users.Any(u => u == null) ||
            state.Users.Select(u => u.Id).Distinct().Count() != state.Users.Count)
            throw Invalid();
        foreach (var user in state.Users)
        {
            if (!profiles.TryGetValue(user.Parent, out var parent) || !parent.Managed || parent.Rtc?.Guest == true)
                throw new ClientException("Сначала сохраните профиль VPS, к которому привязаны ключи пользователей.");
            user.Check(parent);
        }
        // An archived or removed profile can leave a stale UI selection.
        foreach (var (tab, id) in state.Selected.ToArray())
            if (!profiles.TryGetValue(id, out var selected) || selected.Tab != tab || selected.Archived)
                state.Selected.Remove(tab);
    }

    private static void CheckRules(RoutingPolicy rules)
    {
        if (!Enum.IsDefined(rules.Mode) || !Enum.IsDefined(rules.OnFailure) ||
            rules.Items == null || rules.Items.Count > 1024 || rules.SubscriptionRuleCount != 0)
            throw Invalid();
        rules.NormalizeLists();
        var ids = new HashSet<Guid>();
        foreach (var rule in rules.Items)
        {
            if (rule == null || rule.Id == Guid.Empty || !ids.Add(rule.Id) || !Enum.IsDefined(rule.Action))
                throw Invalid();
            rule.Normalize();
        }
    }
}
