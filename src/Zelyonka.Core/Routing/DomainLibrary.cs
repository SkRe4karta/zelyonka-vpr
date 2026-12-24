namespace Zelyonka.Core;

public sealed class NamedDomainList
{
    public Guid Id { get; set; }
    public string Name { get; set; } = "";
    public List<string> Domains { get; set; } = [];
}

// A routing editor owns a draft of the library. Only saving the whole routing
// page publishes it, together with all linked policies, in the same vault write.
public sealed class DomainLibrary(ClientState original)
{
    public const int NameLimit = 64;
    private readonly List<NamedDomainList> lists = original.Copy(original.DomainLists);
    public IReadOnlyList<NamedDomainList> Lists => lists;
    public NamedDomainList? Find(Guid? id) => lists.FirstOrDefault(x => x.Id == id);
    public string SuggestName(string basis = "Домены") =>
        UniqueName(lists.Select(x => x.Name).ToHashSet(StringComparer.OrdinalIgnoreCase), basis);

    private static string UniqueName(HashSet<string> names, string basis)
    {
        if (!names.Contains(basis)) return basis;
        for (int i = 2; ; i++)
        {
            string suffix = " " + i;
            string candidate = basis[..Math.Min(basis.Length, NameLimit - suffix.Length)].TrimEnd() + suffix;
            if (!names.Contains(candidate)) return candidate;
        }
    }

    private static IEnumerable<(Guid? Owner, RoutingPolicy Policy)> Policies(ClientState state)
    {
        yield return (null, state.Rules);
        foreach (var profile in state.Profiles)
            if (profile.CustomRules is { } own) yield return (profile.Id, own);
    }

    internal static void ValidateAndMigrate(ClientState state)
    {
        static ClientException Invalid() => new("Проверьте сохранённые списки доменов и привязки к профилям.");
        if (state.DomainLists == null) throw Invalid();
        var index = new Dictionary<Guid, NamedDomainList>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var list in state.DomainLists)
        {
            if (list == null || list.Id == Guid.Empty || !index.TryAdd(list.Id, list) || list.Domains == null)
                throw Invalid();
            list.Name = Validate.Text(list.Name, "Название списка", NameLimit);
            list.Domains = RoutingPolicy.NormalizeList(list.Domains, false);
            if (!names.Add(list.Name) || list.Domains.Count == 0) throw Invalid();
        }

        // Old profiles could contain identical but independent rules. Do not
        // implicitly bind them together, even when both lists were disabled.
        int number = 0;
        foreach (var (owner, policy) in Policies(state))
        {
            if (policy.DomainListId is { } id)
            {
                if (!index.TryGetValue(id, out var saved) || !policy.Domains.SequenceEqual(saved.Domains))
                    throw Invalid();
                continue;
            }
            if (policy.Domains.Count == 0) continue;
            string name = UniqueName(names, owner == null ? "Общие домены" : $"Домены профиля {++number}");
            var migrated = new NamedDomainList { Id = Guid.NewGuid(), Name = name, Domains = [.. policy.Domains] };
            policy.DomainListId = migrated.Id;
            state.DomainLists.Add(migrated);
            index.Add(migrated.Id, migrated);
            names.Add(name);
        }
    }

    public int OtherBindings(Guid id, Guid? owner) =>
        Policies(original).Count(pair => pair.Owner != owner && pair.Policy.DomainListId == id);

    public int SharedChanges(Guid? owner)
    {
        var changed = new HashSet<Guid>();
        var staged = lists.ToDictionary(x => x.Id);
        foreach (var before in original.DomainLists)
            if (staged.TryGetValue(before.Id, out var after) && !before.Domains.SequenceEqual(after.Domains))
                changed.Add(before.Id);
        return Policies(original).Count(p => p.Owner != owner && p.Policy.DomainListId is { } id && changed.Contains(id));
    }

    public void Save(RoutingPolicy draft, Guid? id, string name, IEnumerable<string> values)
    {
        var validName = Validate.Text(name, "Название списка", NameLimit);
        if (lists.Any(x => x.Id != id && x.Name.Equals(validName, StringComparison.OrdinalIgnoreCase)))
            throw new ClientException("Список с таким названием уже есть.");
        var domains = RoutingPolicy.NormalizeList(values, false);
        if (domains.Count == 0) throw new ClientException("Добавьте хотя бы один домен.");
        if (domains.Count + draft.Items.Count + draft.Applications.Count > 1024)
            throw new ClientException("Суммарный предел для списков и расширенных правил — 1024.");
        var entry = id == null ? new NamedDomainList { Id = Guid.NewGuid() } :
            Find(id) ?? throw new ClientException("Список не найден. Выберите другой.");
        entry.Name = validName;
        entry.Domains = domains;
        if (id == null) lists.Add(entry);
        draft.DomainListId = entry.Id;
        draft.Domains = [.. domains];
    }

    public static void Detach(RoutingPolicy draft)
    {
        draft.DomainListId = null;
        draft.Domains = [];
        draft.DomainMode = SplitListMode.Off;
    }

    public void Remove(Guid id, Guid? owner, RoutingPolicy draft)
    {
        if (OtherBindings(id, owner) != 0)
            throw new ClientException("Список используется в других правилах. Сначала отвяжите его.");
        lists.RemoveAll(x => x.Id == id);
        if (draft.DomainListId == id) Detach(draft);
    }

    public void Publish(ClientState state, Guid? owner, RoutingPolicy draft)
    {
        if (owner.HasValue && !state.Profiles.Any(p => p.Id == owner))
            throw new ClientException("Профиль больше не существует.");
        var entries = state.Copy(lists);
        var index = entries.ToDictionary(x => x.Id);
        RoutingPolicy Prepare(RoutingPolicy current)
        {
            var next = state.Copy(current);
            if (next.DomainListId is { } id)
            {
                if (!index.TryGetValue(id, out var linked))
                    throw new ClientException("Список используется в других правилах.");
                next.Domains = [.. linked.Domains];
            }
            next.NormalizeLists();
            return next;
        }
        bool Affected(RoutingPolicy policy) => policy.DomainListId is { } id &&
            (!index.TryGetValue(id, out var list) || !policy.Domains.SequenceEqual(list.Domains));

        // Validate every affected profile before touching any saved rule.
        var common = owner == null ? Prepare(draft) : Affected(state.Rules) ? Prepare(state.Rules) : state.Rules;
        var updates = new List<(Profile Profile, RoutingPolicy Rules)>();
        var checkedFeeds = new HashSet<(Guid, RoutingPolicy)>();
        foreach (var profile in state.Profiles)
        {
            RoutingPolicy selected;
            if (profile.Id == owner)
                selected = Prepare(draft);
            else if (profile.CustomRules != null)
            {
                if (!Affected(profile.CustomRules)) continue;
                selected = Prepare(profile.CustomRules);
            }
            else
            {
                if (common == state.Rules) continue;
                selected = common;
            }
            if (profile.SubscriptionId is { } sub && checkedFeeds.Add((sub, selected)))
                _ = state.Policy(new Profile { Engine = Engine.Xray, SubscriptionId = sub, CustomRules = selected });
            if (profile.Id == owner || profile.CustomRules != null)
                updates.Add((profile, selected));
        }
        state.DomainLists = entries;
        state.Rules = common;
        foreach (var (profile, rules) in updates) profile.CustomRules = rules;
    }
}
