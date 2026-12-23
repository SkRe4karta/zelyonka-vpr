using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Zelyonka.Core;

// Stored only inside the encrypted vault. Never serialize this type to SSH.
public sealed class AccessUser
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid Parent { get; set; }
    public string Name { get; set; } = "";
    public string Secret { get; set; } = "";
    public string PublicKey { get; set; } = "";
    public string Psk { get; set; } = "";
    public string Room { get; set; } = "";
    public string Identity { get; set; } = "";
    public int Slot { get; set; }
    public long Used { get; set; }
    public long Limit { get; set; }
    public long Expires { get; set; }
    public bool Enabled { get; set; } = true;
    public bool Pending { get; set; } = true;
    public bool Applied { get; set; }
    public DateTimeOffset? Checked { get; set; }
    [JsonIgnore] public bool Expired => Expires > 0 && Expires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    [JsonIgnore] public bool Over => Limit > 0 && Used >= Limit;
    [JsonIgnore] public bool Allowed => Enabled && !Expired && !Over;
    [JsonIgnore] public string Status => Pending ? "Ожидает отправки" : !Enabled ? "Отключён" :
        Expired ? "Срок истёк" : Over ? "Лимит исчерпан" : Applied ? "Разрешён" : "Не подтверждён";

    public static bool Supports(Profile p) => p.Managed && p.ServerId != null && !p.Archived &&
        !p.PendingInstall && p.PendingMeeting == null &&
        (p.Engine is Engine.WireGuard or Engine.AmneziaWG ||
            p.Engine == Engine.OlcRtc && p.Rtc is { Guest: false, Service: ServiceKind.Telemost });

    public bool ConflictsWithMeeting(string previousRoom, RtcOptions next) =>
        next.Service != ServiceKind.Telemost || (Room == previousRoom) != (Room == next.Room) ||
        Identity == ManagedService.Digest(next.Key.ToLowerInvariant());

    // The managed profile is already the owner's client. Never create an
    // AccessUser with the owner's key, even when the member list is empty.
    public static AccessUser QuickMeeting(Profile p, IEnumerable<AccessUser> previous)
    {
        if (p.Engine != Engine.OlcRtc || !Supports(p))
            throw new ClientException("Сначала установите olcRTC с Телемостом на VPS.");
        var users = previous.Where(u => u.Parent == p.Id).ToArray();
        if (users.Any(u => u.Pending))
            throw new ClientException("Завершите выдачу предыдущего ключа или обновите список по SSH.");
        if (users.Length >= 252) throw new ClientException("В этой службе уже 252 пользователя.");
        string room = users.FirstOrDefault()?.Room ?? p.Rtc!.Room;
        if (users.Any(u => u.Room != room))
            throw new ClientException("Уточните встречу. Обновите список пользователей по SSH.");
        var names = users.Select(u => u.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        int index = 1;
        while (names.Contains("Участник " + index)) index++;
        return Issue(p, "Участник " + index, room);
    }

    public static AccessUser Issue(Profile p, string name, string room = "")
    {
        if (!Supports(p)) throw new ClientException("Сначала завершите установку протокола на VPS.");
        var user = new AccessUser { Parent = p.Id, Name = Validate.Text(name, "Имя", 64) };
        if (p.Engine == Engine.OlcRtc)
        {
            // Existing installations can have a separate, already issued room.
            user.Room = RtcConfig.NormalizeRoom(ServiceKind.Telemost, room.Length == 0 ? p.Rtc!.Room : room);
            user.Secret = RtcConfig.NewKey();
            user.Identity = ManagedService.Digest(user.Secret);
        }
        else
        {
            (user.Secret, user.PublicKey) = ProvisionPlan.MakePair();
            user.Psk = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            user.Identity = ManagedService.Digest(user.PublicKey);
        }
        user.Check(p);
        return user;
    }

    internal void Check(Profile p)
    {
        Name = Validate.Text(Name, "Имя", 64);
        bool rtc = p.Engine == Engine.OlcRtc;
        if (Id == Guid.Empty || Parent != p.Id || Limit < 0 || Used < 0 || Expires is < 0 or > 253402214399 ||
            !Regex.IsMatch(Identity, @"\A[a-f0-9]{64}\z") ||
            (rtc ? Slot != 0 || Room != RtcConfig.NormalizeRoom(ServiceKind.Telemost, Room) ||
                p.Rtc == null || PublicKey.Length != 0 || Psk.Length != 0 ||
                Identity == ManagedService.Digest(p.Rtc.Key.ToLowerInvariant()) :
                !(Pending && Slot == 0) && Slot is < 3 or > 254))
            throw new ClientException("Проверьте параметры пользователя VPS.");
        if (Secret.Length == 0 && !Pending) return; // Issued by another PC.
        if (rtc ? !Regex.IsMatch(Secret, @"\A[a-f0-9]{64}\z") || Identity != ManagedService.Digest(Secret) :
            Identity != ManagedService.Digest(PublicKey) || new[] { Secret, PublicKey, Psk }.Any(k =>
                !Convert.TryFromBase64String(k, new byte[32], out int size) || size != 32))
            throw new ClientException("Повреждены данные ключа пользователя.");
    }

    private void CheckExport(Profile p)
    {
        Check(p);
        if (!Supports(p) || Pending || !Allowed || !Applied || Secret.Length == 0)
            throw new ClientException("Нужен подтверждённый ключ, созданный на этом компьютере.");
    }

    public RtcOptions ClientMeeting(Profile p)
    {
        CheckExport(p);
        if (p.Engine != Engine.OlcRtc || p.Rtc == null) throw new ClientException("Выберите профиль olcRTC.");
        var rtc = new ClientState().Copy(p.Rtc);
        rtc.Room = Room;
        rtc.Key = Secret;
        rtc.Stats = false;
        rtc.ServerIceAddress = "";
        RtcConfig.Check(rtc);
        return rtc;
    }

    public string Configuration(Profile p)
    {
        if (p.Engine == Engine.OlcRtc) return RtcShare.Configuration(ClientMeeting(p));
        CheckExport(p);
        var config = WireConfig.Parse(p.Payload);
        var address = Networks.Parse(p.Network, true).BaseAddress.ToString();
        config.Interface["PrivateKey"] = Secret;
        config.Interface["Address"] = address[..^1] + Slot + "/32";
        config.Peers.Single()["PresharedKey"] = Psk;
        return WireConfig.Parse(config.Write()).Write();
    }

    internal byte[] Request(Profile p)
    {
        Check(p);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            op = Pending ? "create" : "update", id = Id.ToString("N"), name = Name,
            enabled = Enabled, limit = Limit, expires = Expires, identity = Identity,
            key = Pending ? (p.Rtc == null ? PublicKey : Secret) : "",
            psk = Pending ? Psk : "", room = Room
        });
    }
}

public static partial class RemoteHost
{
    // A reply cannot supply local private keys, paths, host settings or profile identifiers.
    private sealed record Entry(string Id, string Name, string Identity, int Slot, long Used,
        long Limit, long Expires, bool Enabled, bool Applied, string Room);

    internal static List<AccessUser> ReadUsers(Profile p, List<AccessUser> previous, string response)
    {
        var entries = JsonSerializer.Deserialize<List<Entry>>(response, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase, AllowDuplicateProperties = false,
            RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true
        }) ?? throw new ClientException("Нет ответа службы учёта.");
        var result = new List<AccessUser>();
        foreach (var e in entries)
        {
            var id = Guid.ParseExact(e.Id, "N");
            var old = previous.SingleOrDefault(u => u.Id == id && u.Parent == p.Id);
            if (old != null && (old.Identity != e.Identity || old.Room != e.Room ||
                !old.Pending && old.Slot != e.Slot))
                throw new ClientException("Параметры ключа на сервере изменились. Локальные ключи сохранены.");
            var user = old == null ? new AccessUser { Id = id, Parent = p.Id } : new ClientState().Copy(old);
            user.Name = e.Name;
            user.Identity = e.Identity;
            user.Room = e.Room;
            user.Slot = e.Slot;
            user.Used = e.Used;
            user.Limit = e.Limit;
            user.Expires = e.Expires;
            user.Enabled = e.Enabled;
            user.Applied = e.Applied;
            user.Pending = false;
            user.Checked = DateTimeOffset.UtcNow;
            user.Check(p);
            result.Add(user);
        }
        if (result.Count > 252 || result.Select(u => u.Id).Distinct().Count() != result.Count ||
            result.Select(u => u.Identity).Distinct().Count() != result.Count ||
            result.Select(u => u.Room).Distinct().Count() > 1)
            throw new ClientException("Список пользователей на сервере повреждён.");
        return result;
    }

    public static Task<List<AccessUser>> UsersAsync(Server server, SshCredential secret, int seconds, Profile[] profiles,
        List<AccessUser> previous, AccessUser? change, CancellationToken ct) =>
        WithSession(server, secret, seconds, ct, async client =>
        {
            var result = new List<AccessUser>();
            foreach (var p in profiles)
            {
                if (!AccessUser.Supports(p) || p.ServerId != server.Id || change != null && p.Id != change.Parent)
                    throw new ClientException("Проверьте привязку протокола к VPS.");
                _ = ManagedService.Command(p, HostAction.Status);
                var kind = p.Engine switch { Engine.WireGuard => "wg", Engine.AmneziaWG => "awg", _ => "rtc" };
                var hash = ManagedService.Digest(ProvisionPlan.Resource("members.py").TrimEnd() + "\n");
                var script = Script("manage.sh", p.TunnelName, p.Id.ToString("N"), "members", "none",
                    p.ServiceDigest, kind, hash, CoreKit.Digest(CoreKit.RtcServer).ToLowerInvariant());
                byte[] request = change?.Request(p) ?? "{\"op\":\"list\"}"u8.ToArray();
                try
                {
                    var updates = ReadUsers(p, previous, await Run(client, script, ct, request));
                    if (change != null && !updates.Any(u => u.Id == change.Id && u.Enabled == change.Enabled &&
                        u.Limit == change.Limit && u.Expires == change.Expires && u.Name == change.Name))
                        throw new ClientException("VPS не подтвердил изменение. Обновите список.");
                    result.AddRange(updates);
                }
                finally { CryptographicOperations.ZeroMemory(request); }
            }
            return result;
        });
}
