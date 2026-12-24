using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Zelyonka.Core;

public sealed class WireConfig
{
    private static readonly string[] Standard = ["PrivateKey", "Address", "ListenPort", "DNS", "MTU", "Table"];
    public const string Awg20Protocol = "awg2";
    // The 2.0 UAPI has these fields and a scalar peer keepalive. Only an
    // explicit deployment selects this profile. A .conf has no version tag.
    private static readonly string[] Awg20Required = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"];
    private static readonly string[] Awg20Extensions = [.. Awg20Required, "I1", "I2", "I3", "I4", "I5"];
    private static readonly string[] Extension = [.. Awg20Extensions, "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
        "MaxHandshakeAttempts", "RandomTrailers", "ContentPaddingAddition", "HeaderProtectionKey", "DisableCookies"];
    private static readonly string[] PeerKeys = ["PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"];
    public Dictionary<string, string> Interface { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<Dictionary<string, string>> Peers { get; } = [];
    public IEnumerable<IPNetwork> Allowed => Peers.SelectMany(p => Validate.List(p["AllowedIPs"])).Select(x => Networks.Parse(x));
    public bool Amnezia => Interface.Keys.Any(k => Extension.Contains(k)) ||
        Peers.Any(x => x.GetValueOrDefault("PersistentKeepalive")?.Contains('-') == true);

    public static WireConfig Parse(string text)
    {
        if (text.Length > 512 * 1024)
            throw new ClientException("Слишком большой файл WireGuard.");
        var cfg = new WireConfig();
        Dictionary<string, string>? block = null;
        // Repeated AllowedIPs lines are common in split-tunnel exports.
        // Collect once instead of reallocating the entire list for every line.
        var repeated = new Dictionary<(Dictionary<string, string> Block, string Key), StringBuilder>();
        int lineNo = 0;
        foreach (var raw in text.TrimStart('\uFEFF').Split('\n'))
        {
            lineNo++;
            string line = raw.Split('#', 2)[0].Trim();
            if (line.Length == 0)
                continue;
            if (line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase) && block is null)
            {
                block = cfg.Interface;
                continue;
            }
            if (line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase) && block != null && cfg.Peers.Count < 256)
            {
                block = new(StringComparer.OrdinalIgnoreCase);
                cfg.Peers.Add(block);
                continue;
            }
            int index = line.IndexOf('=');
            if (block == null || index <= 0 || line.Length > 8192 || line.Any(c => c is '\r' or '\0'))
                throw new ClientException($"Неверная секция или строка {lineNo}.");
            string name = line[..index].Trim(), value = line[(index + 1)..].Trim();
            var known = block == cfg.Interface ? Standard.Concat(Extension) : PeerKeys;
            string key = known.FirstOrDefault(x => x.Equals(name, StringComparison.OrdinalIgnoreCase))
                ?? throw new ClientException($"Недопустимый параметр в строке {lineNo}. Команды и неизвестные поля запрещены.");
            if (value.Length == 0)
                throw new ClientException($"Пустое поле {key}, строка {lineNo}.");
            if (block.TryGetValue(key, out string? previous))
            {
                if (key is not ("AllowedIPs" or "DNS" or "Address"))
                    throw new ClientException($"Поле {key} встречается дважды, строка {lineNo}.");
                var target = (block, key);
                if (!repeated.TryGetValue(target, out var buffer))
                    repeated[target] = buffer = new StringBuilder(previous);
                buffer.Append(", ").Append(value);
                continue;
            }
            block[key] = value;
        }
        foreach (var (target, buffer) in repeated)
            target.Block[target.Key] = buffer.ToString();
        cfg.Check();
        return cfg;
    }

    private static string Required(Dictionary<string, string> data, string key) =>
        data.GetValueOrDefault(key) ?? throw new ClientException($"Отсутствует поле {key}.");
    private static (uint Low, uint High) Range(string raw, string key, uint limit)
    {
        var t = raw.Split('-');
        if (t.Length > 2 || !uint.TryParse(t[0], out var low) || !uint.TryParse(t[^1], out var high) ||
            low > high || high > limit)
            throw new ClientException($"Недопустимый диапазон {key}.");
        return (low, high);
    }

    private void Check()
    {
        Validate.Key32(Required(Interface, "PrivateKey"));
        var addresses = Validate.List(Required(Interface, "Address"));
        if (addresses.Length == 0)
            throw new ClientException("Не задан адрес интерфейса.");
        foreach (string address in addresses)
            _ = Networks.Parse(address);
        if (Interface.TryGetValue("ListenPort", out var listen))
            Validate.Number(listen, "ListenPort", 0, 65535);
        if (Interface.TryGetValue("MTU", out var mtu))
            Validate.Number(mtu, "MTU", addresses.Any(a => a.Contains(':')) ? 1280 : 576, 65535);
        if (Interface.TryGetValue("Table", out var table) && table is not ("auto" or "off" or "main"))
            throw new ClientException("Недопустимый режим таблицы маршрутизации.");
        if (Interface.TryGetValue("DNS", out var dns))
            foreach (var token in Validate.List(dns))
                _ = Validate.Host(token);

        List<(uint Low, uint High)> headers = [];
        foreach (string key in Interface.Keys.Intersect(Extension))
        {
            string v = Interface[key];
            switch (key)
            {
                case "H1" or "H2" or "H3" or "H4":
                    var h = Range(v, key, uint.MaxValue);
                    if (headers.Any(x => x.Low <= h.High && x.High >= h.Low))
                        throw new ClientException("Диапазоны H1–H4 не должны пересекаться.");
                    headers.Add(h);
                    break;
                case "HeaderProtectionKey":
                    Validate.Key32(v);
                    break;
                case "DisableCookies" or "RandomTrailers":
                    if (v is not ("on" or "off" or "0" or "1" or "true" or "false"))
                        throw new ClientException($"Проверьте значение {key}.");
                    break;
                case "I1" or "I2" or "I3" or "I4" or "I5":
                    _ = Validate.Text(v, key, 4096);
                    break;
                case "Jc" or "Jmin" or "Jmax" or "S1" or "S2" or "S3" or "S4":
                    Validate.Number(v, key, 0, 65535);
                    break;
                default:
                    Range(v, key, 65535);
                    break;
            }
        }
        if (Interface.ContainsKey("HeaderProtectionKey"))
            foreach (var key in new[] { "S1", "S2", "S3", "S4" })
                Validate.Number(Required(Interface, key), key, 12, 65535);
        if (Interface.TryGetValue("Jmin", out var min) && Interface.TryGetValue("Jmax", out var max) && int.Parse(min) > int.Parse(max))
            throw new ClientException("Jmin не может превышать Jmax.");

        if (Peers.Count == 0)
            throw new ClientException("Добавьте секцию [Peer].");
        var keys = new HashSet<string>();
        var nets = new Dictionary<IPNetwork, int>();
        for (int i = 0; i < Peers.Count; i++)
        {
            var peer = Peers[i];
            if (!keys.Add(Validate.Key32(Required(peer, "PublicKey"))))
                throw new ClientException("Дублируется ключ пира.");
            if (peer.TryGetValue("PresharedKey", out var shared))
                Validate.Key32(shared);
            if (peer.TryGetValue("Endpoint", out var ep))
                _ = Validate.ParseEndpoint(ep);
            var allowed = Validate.List(Required(peer, "AllowedIPs"));
            if (allowed.Length == 0)
                throw new ClientException("Не заданы сети AllowedIPs.");
            foreach (string cidr in allowed)
            {
                var ip = Networks.Parse(cidr, true);
                if (nets.TryGetValue(ip, out var owner) && owner != i)
                    throw new ClientException("Одна сеть AllowedIPs назначена нескольким пирам.");
                nets[ip] = i;
            }
            if (peer.TryGetValue("PersistentKeepalive", out var keep) && keep != "off")
                _ = Range(keep, "PersistentKeepalive", 65535);
        }
    }

    public static bool Awg20Field(string key) => Awg20Extensions.Contains(key, StringComparer.OrdinalIgnoreCase);

    public void RequireAwg20()
    {
        // Check the whole deployment instead of silently dropping a 3.1
        // setting on one end, which would produce incompatible peers.
        foreach (var key in Interface.Keys.Except(Standard, StringComparer.OrdinalIgnoreCase))
            if (!Awg20Field(key))
                throw new ClientException($"Параметр {key} не поддерживается в формате AmneziaWG 2.0.");
        if (Peers.Any(p => p.GetValueOrDefault("PersistentKeepalive")?.Contains('-') == true))
            throw new ClientException("Для AmneziaWG 2.0 задайте PersistentKeepalive одним числом.");
        foreach (var key in Awg20Required)
            _ = Required(Interface, key);
        bool ranged = false;
        foreach (var key in new[] { "H1", "H2", "H3", "H4" })
        {
            var (low, high) = Range(Interface[key], key, uint.MaxValue);
            if (low <= 4)
                throw new ClientException("Для установки AmneziaWG 2.0 выберите значения H1–H4 больше 4.");
            ranged |= low != high;
        }
        if (!ranged && int.Parse(Interface["S4"]) == 0 && int.Parse(Interface["S3"]) == 0)
            throw new ClientException("Для профиля 2.0 задайте S3, S4 или диапазон заголовков.");
    }

    public string[] AmneziaOptions()
    {
        var result = new List<string>();
        foreach (var (name, value) in Interface.Where(entry => Extension.Contains(entry.Key)))
        {
            var key = Regex.Replace(name, "([a-z])([A-Z])", "$1_$2").ToLowerInvariant();
            string data = name switch
            {
                "HeaderProtectionKey" => Convert.ToHexStringLower(Convert.FromBase64String(Validate.Key32(value))),
                "DisableCookies" or "RandomTrailers" => value is "on" or "1" or "true" ? "true" : "false",
                _ => value
            };
            result.Add(key + "=" + data);
        }
        return result.ToArray();
    }

    public override string ToString() => $"WireGuard · {Peers.Count} peer(s)";
    public string Write()
    {
        static void WriteBlock(StringBuilder b, string name, Dictionary<string, string> values)
        {
            b.Append('[').Append(name).AppendLine("]");
            foreach (var (key, value) in values)
            {
                if (value.Contains('\r') || value.Contains('\n') || value.Contains('\0'))
                    throw new ClientException("В поле конфигурации есть недопустимый перенос строки.");
                var prefix = key + " = ";
                if (prefix.Length + value.Length <= 8192)
                {
                    b.Append(prefix).AppendLine(value);
                    continue;
                }
                if (key is not ("AllowedIPs" or "DNS" or "Address"))
                    throw new ClientException("Слишком длинное значение в конфигурации туннеля.");
                int line = 0;
                foreach (string token in Validate.List(value))
                {
                    if (line != 0 && line + 2 + token.Length > 8192)
                    {
                        b.AppendLine();
                        line = 0;
                    }
                    if (line == 0)
                    {
                        b.Append(prefix);
                        line = prefix.Length;
                    }
                    else
                    {
                        b.Append(", ");
                        line += 2;
                    }
                    b.Append(token);
                    line += token.Length;
                }
                b.AppendLine();
            }
        }
        var result = new StringBuilder();
        WriteBlock(result, "Interface", Interface);
        foreach (var peer in Peers)
            WriteBlock(result.AppendLine(), "Peer", peer);
        if (result.Length > 512 * 1024)
            throw new ClientException("После объединения параметров размер конфигурации превышает 512 КБ.");
        return result.ToString();
    }

    public Profile CreateProfile(string name, bool forceAmnezia = false)
    {
        var first = Peers.FirstOrDefault(p => p.ContainsKey("Endpoint"));
        (string host, int port) = first == null ? ("", 0) : Validate.ParseEndpoint(first["Endpoint"]);
        return new Profile
        {
            Name = Validate.Text(name, "Название"),
            Host = host,
            Port = port,
            Engine = Amnezia || forceAmnezia ? Engine.AmneziaWG : Engine.WireGuard,
            Payload = Write(),
            Mtu = Interface.TryGetValue("MTU", out string? mtu) ? int.Parse(mtu) : null,
            Dns = string.Join(", ", Validate.List(Interface.GetValueOrDefault("DNS", "")).Where(x => IPAddress.TryParse(x, out _)))
        };
    }

    public static List<Profile> ReadArchive(Stream input, bool awg = false)
    {
        using var zip = new ZipArchive(input, ZipArchiveMode.Read, leaveOpen: true);
        if (zip.Entries.Count > 64 || zip.Entries.Any(e => e.FullName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)))
            throw new ClientException("Допускается до 64 файлов без вложенных архивов.");
        int left = 2 * 1024 * 1024;
        List<Profile> result = [];
        foreach (var e in zip.Entries.Where(e => e.Name.EndsWith(".conf", StringComparison.OrdinalIgnoreCase)))
        {
            if (e.Length > Math.Min(left, 524288))
                throw new ClientException("Превышен размер распакованных конфигураций.");
            using var stream = e.Open();
            byte[] data = new byte[(int)e.Length];
            stream.ReadExactly(data);
            if (stream.ReadByte() != -1)
                throw new ClientException("Неверная длина записи ZIP.");
            left -= data.Length;
            result.Add(Parse(Encoding.UTF8.GetString(data)).CreateProfile(Path.GetFileNameWithoutExtension(e.Name), awg));
        }
        if (result.Count == 0)
            throw new ClientException("В архиве отсутствуют файлы .conf.");
        return result;
    }

    public static void BindImported(Profile profile, Server? server)
    {
        if (profile.Managed || profile.Tab != 1)
            throw new ClientException("Сменить привязку можно только у импортированного туннеля.");
        if (server != null)
        {
            if (server.Fingerprint.Length < 16)
                throw new ClientException("Сначала сверьте ключ хоста SSH.");
            var cfg = Parse(profile.Payload);
            if (!cfg.Peers.Any(p => p.TryGetValue("Endpoint", out var address) &&
                Validate.ParseEndpoint(address).Host.Equals(Validate.Host(server.Endpoint), StringComparison.OrdinalIgnoreCase)))
                throw new ClientException("Укажите в Endpoint текущий адрес VPN выбранного VPS. Ключи и порт менять не нужно.");
        }
        profile.UseServerAddress = server != null;
        profile.ServerId = server?.Id;
    }

    public static void Rebind(ClientState state, Server original, Server verified)
    {
        if (original.Id != verified.Id || original.Fingerprint.Length < 16 || original.Fingerprint != verified.Fingerprint)
            throw new ClientException("Ключ SSH-сервера не совпал. Адреса не изменены.");
        var oldEndpoint = Validate.Host(original.Endpoint);
        var newEndpoint = Validate.Host(verified.Endpoint);
        var pending = new List<(Profile Profile, string Payload, string Host)>();
        foreach (var p in state.Profiles.Where(p => p.ServerId == original.Id && p.UseServerAddress &&
                     p.Engine is Engine.WireGuard or Engine.AmneziaWG))
        {
            var cfg = Parse(p.Payload);
            bool matched = false;
            foreach (var peer in cfg.Peers.Where(x => x.ContainsKey("Endpoint")))
            {
                var ep = Validate.ParseEndpoint(peer["Endpoint"]);
                if (ep.Host == oldEndpoint)
                {
                    matched = true;
                    peer["Endpoint"] = Validate.Endpoint(newEndpoint, ep.Port);
                }
            }
            if (!matched)
                throw new ClientException("У связанного профиля изменился Endpoint. Сверьте адреса перед обновлением VPS.");
            string first = cfg.Peers.First(x => x.ContainsKey("Endpoint"))["Endpoint"];
            pending.Add((p, cfg.Write(), Validate.ParseEndpoint(first).Host));
        }
        int index = state.Servers.FindIndex(s => s.Id == original.Id);
        if (index < 0)
            throw new ClientException("VPS не найден.");
        state.Servers[index] = verified;
        foreach (var (profile, payload, host) in pending)
        {
            profile.Host = host;
            profile.Payload = payload;
        }
    }
}
