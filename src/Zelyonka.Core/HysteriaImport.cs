using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static partial class XrayImport
{
    // Only the TLS-verified, single-port Hysteria 2 format maps to this adapter.
    // Reject pinning and nonportable transport options instead of dropping them.
    public static Profile CreateHysteria(string name, string host, int port, string auth, string sni, string salamander = "") =>
        HysteriaNode(Validate.Text(name, "Название"), Validate.Host(host), Validate.Port(port.ToString()), auth,
            string.IsNullOrWhiteSpace(sni) ? "" : Validate.Host(sni), JsonValue.Create("h3"),
            obfs: salamander.Length == 0 ? "" : "salamander", password: salamander);

    private static JsonObject HysteriaMask(string type, string password)
    {
        if (!type.Equals("salamander", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(password) ||
            password.Length > 4096 || password.Any(char.IsControl))
            throw new ClientException("Для obfs Hysteria 2 нужны Salamander и отдельный пароль.");
        return new JsonObject
        {
            ["udp"] = new JsonArray(new JsonObject
            {
                ["type"] = "salamander", ["settings"] = new JsonObject { ["password"] = password }
            })
        };
    }

    private static JsonObject SafeHysteriaMask(JsonObject mask)
    {
        Only(mask, "udp", "quicParams");
        var result = new JsonObject();
        if (mask["quicParams"] != null)
        {
            var quic = Map(mask, "quicParams");
            Only(quic, "congestion", "bbrProfile", "debug");
            var safe = new JsonObject();
            if (quic["debug"] != null)
            {
                if (quic["debug"] is not JsonValue flag || !flag.TryGetValue<bool>(out var debug) || debug)
                    throw new ClientException("Подписка Hysteria 2 не может включить отладку QUIC.");
                safe["debug"] = false;
            }
            if (quic["congestion"] != null)
            {
                var mode = Str(quic, "congestion").ToLowerInvariant();
                if (mode is not ("bbr" or "reno"))
                    throw new ClientException("Неподдерживаемый режим QUIC в Hysteria 2.");
                safe["congestion"] = mode;
            }
            if (quic["bbrProfile"] != null)
            {
                var profile = Str(quic, "bbrProfile").ToLowerInvariant();
                if (profile is not ("standard" or "conservative" or "aggressive") || Str(safe, "congestion") != "bbr")
                    throw new ClientException("Проверьте профиль BBR в Hysteria 2.");
                safe["bbrProfile"] = profile;
            }
            result["quicParams"] = safe;
        }
        if (mask["udp"] == null && result.Count > 0) return result;
        if (mask["udp"] is not JsonArray { Count: 1 } entries || entries[0] is not JsonObject item)
            throw new ClientException("Проверьте параметры obfs Hysteria 2.");
        Only(item, "type", "settings");
        var settings = Map(item, "settings");
        Only(settings, "password");
        result["udp"] = HysteriaMask(Str(item, "type"), Str(settings, "password"))["udp"]!.DeepClone();
        return result;
    }

    private static Profile HysteriaNode(string name, string host, int port, string auth, string sni, JsonNode? alpn,
        bool tcpOnly = false, string obfs = "", string password = "", JsonObject? finalMask = null)
    {
        var tls = new JsonObject { ["serverName"] = sni };
        if (alpn is JsonArray protocols)
            tls["alpn"] = protocols.DeepClone();
        else if (alpn is JsonValue value)
            tls["alpn"] = JsonSerializer.SerializeToNode(Validate.List(value.ToString()));
        else if (alpn != null)
            throw new ClientException("Неверный формат ALPN Hysteria 2.");
        var node = new JsonObject
        {
            ["protocol"] = "hysteria",
            ["settings"] = new JsonObject { ["version"] = 2, ["address"] = host, ["port"] = port },
            ["streamSettings"] = new JsonObject
            {
                ["network"] = "hysteria",
                ["security"] = "tls",
                ["tlsSettings"] = tls,
                ["hysteriaSettings"] = new JsonObject { ["version"] = 2, ["auth"] = auth }
            }
        };
        if (obfs.Length > 0 || password.Length > 0)
        {
            finalMask ??= new();
            if (finalMask["udp"] != null)
                throw new ClientException("Маскировка Hysteria 2 задана дважды.");
            finalMask["udp"] = HysteriaMask(obfs, password)["udp"]!.DeepClone();
        }
        if (finalMask != null) node["streamSettings"]!["finalmask"] = finalMask;
        var result = FromJson(node, name);
        result.NodeTcpOnly = tcpOnly;
        return result;
    }

    private static Profile HysteriaLink(string authority, Dictionary<string, string> options, string name)
    {
        if (options.Any(o => o.Key.ToLowerInvariant() is "insecure" or "allowinsecure" or "skip-cert-verify" &&
            o.Value.ToLowerInvariant() is "true" or "1" or "yes"))
            throw new ClientException("Hysteria 2 отключает проверку сертификата TLS.");
        foreach (var (key, value) in options)
        {
            if (value.Length == 0)
                continue;
            switch (key.ToLowerInvariant())
            {
                case "sni" or "alpn" or "obfs" or "obfs-password" or "obfspassword" or "fm":
                    break;
                case "insecure" or "allowinsecure" or "skip-cert-verify" when value.ToLowerInvariant() is "0" or "false":
                case "security" when value.Equals("tls", StringComparison.OrdinalIgnoreCase):
                case "type" when value.Equals("hysteria", StringComparison.OrdinalIgnoreCase):
                case "version" when value == "2":
                    break;
                default:
                    throw new ClientException(key.ToLowerInvariant() switch
                    {
                        "pinsha256" or "pin" => "Hysteria 2 требует закрепления сертификата.",
                        "mport" or "ports" or "hopinterval" => "Hysteria 2 требует смены портов.",
                        "fp" or "fingerprint" => "Hysteria 2 задаёт отпечаток клиента TLS.",
                        "up" or "down" or "upmbps" or "downmbps" => "У Hysteria 2 задана скорость канала.",
                        "pcs" or "vcn" or "ech" => "Hysteria 2 меняет параметры проверки TLS.",
                        "type" or "security" => "У Hysteria 2 другой транспорт или режим защиты.",
                        _ => "У ссылки Hysteria 2 есть несовместимые параметры."
                    });
            }
        }
        int sep = authority.LastIndexOf('@');
        if (sep < 1 || authority[..sep].Contains('@'))
            throw new ClientException("Укажите пароль узла Hysteria 2.");
        var endpoint = authority[(sep + 1)..];
        if (!endpoint.Contains(':') || endpoint.EndsWith(']'))
            endpoint += ":443";
        var (host, port) = Validate.ParseEndpoint(endpoint);
        if (options.ContainsKey("obfs-password") && options.ContainsKey("obfsPassword"))
            throw new ClientException("Пароль obfs указан дважды.");
        JsonObject? mask = null;
        if (options.TryGetValue("fm", out var fm) && fm.Length != 0)
        {
            if (fm.Length > 16384 || JsonNode.Parse(fm, documentOptions: Options) is not JsonObject parsed)
                throw new ClientException("Некорректное поле fm в Hysteria 2.");
            mask = SafeHysteriaMask(parsed);
        }
        return HysteriaNode(name, host, port, Decode(authority[..sep]), options.GetValueOrDefault("sni", ""),
            options.TryGetValue("alpn", out var valueAlpn) ? JsonValue.Create(valueAlpn) : null,
            obfs: options.GetValueOrDefault("obfs", ""),
            password: options.GetValueOrDefault("obfs-password", options.GetValueOrDefault("obfsPassword", "")), finalMask: mask);
    }

    private static Profile ForeignHysteria(JsonObject node, bool mihomo)
    {
        string server = Str(node, "server"), password = Str(node, "password");
        if (mihomo)
        {
            Only(node, "name", "type", "server", "port", "password", "sni", "servername", "alpn", "skip-cert-verify", "udp", "tls", "obfs", "obfs-password");
            if (Flag(node, "skip-cert-verify") || !Flag(node, "tls", true))
                throw new ClientException("Для Hysteria 2 нужна проверка TLS.");
            return HysteriaNode(Str(node, "name"), server, Validate.Port(Str(node, "port")), password,
                Str(node, "sni", Str(node, "servername")), node["alpn"], !Flag(node, "udp", true),
                Str(node, "obfs"), Str(node, "obfs-password"));
        }
        Only(node, "tag", "type", "server", "server_port", "password", "tls", "network", "obfs");
        var obfs = Map(node, "obfs");
        Only(obfs, "type", "password");
        var tls = Map(node, "tls");
        Only(tls, "enabled", "server_name", "insecure", "disable_sni", "alpn");
        if (!Flag(tls, "enabled") || Flag(tls, "insecure") || Flag(tls, "disable_sni") || Str(node, "network") is not ("" or "tcp"))
            throw new ClientException("Проверьте параметры TLS и передачи Hysteria 2.");
        return HysteriaNode(Str(node, "tag"), server, Validate.Port(Str(node, "server_port")), password,
            Str(tls, "server_name"), tls["alpn"], Str(node, "network") == "tcp", Str(obfs, "type"), Str(obfs, "password"));
    }

    private static JsonObject HysteriaTransport(JsonObject transport)
    {
        Only(transport, "version", "auth", "udpIdleTimeout");
        if (Str(transport, "version") != "2")
            throw new ClientException("Транспорт должен использовать Hysteria версии 2.");
        string auth = Str(transport, "auth");
        if (string.IsNullOrWhiteSpace(auth) || auth.Length > 4096 || auth.Any(char.IsControl))
            throw new ClientException("Нужен пароль Hysteria 2.");
        var idle = Validate.Number(Str(transport, "udpIdleTimeout", "0"), "Таймаут UDP", 0, 600);
        if (idle == 1)
            throw new ClientException("Таймаут UDP должен быть от 2 до 600 секунд или 0.");
        return new JsonObject { ["version"] = 2, ["auth"] = auth, ["udpIdleTimeout"] = idle };
    }
}
