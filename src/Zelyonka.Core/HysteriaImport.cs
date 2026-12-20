using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static partial class XrayImport
{
    // Only the TLS-verified, single-port Hysteria 2 format maps to this adapter.
    // Reject pinning and nonportable transport options instead of dropping them.
    private static Profile HysteriaNode(string name, string host, int port, string auth, string sni, JsonNode? alpn, bool tcpOnly = false)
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
                case "sni" or "alpn":
                    break;
                case "insecure" or "allowinsecure" or "skip-cert-verify" when value.ToLowerInvariant() is "0" or "false":
                case "security" when value.Equals("tls", StringComparison.OrdinalIgnoreCase):
                case "type" when value.Equals("hysteria", StringComparison.OrdinalIgnoreCase):
                case "version" when value == "2":
                    break;
                default:
                    throw new ClientException(key.ToLowerInvariant() switch
                    {
                        "obfs" or "obfs-password" or "obfspassword" => "Транспорт Hysteria 2 с obfs не поддерживается.",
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
        return HysteriaNode(name, host, port, Decode(authority[..sep]), options.GetValueOrDefault("sni", ""),
            options.TryGetValue("alpn", out var valueAlpn) ? JsonValue.Create(valueAlpn) : null);
    }

    private static Profile ForeignHysteria(JsonObject node, bool mihomo)
    {
        string server = Str(node, "server"), password = Str(node, "password");
        if (mihomo)
        {
            Only(node, "name", "type", "server", "port", "password", "sni", "servername", "alpn", "skip-cert-verify", "udp", "tls");
            if (Flag(node, "skip-cert-verify") || !Flag(node, "tls", true))
                throw new ClientException("Для Hysteria 2 нужна проверка TLS.");
            return HysteriaNode(Str(node, "name"), server, Validate.Port(Str(node, "port")), password,
                Str(node, "sni", Str(node, "servername")), node["alpn"], !Flag(node, "udp", true));
        }
        Only(node, "tag", "type", "server", "server_port", "password", "tls", "network");
        var tls = Map(node, "tls");
        Only(tls, "enabled", "server_name", "insecure", "disable_sni", "alpn");
        if (!Flag(tls, "enabled") || Flag(tls, "insecure") || Flag(tls, "disable_sni") || Str(node, "network") is not ("" or "tcp"))
            throw new ClientException("Проверьте параметры TLS и передачи Hysteria 2.");
        return HysteriaNode(Str(node, "tag"), server, Validate.Port(Str(node, "server_port")), password,
            Str(tls, "server_name"), tls["alpn"], Str(node, "network") == "tcp");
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
