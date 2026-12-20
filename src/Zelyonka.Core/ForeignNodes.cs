using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static partial class XrayImport
{
    private static void Only(JsonObject source, params string[] names)
    {
        foreach (var (name, value) in source)
        {
            if (names.Contains(name, StringComparer.Ordinal) || value is null || value is JsonValue && value.ToString() == "")
                continue;
            throw new ClientException("Узел содержит дополнительные параметры, которые нельзя перенести без потерь. Запросите Xray JSON у провайдера.");
        }
    }

    private static JsonObject Map(JsonObject current, string key) =>
        current[key] switch
        {
            null => new(),
            JsonObject obj => obj,
            _ => throw new ClientException("Проверьте структуру транспорта или TLS.")
        };

    private static bool Flag(JsonObject current, string key, bool fallback = false) =>
        current.ContainsKey(key) ? Str(current, key).Trim().ToLowerInvariant() switch
        {
            "1" or "true" or "yes" or "on" => true,
            "0" or "false" or "no" or "off" => false,
            _ => throw new ClientException("Некорректное значение переключателя в подписке.")
        } : fallback;

    private static string HttpHost(JsonObject transport)
    {
        string? direct = Str(transport, "host");
        var headers = Map(transport, "headers");
        if (headers.Count == 0)
            return direct;
        if (headers.Count != 1 || !headers.First().Key.Equals("host", StringComparison.OrdinalIgnoreCase))
            throw new ClientException("Узел требует дополнительных HTTP-заголовков.");
        var host = headers.First().Value;
        if (host is JsonArray { Count: 1 } one)
            host = one[0];
        if (host is not JsonValue value || !value.TryGetValue<string>(out string? text) || direct != "" && direct != text)
            throw new ClientException("Проверьте HTTP Host.");
        return Validate.Text(text, "Host", 255);
    }

    private static JsonObject Stream(string network, JsonObject transport, bool mihomo)
    {
        var stream = new JsonObject { ["network"] = network };
        switch (network)
        {
            case "tcp":
                if (!mihomo && transport.Count > 0)
                    Only(transport, "type");
                break;
            case "grpc":
                Only(transport, mihomo ? "grpc-service-name" : "service_name", "type");
                stream["grpcSettings"] = new JsonObject { ["serviceName"] = Str(transport, mihomo ? "grpc-service-name" : "service_name") };
                break;
            case "ws" or "httpupgrade":
                Only(transport, "type", "path", "host", "headers", "max_early_data", "max-early-data");
                if (Str(transport, "max_early_data", "0") != "0" || Str(transport, "max-early-data", "0") != "0")
                    throw new ClientException("Перенос ранней отправки WebSocket не поддерживается.");
                stream[network + "Settings"] = new JsonObject { ["host"] = HttpHost(transport), ["path"] = Str(transport, "path", "/") };
                break;
            default:
                throw new ClientException("Для переноса узла нужен TCP, WebSocket, gRPC или HTTPUpgrade.");
        }
        return stream;
    }

    private static Profile CompatibleNode(JsonObject node, bool mihomo)
    {
        string kind = Str(node, "type").ToLowerInvariant();
        if (kind == "ss")
            kind = "shadowsocks";
        if (kind is "hysteria2" or "hy2")
            return ForeignHysteria(node, mihomo);
        if (kind == "hysteria" || !Types.Contains(kind))
            throw new ClientException("Нет совместимого протокола Xray для этого узла.");
        string name = Str(node, mihomo ? "name" : "tag");
        var transport = mihomo ? new JsonObject() : Map(node, "transport");
        string net = mihomo ? Str(node, "network", "tcp") : Str(transport, "type", "tcp");
        if (net == "")
            net = "tcp";
        if (mihomo)
        {
            Only(node, "name", "type", "server", "port", "uuid", "password", "cipher", "alterId", "flow", "encryption",
                "udp", "network", "tls", "sni", "servername", "alpn", "skip-cert-verify", "client-fingerprint", "reality-opts",
                "packet-encoding", "ws-opts", "grpc-opts", "tfo", "tcp-fast-open");
            transport = Map(node, net + "-opts");
            if (Flag(node, "skip-cert-verify"))
                throw new ClientException("Провайдер требует отключить проверку сертификата.");
        }
        else
        {
            Only(node, "tag", "type", "server", "server_port", "uuid", "password", "method", "alter_id", "security", "flow",
                "network", "tls", "transport", "multiplex", "packet_encoding", "global_padding", "authenticated_length", "tcp_fast_open");
            if (Flag(node, "global_padding") || Flag(node, "authenticated_length") || Flag(Map(node, "multiplex"), "enabled"))
                throw new ClientException("Не поддерживаются дополнительные режимы VMess или multiplex sing-box.");
            if (Str(node, "network") is not ("" or "tcp"))
                throw new ClientException("Нужен узел с поддержкой TCP.");
        }
        if (Str(node, mihomo ? "packet-encoding" : "packet_encoding") is not ("" or "xudp"))
            throw new ClientException("Узел требует неподдерживаемый тип кодирования UDP.");
        var tls = mihomo ? new JsonObject() : Map(node, "tls");
        if (!mihomo)
            Only(tls, "enabled", "server_name", "insecure", "disable_sni", "alpn", "min_version", "max_version", "utls", "reality");
        if (Flag(tls, "insecure") || Flag(tls, "disable_sni"))
            throw new ClientException("Требуется полная проверка TLS.");
        bool secure = mihomo ? Flag(node, "tls", kind == "trojan") : Flag(tls, "enabled");
        var reality = mihomo ? Map(node, "reality-opts") : Map(tls, "reality");
        bool real = mihomo ? reality.Count != 0 : Flag(reality, "enabled");
        if (real && !secure)
            throw new ClientException("Проверьте настройки REALITY и TLS.");
        var stream = Stream(net, transport, mihomo);
        stream["security"] = !secure ? "none" : real ? "reality" : "tls";
        if (secure)
        {
            var utls = Map(tls, "utls");
            Only(utls, "enabled", "fingerprint");
            string fp = mihomo ? Str(node, "client-fingerprint") : Flag(utls, "enabled") ? Str(utls, "fingerprint") : "";
            string sni = mihomo ? Str(node, "servername", Str(node, "sni")) : Str(tls, "server_name");
            var sec = new JsonObject { ["serverName"] = sni, ["fingerprint"] = fp == "" && real ? "chrome" : fp };
            if (real)
            {
                if (mihomo)
                    Only(reality, "public-key", "short-id");
                else
                    Only(reality, "enabled", "public_key", "short_id");
                sec["password"] = Str(reality, mihomo ? "public-key" : "public_key");
                sec["shortId"] = Str(reality, mihomo ? "short-id" : "short_id");
            }
            else
            {
                JsonNode? alpn = (mihomo ? node : tls)["alpn"];
                if (alpn is JsonArray protocols)
                    sec["alpn"] = protocols.DeepClone();
                else if (alpn is JsonValue)
                    sec["alpn"] = JsonSerializer.SerializeToNode(Validate.List(alpn.ToString()));
                foreach (string part in new[] { "min", "max" })
                    if (Str(tls, part + "_version") is { Length: > 0 } version)
                    {
                        if (version is not ("1.2" or "1.3"))
                            throw new ClientException("Проверьте версию TLS.");
                        sec[part + "Version"] = version;
                    }
            }
            stream[real ? "realitySettings" : "tlsSettings"] = sec;
        }
        var settings = new JsonObject
        {
            ["address"] = Str(node, "server"),
            ["port"] = Str(node, mihomo ? "port" : "server_port")
        };
        if (kind is "vless" or "vmess")
        {
            settings["id"] = Str(node, "uuid");
            if (kind == "vmess")
            {
                settings["security"] = Str(node, mihomo ? "cipher" : "security", "auto");
                settings["alterId"] = Str(node, mihomo ? "alterId" : "alter_id", "0");
            }
            else
            {
                settings["flow"] = Str(node, "flow");
                settings["encryption"] = Str(node, "encryption", "none");
            }
        }
        else
        {
            settings["password"] = Str(node, "password");
            if (kind == "shadowsocks")
                settings["method"] = Str(node, mihomo ? "cipher" : "method");
        }
        var result = FromJson(new JsonObject { ["protocol"] = kind, ["settings"] = settings, ["streamSettings"] = stream }, name);
        result.NodeTcpOnly = mihomo ? !Flag(node, "udp") : Str(node, "network") == "tcp";
        return result;
    }
}
