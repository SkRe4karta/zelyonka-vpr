using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static partial class XrayImport
{
    // Build an outbound from a whitelist. Never start the provider's raw JSON.
    private static Profile FromJson(JsonObject input, string name)
    {
        string proto = Str(input, "protocol").ToLowerInvariant();
        if (!Types.Contains(proto))
            throw new ClientException("Неподдерживаемый тип исходящего подключения.");
        if (input["proxySettings"] != null || input["settings"] is not JsonObject cfg)
            throw new ClientException("Неподдерживаемая цепочка или отсутствуют настройки узла.");
        var hostObject = Single(cfg, "vnext") ?? Single(cfg, "servers") ?? cfg;
        string host = Validate.Host(Str(hostObject, "address"));
        int port = Validate.Port(Str(hostObject, "port"));
        var user = Single(hostObject, "users") ?? hostObject;
        var settings = new JsonObject { ["address"] = host, ["port"] = port };
        var stream = SafeStream(input["streamSettings"] as JsonObject, proto);
        var security = Str(stream, "security");
        if (proto == "hysteria")
        {
            Only(cfg, "version", "address", "port");
            if (Str(cfg, "version") != "2")
                throw new ClientException("Поддерживается только Hysteria 2.");
            settings["version"] = 2;
        }
        else if (proto is "vless" or "vmess")
        {
            string id = Validate.Text(Str(user, "id"), "ID", 64);
            if (!Guid.TryParseExact(id, "D", out _) && Encoding.UTF8.GetByteCount(id) > 30)
                throw new ClientException("Некорректный ID узла.");
            settings["id"] = id;
            if (proto == "vless")
            {
                string flow = Str(user, "flow"), encryption = Str(user, "encryption", "none");
                if (flow is not ("" or "xtls-rprx-vision" or "xtls-rprx-vision-udp443"))
                    throw new ClientException("Неизвестный flow VLESS.");
                if (string.IsNullOrEmpty(encryption))
                    encryption = "none";
                if (encryption == "none" && security == "none")
                    throw new ClientException("У VLESS отсутствует защита соединения.");
                if (flow != "" && encryption == "none" && Str(stream, "network") != "tcp")
                    throw new ClientException("Vision требует совместимого транспорта.");
                settings["flow"] = flow;
                settings["encryption"] = Validate.Text(encryption, "encryption", 4096);
            }
            else
            {
                if (Str(user, "alterId", "0") != "0")
                    throw new ClientException("Устаревший alterId VMess.");
                string cipher = Str(user, "security", "auto").ToLowerInvariant();
                if (cipher is not ("auto" or "aes-128-gcm" or "chacha20-poly1305" or ""))
                    throw new ClientException("Неподдерживаемый метод защиты VMess.");
                settings["security"] = cipher == "" ? "auto" : cipher;
            }
        }
        else
        {
            var password = Str(user, "password");
            if (password.Length is 0 or > 4096 || password.Any(char.IsControl))
                throw new ClientException("Проверьте пароль узла.");
            settings["password"] = password;
            if (proto == "trojan" && security == "none")
                throw new ClientException("Trojan требует защищённого транспорта.");
            if (proto == "shadowsocks")
            {
                var method = Str(user, "method").ToLowerInvariant();
                if (method is not ("aes-128-gcm" or "aes-256-gcm" or "chacha20-ietf-poly1305" or "chacha20-poly1305" or
                    "xchacha20-ietf-poly1305" or "xchacha20-poly1305" or "2022-blake3-aes-128-gcm" or
                    "2022-blake3-aes-256-gcm" or "2022-blake3-chacha20-poly1305"))
                    throw new ClientException("Неподдерживаемый метод Shadowsocks.");
                if (method.StartsWith("2022-"))
                    foreach (var key in password.Split(':'))
                        if (Convert.FromBase64String(key).Length != (method.Contains("128") ? 16 : 32))
                            throw new ClientException("Проверьте длину ключа Shadowsocks.");
                settings["method"] = method;
            }
        }

        var safe = new JsonObject { ["protocol"] = proto, ["settings"] = settings, ["streamSettings"] = stream };
        string json = safe.ToJsonString();
        if (name.Length == 0)
            name = Str(input, "remarks");
        if (name.Length == 0)
            name = proto.ToUpperInvariant() + " · " + host;
        // Preserve the previous 100-codepoint limit without producing one
        // intermediate object per character. Each Rune needs at most two chars.
        Span<char> title = stackalloc char[200];
        int written = 0, accepted = 0;
        foreach (var rune in name.EnumerateRunes())
        {
            if (Rune.IsControl(rune) || Rune.GetUnicodeCategory(rune) == System.Globalization.UnicodeCategory.Format)
                continue;
            written += rune.EncodeToUtf16(title[written..]);
            if (++accepted == 100) break;
        }
        var clean = title[..written].Trim();
        if (!clean.SequenceEqual(name)) name = clean.ToString();
        if (string.IsNullOrWhiteSpace(name) || name.Contains("://"))
            name = proto.ToUpperInvariant();
        return new Profile
        {
            Engine = Engine.Xray,
            Protocol = proto,
            Name = name,
            Payload = json,
            Host = host,
            Port = port,
            SourceId = Digest(proto + "\n" + host + "\n" + port + "\n" + Str(stream, "network") + "\n" + name)
        };
    }

    private static JsonObject? Single(JsonObject node, string key)
    {
        if (node[key] == null)
            return null;
        return node[key] is JsonArray { Count: 1 } arr && arr[0] is JsonObject entry ? entry :
            throw new ClientException("Ожидается один сервер и один пользователь на outbound.");
    }
    private static JsonObject SafeStream(JsonObject? src, string proto)
    {
        src ??= new JsonObject();
        string net = Str(src, "network", "tcp").ToLowerInvariant() switch
        {
            "" or "raw" or "tcp" => "tcp",
            "splithttp" => "xhttp",
            var n => n
        };
        if (net is not ("tcp" or "ws" or "xhttp" or "grpc" or "httpupgrade" or "kcp" or "hysteria"))
            throw new ClientException("Неподдерживаемый транспорт Xray.");
        string security = Str(src, "security", proto == "trojan" ? "tls" : "none").ToLowerInvariant();
        if (security == "")
            security = "none";
        if (proto == "hysteria" || net == "hysteria")
        {
            if (net != "hysteria" || proto != "hysteria" || security != "tls")
                throw new ClientException("Hysteria 2 требует транспорт Hysteria и TLS.");
            Only(src, "network", "security", "hysteriaSettings", "tlsSettings", "finalmask");
            var tls = Map(src, "tlsSettings");
            Only(tls, "serverName", "allowInsecure", "alpn", "minVersion", "maxVersion");
            if (Flag(tls, "allowInsecure") || Str(tls, "maxVersion") is not ("" or "1.3"))
                throw new ClientException("Hysteria 2 требует проверку сертификата и TLS 1.3.");
            if (tls["alpn"] != null && (tls["alpn"] is not JsonArray list || list.Any(a => a?.ToString() != "h3")))
                throw new ClientException("Для Hysteria 2 требуется ALPN h3.");
        }
        if (security is not ("tls" or "reality" or "none") || (security == "reality" && net is not ("tcp" or "grpc" or "xhttp")))
            throw new ClientException("Проверьте совместимость транспорта и защиты.");
        if (src["sockopt"] is JsonObject sock && sock["dialerProxy"] != null)
            throw new ClientException("Цепочки прокси не поддерживаются.");
        var stream = new JsonObject { ["network"] = net, ["security"] = security };
        if (security != "none")
        {
            string key = security + "Settings";
            var sec = src[key] as JsonObject ?? new();
            if (Str(sec, "allowInsecure").ToLowerInvariant() is "true" or "1" or "yes" || sec["certificates"] != null ||
                Str(sec, "echConfigList").Length > 0 || sec["echForceQuery"] != null ||
                sec["pinnedPeerCertificateChainSha256"] != null || sec["pinnedPeerCertSha256"] != null || sec["verifyPeerCertByName"] != null)
                throw new ClientException("Подписка требует изменения доверия TLS. Импорт узла остановлен.");
            var tls = new JsonObject();
            foreach (var field in new[] { "serverName", "fingerprint" })
                if (Str(sec, field).Length > 0)
                    tls[field] = Validate.Text(Str(sec, field), field, 255);
            if (security == "reality")
            {
                string pk = Str(sec, "password", Str(sec, "publicKey")), sid = Str(sec, "shortId");
                if (pk.Length is not (43 or 44) || Convert.FromBase64String(pk.Replace('-', '+').Replace('_', '/').PadRight(44, '=')).Length != 32 ||
                    sid.Length > 16 || sid.Length % 2 != 0 || !sid.All(char.IsAsciiHexDigit))
                    throw new ClientException("Неверные параметры REALITY.");
                tls["password"] = pk;
                tls["shortId"] = sid;
                if (Str(sec, "mldsa65Verify") is { Length: > 0 } verify)
                {
                    if (verify.Length != 2603 || verify.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')))
                        throw new ClientException("Проверьте дополнительный ключ подтверждения REALITY.");
                    tls["mldsa65Verify"] = verify;
                }
                if (Str(sec, "spiderX") is { Length: > 0 } spider)
                    tls["spiderX"] = Validate.Text(spider, "spiderX", 2048);
            }
            else
            {
                if (sec["alpn"] is JsonArray alpn)
                    tls["alpn"] = JsonSerializer.SerializeToNode(alpn.Select(x => Validate.Text(x?.ToString(), "ALPN", 64)).Take(12).ToArray());
                foreach (var field in new[] { "minVersion", "maxVersion" })
                    if (Str(sec, field) is "1.2" or "1.3")
                        tls[field] = Str(sec, field);
            }
            stream[key] = tls;
        }
        if (net == "hysteria")
        {
            stream["hysteriaSettings"] = HysteriaTransport(Map(src, "hysteriaSettings"));
            if (src["finalmask"] != null) stream["finalmask"] = SafeHysteriaMask(Map(src, "finalmask"));
            return stream;
        }
        if (net == "tcp" && (src["tcpSettings"]?["header"]?["type"]?.ToString() ?? "none") != "none")
            throw new ClientException("Заголовок TCP этой конфигурации не поддерживается.");
        if (net != "tcp")
        {
            string key = net + "Settings";
            var source = src[key] as JsonObject ?? (net == "xhttp" ? src["splithttpSettings"] as JsonObject : null) ?? new();
            var fields = net switch
            {
                "grpc" => new[] { "serviceName", "authority", "multiMode", "idle_timeout", "health_check_timeout" },
                "xhttp" => ["host", "path", "mode"],
                "kcp" => ["mtu", "tti", "uplinkCapacity", "downlinkCapacity", "congestion", "readBufferSize", "writeBufferSize"],
                _ => ["host", "path"]
            };
            var target = new JsonObject();
            if (net == "xhttp")
                ReadXhttp(source, target);
            else if (source["extra"] is not null || source["downloadSettings"] != null)
                throw new ClientException("Нужна отдельная проверка расширенных параметров XHTTP.");
            foreach (var f in fields)
                if (source[f] is JsonValue value)
                {
                    if (value is not null && value.TryGetValue<string>(out var text) && (text.Length > 4096 || text.Any(char.IsControl)))
                        throw new ClientException("Неверное поле транспорта.");
                    target[f] = value!.DeepClone();
                }
            if (source["headers"] is JsonObject headers)
            {
                foreach (var field in headers)
                {
                    if (!field.Key.Equals("host", StringComparison.OrdinalIgnoreCase))
                        throw new ClientException("Узел использует дополнительные HTTP-заголовки.");
                    target["host"] = Validate.Text(field.Value?.ToString(), "Host", 255);
                }
            }
            stream[key] = target;
        }
        return stream;
    }
}
