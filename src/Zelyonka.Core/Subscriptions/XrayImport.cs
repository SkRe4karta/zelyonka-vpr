using System.Buffers;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public sealed class ImportResult
{
    public List<Profile> Profiles { get; } = [];
    public List<string> Warnings { get; } = [];
    public int RejectedNodes
    {
        get; internal set;
    }
    public List<PolicyProposal> Proposals { get; } = [];
    internal int RoutingLinks { get; set; }
    public void Warn(string message)
    {
        if (Warnings.Count < 20 && !Warnings.Contains(message))
            Warnings.Add(message);
    }
}

public sealed class PolicyProposal
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string? DisplayTitle => string.IsNullOrWhiteSpace(Title) || Title.Contains("://", StringComparison.Ordinal) ? null : Title;

    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? Title { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? GeoIpHost { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? GeoSiteHost { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public int GeoSkipped { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public bool Disable { get; set; }
    public string[] Dns { get; set; } = [];
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? DnsHttps { get; set; }
    public List<RouteRule> Items { get; set; } = [];
    public int Unsupported
    {
        get; set;
    }
    public string Summary() => Disable ? "Поставщик предлагает отключить правила и DNS этой подписки." : string.Join(Environment.NewLine,
        (DnsHttps != null ? new[] { "DNS over HTTPS → " + DnsHttps } :
            Dns.Length > 0 ? new[] { "DNS → " + string.Join(", ", Dns) } : [])
        .Concat(Items.Select(r => $"{r.Value}{(r.Kind == RuleKind.DomainTree ? " и поддомены" : "")} → " + (r.Action switch { PathChoice.Block => "Блокировать", PathChoice.Direct => "Напрямую", _ => "VPN" })))
        .Concat(GeoSiteHost != null ? new[] { "GeoSite · " + GeoSiteHost } : [])
        .Concat(GeoIpHost != null ? new[] { "GeoIP · " + GeoIpHost } : [])
        .Concat(GeoSkipped != 0 || GeoSiteHost != null || GeoIpHost != null
            ? new[] { $"Внешние базы GeoIP и GeoSite не загружаются. Пропущено правил — {GeoSkipped}." } : [])
        .Concat(Unsupported > 0 ? new[] { $"Пропущено несовместимых условий — {Unsupported}" } : []));
}

public static partial class XrayImport
{
    public const int Limit = 2 * 1024 * 1024;
    private static readonly string[] Types = ["vless", "vmess", "shadowsocks", "trojan", "hysteria"];
    private static readonly JsonDocumentOptions Options = new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 40, AllowDuplicateProperties = false };
    internal static string Str(JsonNode? n, string key, string fallback = "") =>
        n is JsonObject obj && obj[key] is JsonValue value ? value.ToString() : fallback;
    internal static string Digest(string text)
    {
        int size = Encoding.UTF8.GetByteCount(text);
        byte[]? rented = null;
        Span<byte> data = size <= 512 ? stackalloc byte[size] : (rented = ArrayPool<byte>.Shared.Rent(size));
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        try
        {
            int written = Encoding.UTF8.GetBytes(text, data);
            SHA256.HashData(data[..written], digest);
            return Convert.ToHexString(digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
            if (rented != null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public static ImportResult Parse(string input)
    {
        if (input.Length > Limit)
            throw new ClientException("Слишком большая подписка. Предел 2 МБ.");
        string raw = input.Trim().TrimStart('\uFEFF').TrimStart();
        if (raw.Length == 0)
            throw new ClientException("Добавьте ссылку, список серверов или JSON.");
        if (raw[0] == '<')
            throw new ClientException("Сервер вернул веб-страницу. Нужна подписка с конфигурацией.");
        static bool Yaml(string s) => System.Text.RegularExpressions.Regex.IsMatch(s, @"(?m)^[ \t]*proxies[ \t]*:");
        if (raw[0] is not ('{' or '[') && !raw.Contains("://") && !Yaml(raw))
            raw = Validate.Decode64(raw).Trim().TrimStart('\uFEFF');
        if (raw.Length == 0)
            throw new ClientException("Список серверов пуст.");
        var result = new ImportResult();
        Dictionary<string, Profile>? seen = null;
        int count = 0;
        void Node<T>(T entry, Func<T, Profile> make)
        {
            if (++count > 2048)
                throw new ClientException("Допускается до 2048 узлов в подписке.");
            try
            {
                var profile = make(entry);
                if (result.Profiles.Count == 0)
                {
                    // The vault validates one canonical outbound at a time.
                    // Build the deduplication index only when a second node arrives.
                    result.Profiles.Add(profile);
                    return;
                }
                seen ??= new(StringComparer.Ordinal) { [result.Profiles[0].Payload] = result.Profiles[0] };
                if (seen.TryAdd(profile.Payload, profile))
                    result.Profiles.Add(profile);
                else if (profile.NodeTcpOnly)
                    seen[profile.Payload].NodeTcpOnly = true;
            }
            catch (ClientException err) { result.RejectedNodes++; result.Warn($"Узел {count}. {err.Message}"); }
            catch (Exception e) when (e is ArgumentException or FormatException or InvalidOperationException or JsonException or OverflowException)
            {
                result.RejectedNodes++;
                result.Warn($"Узел {count}. Проверьте формат и обязательные поля.");
            }
        }
        // Keep the summary cache local to this parse. Happ links can append
        // proposals between JSON entries, so include those in original order.
        List<string>? summaries = null;
        void AddProposal(JsonObject cfg)
        {
            if (result.Proposals.Count >= 8 || cfg["routing"] is not JsonObject && cfg["dns"] == null)
                return;
            var proposal = ReadProposal(cfg);
            if (result.Proposals.Count > 0)
            {
                summaries ??= new(8);
                while (summaries.Count < result.Proposals.Count)
                    summaries.Add(result.Proposals[summaries.Count].Summary());
                string summary = proposal.Summary();
                if (summaries.Contains(summary)) return;
                summaries.Add(summary);
            }
            result.Proposals.Add(proposal);
        }

        try
        {
            bool yaml = raw[0] is not ('{' or '[') && Yaml(raw);
            if (raw.StartsWith('{') || raw.StartsWith('[') || yaml)
            {
                var root = yaml ? SubscriptionYaml.Read(raw) : JsonNode.Parse(raw, documentOptions: Options);
                IEnumerable<JsonNode?> entries = root is JsonArray many ? many : [root];
                foreach (var item in entries)
                {
                    if (item is JsonValue v && v.TryGetValue<string>(out string? share))
                    {
                        if (FeedRouting.Read(share, result)) continue;
                        Node(share, FromUri);
                        continue;
                    }
                    if (item is not JsonObject cfg)
                        continue;
                    if (cfg["routing"] is JsonValue header && header.TryGetValue<string>(out var link))
                        FeedRouting.Read(link, result);
                    if (cfg["proxies"] is JsonArray proxies)
                    {
                        foreach (var node in proxies.OfType<JsonObject>())
                            Node(node, static n => CompatibleNode(n, true));
                        if (cfg["rules"] != null || cfg["dns"] != null || cfg["proxy-groups"] != null)
                            result.Warn("Группы, DNS и правила Clash/Mihomo пропущены. Проверьте собственные правила.");
                    }
                    else if (cfg["outbounds"] is JsonArray outs)
                    {
                        bool sing = outs.OfType<JsonObject>().Any(x => x["type"] != null && x["protocol"] == null);
                        if (!sing)
                            AddProposal(cfg);
                        else if (cfg["route"] != null || cfg["dns"] != null)
                            result.Warn("Маршруты и DNS sing-box пропущены. Проверьте собственные правила.");
                        if (cfg["inbounds"] != null || cfg["api"] != null || cfg["log"] != null)
                            result.Warn("Внешние входящие порты, API и параметры журнала исключены.");
                        foreach (var outbound in outs.OfType<JsonObject>())
                        {
                            if (Str(outbound, "protocol") is "freedom" or "blackhole" or "dns")
                                continue;
                            if (outbound["protocol"] == null && outbound["type"] != null)
                            {
                                if (Str(outbound, "type") is "selector" or "urltest" or "direct" or "block" or "dns")
                                    continue;
                                Node(outbound, static n => CompatibleNode(n, false));
                            }
                            else
                                Node((outbound, cfg), static n => FromJson(n.outbound, Str(n.cfg, "remarks", Str(n.cfg, "name"))));
                        }
                    }
                    else if (cfg["servers"] is JsonArray servers && cfg["protocol"] == null)
                    {
                        foreach (var server in servers.OfType<JsonObject>())
                            Node(server, Sip008);
                    }
                    else if (cfg["type"] != null && cfg["server"] != null)
                        Node(cfg, static n => CompatibleNode(n, n["server_port"] == null));
                    else if (cfg["server_port"] != null)
                        Node(cfg, Sip008);
                    else
                        Node(cfg, static n => FromJson(n, Str(n, "remarks")));
                }
            }
            else
            {
                var lines = raw.AsSpan();
                foreach (var range in lines.SplitAny("\r\n"))
                {
                    var trimmed = lines[range].Trim();
                    if (trimmed.IsEmpty) continue;
                    string line = trimmed.Length == raw.Length ? raw : trimmed.ToString();
                    if (FeedRouting.Read(line, result) || line.StartsWith('#')) continue;
                    Node(line, FromUri);
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            throw new ClientException("Ошибка структуры JSON. Проверьте ключи, строки и вложенность.");
        }
        if (result.Profiles.Count == 0)
            throw new ClientException("Не найдено совместимых узлов. " +
                (raw.Contains("proxies:") || raw.Contains("\"type\"") ? "Запросите у панели Xray JSON или список URI." :
                result.Warnings.FirstOrDefault() ?? "Проверьте подписку и доступ."));
        return result;
    }

    private static PolicyProposal ReadProposal(JsonObject root)
    {
        var proposal = new PolicyProposal();
        if (root["dns"] is JsonObject dns && dns["servers"] is JsonArray servers)
        {
            var ips = new List<string>();
            foreach (var n in servers)
            {
                string address = n switch
                {
                    JsonValue value when value.TryGetValue<string>(out string? text) => text,
                    JsonObject entry when entry.All(x => x.Key == "address" ||
                        x.Key == "port" && x.Value?.ToString() == "53") => Str(entry, "address"),
                    _ => ""
                };
                if (IPAddress.TryParse(address, out var ip) && Networks.IsPublic(ip))
                {
                    string server = ip.ToString();
                    if (ips.Contains(server)) continue;
                    if (ips.Count < 8) ips.Add(server);
                    else proposal.Unsupported++;
                    continue;
                }
                if (servers.Count == 1 && (n is not JsonObject obj || obj["port"] == null) &&
                    address.EndsWith("/dns-query", StringComparison.Ordinal))
                {
                    try
                    {
                        var url = DnsPlan.HttpsEndpoint(address, true);
                        if (new Uri(url).AbsolutePath == "/dns-query")
                        {
                            proposal.DnsHttps = url;
                            continue;
                        }
                    }
                    catch (ClientException) { }
                }
                proposal.Unsupported++;
            }
            proposal.Dns = ips.ToArray();
        }
        if (root["routing"] is JsonObject route && route["rules"] is JsonArray rules)
        {
            var tags = (root["outbounds"] as JsonArray)?.OfType<JsonObject>()
                .Where(x => !string.IsNullOrEmpty(Str(x, "tag"))).GroupBy(x => Str(x, "tag"))
                .Where(x => x.Count() == 1).ToDictionary(x => x.Key, x => Str(x.Single(), "protocol")) ?? [];
            foreach (var node in rules)
            {
                if (node is not JsonObject rule || rule.Any(kv => kv.Key is not ("domain" or "ip" or "outboundTag" or "type" or "ruleTag")) ||
                    (rule["domain"] == null) == (rule["ip"] == null) || (rule["domain"] ?? rule["ip"]) is not JsonArray list ||
                    !tags.TryGetValue(Str(rule, "outboundTag"), out string? protocol) ||
                    (!Types.Contains(protocol) && protocol is not ("freedom" or "blackhole")))
                {
                    proposal.Unsupported++;
                    continue;
                }
                foreach (var v in list)
                {
                    if (proposal.Items.Count >= 256)
                    {
                        proposal.Unsupported++;
                        break;
                    }
                    string pattern = v?.ToString() ?? "";
                    if (pattern.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) ||
                        pattern.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase))
                    {
                        proposal.GeoSkipped++;
                        continue;
                    }
                    var r = new RouteRule { Id = Guid.Empty, Action = protocol switch { "freedom" => PathChoice.Direct, "blackhole" => PathChoice.Block, _ => PathChoice.Tunnel } };
                    if (rule["ip"] != null)
                    {
                        r.Kind = RuleKind.Network;
                        r.Value = pattern;
                    }
                    else if (pattern.StartsWith("domain:"))
                    {
                        r.Kind = RuleKind.DomainTree;
                        r.Value = pattern[7..];
                    }
                    else if (pattern.StartsWith("full:"))
                    {
                        r.Kind = RuleKind.Domain;
                        r.Value = pattern[5..];
                    }
                    else
                    {
                        proposal.Unsupported++;
                        continue;
                    }
                    try
                    {
                        r.Normalize();
                        proposal.Items.Add(r);
                    }
                    catch (ClientException) { proposal.Unsupported++; }
                }
            }
        }
        return proposal;
    }

    private static Profile Sip008(JsonObject n)
    {
        if (Str(n, "plugin").Length > 0)
            throw new ClientException("Внешние плагины Shadowsocks не поддерживаются.");
        return FromJson(new JsonObject
        {
            ["protocol"] = "shadowsocks",
            ["settings"] = new JsonObject
            {
                ["address"] = Str(n, "server"),
                ["port"] = Str(n, "server_port"),
                ["method"] = Str(n, "method"),
                ["password"] = Str(n, "password")
            }
        }, Str(n, "remarks"));
    }

    private static string Decode(string str) => Uri.UnescapeDataString(str);
    private static Profile FromUri(string link)
    {
        if (link.Length > 65536)
            throw new ClientException("Слишком длинная ссылка узла.");
        string[] pair = link.Split("://", 2);
        if (pair.Length != 2)
            throw new ClientException("Неизвестный формат ссылки.");
        string type = pair[0].ToLowerInvariant();
        if (type == "ss")
            type = "shadowsocks";
        bool hysteria = type is "hy2" or "hysteria2";
        if (!hysteria && (type == "hysteria" || !Types.Contains(type)))
            throw new ClientException("Поддерживаются VLESS, VMess, Trojan, Shadowsocks и Hysteria 2.");
        string[] data = pair[1].Split('#', 2);
        string name = data.Length == 2 ? Decode(data[1]) : "";
        var stream = new JsonObject();
        var server = new JsonObject();
        var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string Get(string key, string def = "") => opts.GetValueOrDefault(key, def);
        if (type == "vmess" && !data[0].Contains('@'))
        {
            var vm = JsonNode.Parse(Validate.Decode64(data[0], 65536), documentOptions: Options) as JsonObject ??
                     throw new ClientException("Неверный VMess JSON.");
            if (Str(vm, "aid", "0") is not ("0" or ""))
                throw new ClientException("Устаревший alterId VMess.");
            server["address"] = Str(vm, "add");
            server["port"] = Str(vm, "port");
            server["id"] = Str(vm, "id");
            server["security"] = Str(vm, "scy", "auto");
            name = Str(vm, "ps", name);
            foreach (var o in vm)
                opts[o.Key] = o.Value?.ToString() ?? "";
            opts["type"] = Str(vm, "net", "tcp");
            opts["security"] = Str(vm, "tls", "none");
            opts["serviceName"] = Str(vm, "path");
        }
        else
        {
            var parts = data[0].Split('?', 2);
            if (parts.Length == 2)
            {
                foreach (var kv in parts[1].Split('&', StringSplitOptions.RemoveEmptyEntries))
                {
                    string[] arg = kv.Split('=', 2);
                    if (!opts.TryAdd(Decode(arg[0]), arg.Length == 2 ? Decode(arg[1]) : ""))
                        throw new ClientException("Повтор параметра ссылки.");
                }
            }
            if (Get("plugin").Length > 0)
                throw new ClientException("Внешние плагины запрещены.");
            string authority = parts[0].TrimEnd('/');
            if (hysteria)
                return HysteriaLink(authority, opts, name);
            if (type == "shadowsocks" && !authority.Contains('@'))
                authority = Validate.Decode64(authority, 65536);
            int sep = authority.LastIndexOf('@');
            if (sep <= 0)
                throw new ClientException("Нет данных авторизации узла.");
            string user = Decode(authority[..sep]);
            var (host, port) = Validate.ParseEndpoint(authority[(sep + 1)..]);
            server["address"] = host;
            server["port"] = port;
            switch (type)
            {
                case "vless":
                    server["id"] = user;
                    server["flow"] = Get("flow");
                    server["encryption"] = Get("encryption", "none");
                    break;
                case "vmess":
                    server["id"] = user;
                    server["security"] = Get("scy", "auto");
                    break;
                case "trojan":
                    server["password"] = user;
                    break;
                default:
                    if (!user.Contains(':'))
                        user = Validate.Decode64(user, 4096);
                    int idx = user.IndexOf(':');
                    if (idx <= 0)
                        throw new ClientException("Нет метода Shadowsocks.");
                    server["method"] = user[..idx];
                    server["password"] = user[(idx + 1)..];
                    break;
            }
        }
        if (new[] { "allowInsecure", "insecure", "skip-cert-verify" }.Any(k => Get(k).ToLowerInvariant() is "true" or "1" or "yes"))
            throw new ClientException("Ссылка отключает проверку сертификата.");
        if (new[] { "pcs", "vcn", "pinnedPeerCertSha256", "verifyPeerCertByName", "pinSHA256", "ech", "echConfigList", "echForceQuery" }.Any(k => Get(k) != ""))
            throw new ClientException("Не удалось перенести особые условия проверки TLS.");
        if (Get("headerType") is not ("" or "none") || Get("seed") != "")
            throw new ClientException("Нужна отдельная проверка расширенных параметров транспорта.");
        string net = Get("type", "tcp").ToLowerInvariant(), security = Get("security", type == "trojan" ? "tls" : "none").ToLowerInvariant();
        if (net == "splithttp")
            net = "xhttp";
        if (net != "xhttp" && Get("extra") is not ("" or "{}"))
            throw new ClientException("Этот транспорт не поддерживает параметры extra.");
        stream["network"] = net;
        stream["security"] = security;
        if (security is "reality" or "tls")
        {
            var sec = new JsonObject { ["serverName"] = Get("sni"), ["fingerprint"] = Get("fp", security == "reality" ? "chrome" : "") };
            if (security == "reality")
            {
                sec["password"] = Get("pbk");
                sec["shortId"] = Get("sid");
                sec["spiderX"] = Get("spx");
                sec["mldsa65Verify"] = Get("pqv", Get("mldsa65Verify"));
            }
            else if (Get("alpn").Length > 0)
                sec["alpn"] = JsonSerializer.SerializeToNode(Validate.List(Get("alpn")));
            stream[security + "Settings"] = sec;
        }
        switch (net)
        {
            case "ws" or "httpupgrade" or "xhttp":
                var web = new JsonObject { ["host"] = Get("host"), ["path"] = Get("path", "/") };
                if (net == "xhttp")
                {
                    web["mode"] = Get("mode", "auto");
                    if (Get("extra") is { Length: > 0 } extra)
                    {
                        if (extra.Length > 16384)
                            throw new ClientException("Слишком большой раздел extra.");
                        web["extra"] = JsonNode.Parse(extra, documentOptions: Options) as JsonObject ??
                            throw new ClientException("Ожидается JSON в разделе extra.");
                    }
                }
                stream[net + "Settings"] = web;
                break;
            case "grpc":
                stream["grpcSettings"] = new JsonObject { ["serviceName"] = Get("serviceName"), ["authority"] = Get("authority"), ["multiMode"] = Get("mode") == "multi" };
                break;
        }
        return FromJson(new JsonObject { ["protocol"] = type, ["settings"] = server, ["streamSettings"] = stream }, name);
    }
}
