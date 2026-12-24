using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

// Only decode the declarative subset of the Happ routing format. No URL from
// a routing header is fetched, no executable rule or default route is imported.
internal static class FeedRouting
{
    private const string Prefix = "happ://routing/";
    private const int MaxBytes = 128 * 1024;

    internal static bool Read(string text, ImportResult result, bool fromHeader = false)
    {
        if (text.StartsWith("#routing:", StringComparison.OrdinalIgnoreCase))
            text = text[9..].Trim();
        if (!text.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)) return false;
        if (!fromHeader && ++result.RoutingLinks > 16)
        {
            if (result.RoutingLinks == 17) result.Warn("Достигнут предел ссылок на правила Happ.");
            return true;
        }
        try
        {
            var tail = text[Prefix.Length..];
            PolicyProposal proposal;
            if (tail.Equals("off", StringComparison.OrdinalIgnoreCase))
                proposal = new() { Disable = true, Title = "Отключение маршрутизации подписки" };
            else
            {
                var parts = tail.Split('/', 2);
                if (parts.Length != 2 || parts[0].ToLowerInvariant() is not ("add" or "onadd") ||
                    parts[1].Length > (MaxBytes + 2) / 3 * 4)
                    throw new FormatException();
                string json = Validate.Decode64(parts[1], MaxBytes);
                if (JsonNode.Parse(json, documentOptions: new JsonDocumentOptions
                    { AllowDuplicateProperties = false, MaxDepth = 10 }) is not JsonObject root)
                    throw new FormatException();
                proposal = Decode(root);
            }
            var key = JsonSerializer.Serialize(proposal);
            if (result.Proposals.Any(item => JsonSerializer.Serialize(item) == key)) return true;
            if (result.Proposals.Count >= 8)
            {
                result.Warn("Доступны первые восемь вариантов маршрутизации.");
                return true;
            }
            if (fromHeader) result.Proposals.Insert(0, proposal);
            else result.Proposals.Add(proposal);
        }
        catch (Exception ex) when (ex is ClientException or FormatException or JsonException or ArgumentException or InvalidOperationException)
        {
            // Do not turn malformed metadata into a rejected server or echo a private link.
            result.Warn("Не удалось прочитать правила Happ. Серверы можно использовать отдельно.");
        }
        return true;
    }

    private static PolicyProposal Decode(JsonObject root)
    {
        var fields = root.ToDictionary(x => x.Key, x => x.Value, StringComparer.OrdinalIgnoreCase);
        string Field(string name) => fields.GetValueOrDefault(name) is JsonValue v && v.TryGetValue<string>(out string? s) ? s.Trim() : "";
        var title = Field("Name");
        var proposal = new PolicyProposal { Title = title.Length == 0 ? "Правила Happ" : Validate.Text(title, "Название", 100) };
        string? Source(string name)
        {
            if (Field(name).Length == 0) return null;
            // Keep the host for display, never the path, query or access token.
            try { return Subscriptions.CheckUrl(Field(name)).IdnHost; }
            catch (ClientException) { proposal.Unsupported++; return null; }
        }
        proposal.GeoIpHost = Source("Geoipurl");
        proposal.GeoSiteHost = Source("Geositeurl");
        try
        {
            var type = Field("RemoteDNSType").ToLowerInvariant();
            if (type == "doh" || type.Length == 0 && Field("RemoteDNSDomain").Length != 0)
            {
                var url = DnsPlan.HttpsEndpoint(Field("RemoteDNSDomain"), true);
                if (new Uri(url).AbsolutePath != "/dns-query") throw new FormatException();
                proposal.DnsHttps = url;
            }
            else if (type is "dou" or "udp" or "plain" || type.Length == 0 && Field("RemoteDNSIP").Length != 0)
            {
                var dns = Validate.Dns(Field("RemoteDNSIP"));
                if (dns.Any(ip => !Networks.IsPublic(IPAddress.Parse(ip)))) throw new FormatException();
                proposal.Dns = dns;
            }
            else if (type.Length != 0) proposal.Unsupported++;
        }
        catch (Exception ex) when (ex is ClientException or FormatException)
        {
            proposal.Unsupported++;
        }

        // If a protective entry cannot be translated, a later broad Direct
        // rule could include it. Never offer those exclusions on their own.
        bool missingProtection = false;
        var seen = new HashSet<(RuleKind, string, PathChoice)>();
        foreach (var group in new[] { ("Block", PathChoice.Block), ("Proxy", PathChoice.Tunnel), ("Direct", PathChoice.Direct) })
        foreach (bool ip in new[] { false, true })
        {
            var items = fields.GetValueOrDefault(group.Item1 + (ip ? "Ip" : "Sites"));
            if (items == null) continue;
            bool direct = group.Item2 == PathChoice.Direct;
            if (items is not JsonArray list)
            {
                proposal.Unsupported++;
                missingProtection |= !direct;
                continue;
            }
            foreach (var item in list)
            {
                string raw = item is JsonValue value && value.TryGetValue<string>(out string? s) ? s.Trim() : "";
                if (raw.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) ||
                    raw.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase))
                {
                    proposal.GeoSkipped++;
                    missingProtection |= !direct;
                    continue;
                }
                if (proposal.Items.Count >= 256 || direct && missingProtection)
                {
                    proposal.Unsupported++;
                    missingProtection |= !direct;
                    continue;
                }
                var rule = new RouteRule { Id = Guid.Empty, Action = group.Item2 };
                if (ip) rule.Kind = RuleKind.Network;
                else if (raw.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
                {
                    rule.Kind = RuleKind.Domain;
                    raw = raw[5..];
                }
                else
                {
                    rule.Kind = RuleKind.DomainTree;
                    if (raw.StartsWith("domain:", StringComparison.OrdinalIgnoreCase)) raw = raw[7..];
                }
                rule.Value = raw;
                try
                {
                    rule.Normalize();
                    if (!ip && !rule.Value.Contains('.') || ip && Networks.Parse(rule.Value).PrefixLength == 0)
                        throw new FormatException();
                    if (seen.Add((rule.Kind, rule.Value, rule.Action))) proposal.Items.Add(rule);
                }
                catch (Exception ex) when (ex is ClientException or FormatException)
                {
                    proposal.Unsupported++;
                    missingProtection |= !direct;
                }
            }
        }
        if (proposal.Items.Count == 0 && proposal.DnsHttps == null && proposal.Dns.Length == 0 &&
            proposal.GeoSkipped == 0 && proposal.Unsupported == 0 && proposal.GeoIpHost == null && proposal.GeoSiteHost == null)
            throw new FormatException();
        return proposal;
    }
}
