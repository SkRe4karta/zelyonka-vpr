using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static class DnsPlan
{
    public static string NormalizeGlobal(string? input, bool ipv6)
    {
        if (string.IsNullOrWhiteSpace(input)) return "";
        var value = Validate.Text(input, "DNS", 500);
        if (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return HttpsEndpoint(value, ipv6);
        if (value.Contains(',') || IPAddress.TryParse(value, out _))
        {
            var ips = Validate.Dns(value);
            if (!ipv6 && ips.All(x => x.Contains(':'))) throw new ClientException("Добавьте DNS-сервер IPv4.");
            return string.Join(", ", ips);
        }
        var host = Validate.Host(value);
        if (host == "dns.adguard.com") host = "dns.adguard-dns.com";
        return HttpsEndpoint($"https://{host}/dns-query", ipv6);
    }

    // Override only the launch snapshot. Turning it off restores the original profile and feed.
    internal static Profile ForLaunch(Profile profile, Preferences settings)
    {
        var dns = NormalizeGlobal(settings.GlobalDns, settings.UseIPv6);
        if (dns.Length == 0)
        {
            // Keep the stock resolver on the same address, but reuse HTTPS
            // connections for VP8 tunnels. Never override a configured resolver.
            if (profile is not { Access: AccessMode.Adapter, Engine: Engine.OlcRtc, Driver: TunDriver.Xray,
                    Rtc: { Service: ServiceKind.Telemost, Transport: RtcTransport.Vp8 } }
                || Intercept(profile) || !string.IsNullOrWhiteSpace(profile.Dns)
                || profile.UseTcpDns || settings.DefaultDns != "1.1.1.1, 1.0.0.1")
                return profile;
            var meeting = new ClientState().Copy(profile);
            // The TUN can carry IPv6 even when the meeting's remote egress
            // cannot. Chromium then sees a TCP reset before trying the A record.
            // Limit only the automatic resolver. Never change OS IPv6 routes
            // or the stored query strategy.
            if (meeting.QueryStrategy == "UseIP") meeting.QueryStrategy = "UseIPv4";
            meeting.LocalResolver = true;
            meeting.DnsHttps = "https://1.1.1.1/dns-query";
            if (meeting.DnsTimeout == 5) meeting.DnsTimeout = 12;
            return meeting;
        }
        var p = new ClientState().Copy(profile);
        p.LocalResolver = true;
        p.SplitDns = "";
        p.DnsHttps = dns.StartsWith("https://", StringComparison.Ordinal) ? dns : "";
        // TUN needs a numeric destination even for DoH. Port 53 is intercepted by the resolver.
        p.Dns = p.DnsHttps.Length == 0 ? dns : new Uri(dns).Host == "dns.adguard-dns.com"
            ? "94.140.14.14, 94.140.15.15" : settings.DefaultDns;
        return p;
    }

    public static bool Intercept(Profile profile) =>
        profile.LocalResolver || !string.IsNullOrWhiteSpace(profile.DnsHttps) || !string.IsNullOrWhiteSpace(profile.SplitDns);

    public static string[] Upstreams(Profile profile, Preferences settings)
    {
        if (!settings.UseIPv6 && profile.QueryStrategy == "UseIPv6")
            throw new ClientException("Включите IPv6 или измените стратегию DNS.");
        var servers = Validate.Dns(string.IsNullOrWhiteSpace(profile.Dns) ? settings.DefaultDns : profile.Dns)
            .Where(s => settings.UseIPv6 || !s.Contains(':')).ToArray();
        if (servers.Length == 0)
            throw new ClientException("Добавьте DNS-сервер IPv4.");
        return servers;
    }

    internal static string HttpsEndpoint(string value, bool ipv6)
    {
        Uri url;
        try
        {
            url = Subscriptions.CheckUrl(Validate.Text(value, "DNS over HTTPS", 1024));
        }
        catch (ClientException) { throw new ClientException("Проверьте HTTPS-адрес сервера DNS. Укажите внешний адрес без учётных данных."); }
        if (url.Query.Length != 0 || url.Port == 0 || url.AbsolutePath == "/" || !ipv6 && url.HostNameType == UriHostNameType.IPv6)
            throw new ClientException("Нужен адрес DNS с путём без параметров запроса, например https://dns.example.org/dns-query.");
        return url.AbsoluteUri;
    }

    internal static JsonNode Build(Profile profile, string[] servers, bool tcp, bool ipv6)
    {
        int timeoutMs = 1000 * Validate.Number(profile.DnsTimeout.ToString(), "Ожидание DNS", 1, 30);
        string Address(string ip) => tcp ? "tcp://" + Validate.Endpoint(ip, 53) : ip;
        var entries = new JsonArray();
        var zones = new HashSet<string>();
        var lines = profile.SplitDns.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length > 64)
            throw new ClientException("Допустимо до 64 зон раздельного DNS.");
        foreach (var line in lines)
        {
            var pair = line.Split('=', StringSplitOptions.TrimEntries);
            if (pair.Length != 2)
                throw new ClientException("Для каждой зоны введите домен и IP через знак равенства.");
            string domain = Validate.Host(pair[0]);
            if (IPAddress.TryParse(domain, out _))
                throw new ClientException("Слева от знака равенства нужен домен.");
            if (zones.Any(s => domain == s || domain.EndsWith("." + s, StringComparison.Ordinal) || s.EndsWith("." + domain, StringComparison.Ordinal)))
                throw new ClientException("Зоны DNS пересекаются. Оставьте для домена и его поддоменов один сервер.");
            zones.Add(domain);
            string[] ips = Validate.Dns(pair[1]);
            if (ips.Length != 1 || !ipv6 && ips[0].Contains(':'))
                throw new ClientException("Укажите один подходящий IP для каждой зоны DNS.");
            entries.Add(JsonSerializer.SerializeToNode(new
            {
                address = Address(ips[0]),
                domains = new[] { "domain:" + domain },
                skipFallback = true,
                timeoutMs
            }));
        }
        if (string.IsNullOrWhiteSpace(profile.DnsHttps))
            foreach (string ip in servers)
                entries.Add(JsonSerializer.SerializeToNode(new
                {
                    address = Address(ip),
                    timeoutMs
                }));
        else
            entries.Add(JsonSerializer.SerializeToNode(new
            {
                address = HttpsEndpoint(profile.DnsHttps, ipv6),
                timeoutMs
            }));
        return new JsonObject
        {
            ["tag"] = "resolver",
            ["queryStrategy"] = ipv6 ? profile.QueryStrategy : "UseIPv4",
            ["disableFallbackIfMatch"] = true,
            ["disableCache"] = profile.DisableDnsCache,
            ["servers"] = entries
        };
    }

    public static void Check(Profile profile, Preferences settings)
    {
        profile = ForLaunch(profile, settings);
        Build(profile, Upstreams(profile, settings), profile.UseTcpDns || profile.Engine == Engine.OlcRtc && profile.Rtc?.Udp != true, settings.UseIPv6);
    }
}
