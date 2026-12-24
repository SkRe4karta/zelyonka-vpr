using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public sealed record UpdateStats(int Added, int Updated, int Archived, int Warnings);

public static class Subscriptions
{
    public static Uri CheckUrl(string url)
    {
        if (url.Length > 8192 || url.Any(char.IsControl) || url.Contains('\\') || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) ||
            uri.Scheme != "https" || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 || uri.IsLoopback ||
            uri.Port == 0 || uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            throw new ClientException("Нужен адрес HTTPS без логина, пароля и фрагмента.");
        if (!IsExternalHost(Validate.Host(uri.IdnHost)))
            throw new ClientException("Для подписки нужен внешний адрес HTTPS.");
        return uri;
    }

    internal static bool IsExternalHost(string host)
    {
        if (IPAddress.TryParse(host, out var ip))
            return Networks.IsPublic(ip);
        return host.Contains('.') && !host.EndsWith(".local", StringComparison.Ordinal) &&
            !host.EndsWith(".localhost", StringComparison.Ordinal) && !host.EndsWith(".home.arpa", StringComparison.Ordinal);
    }

    private static async ValueTask<Stream> ConnectPublic(SocketsHttpConnectionContext context, CancellationToken cancel)
    {
        var ep = context.DnsEndPoint;
        var addresses = await Dns.GetHostAddressesAsync(ep.Host, cancel).ConfigureAwait(false);
        if (addresses.Length == 0 || !addresses.All(Networks.IsPublic))
            throw new ClientException("Источник использует локальный или служебный адрес.");
        foreach (var ip in addresses)
        {
            var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await sock.ConnectAsync(new IPEndPoint(ip, ep.Port), cancel).ConfigureAwait(false);
                return new NetworkStream(sock, ownsSocket: true);
            }
            catch (SocketException) { sock.Dispose(); }
            catch { sock.Dispose(); throw; }
        }
        throw new ClientException("Сервер подписки не отвечает.");
    }

    public static async Task<ImportResult> FetchAsync(Subscription source, int timeoutSeconds, CancellationToken cancel)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 5, 90)));
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            ConnectCallback = ConnectPublic,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            MaxResponseHeadersLength = 64
        };
        using var client = new HttpClient(handler);
        return await DownloadAsync(source, client, timeout.Token).ConfigureAwait(false);
    }

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private static async Task<string> ReadFeed(HttpContent content, CancellationToken cancel)
    {
        const int limit = XrayImport.Limit;
        if (content.Headers.ContentLength > limit)
            throw new ClientException("Размер ответа больше 2 МБ.");
        // Content-Length is only a hint. It may be absent, refer to compressed
        // data or disagree with the actual stream. Always enforce the byte cap.
        int initial = (int)Math.Clamp(content.Headers.ContentLength ?? 4096, 256, 65536);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(initial);
        static void Release(byte[] bytes)
        {
            CryptographicOperations.ZeroMemory(bytes);
            ArrayPool<byte>.Shared.Return(bytes);
        }
        try
        {
            await using var stream = await content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            int read = 0;
            while (true)
            {
                int capacity = Math.Min(buffer.Length, limit);
                int available = capacity - read;
                read += await stream.ReadAtLeastAsync(buffer.AsMemory(read, available), available,
                    throwOnEndOfStream: false, cancel).ConfigureAwait(false);
                cancel.ThrowIfCancellationRequested();
                if (read < capacity) break;
                if (capacity == limit)
                {
                    // Re-use one byte from the same buffer for the overflow
                    // probe. Preserve it for an exactly-at-the-limit response.
                    byte saved = buffer[0];
                    if (await stream.ReadAsync(buffer.AsMemory(0, 1), cancel).ConfigureAwait(false) != 0)
                        throw new ClientException("Превышен допустимый размер подписки.");
                    buffer[0] = saved;
                    break;
                }
                var next = ArrayPool<byte>.Shared.Rent(Math.Min(capacity * 2, limit));
                buffer.AsSpan(0, read).CopyTo(next);
                Release(buffer);
                buffer = next;
            }
            return StrictUtf8.GetString(buffer, 0, read);
        }
        catch (DecoderFallbackException) { throw new ClientException("Содержимое подписки должно быть в кодировке UTF-8."); }
        finally { Release(buffer); }
    }

    internal static async Task<ImportResult> DownloadAsync(Subscription source, HttpClient client, CancellationToken cancel)
    {
        string userAgent = Validate.Text(source.UserAgent, "User-Agent");
        var url = CheckUrl(source.Url);
        for (int i = 0; i < 4; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            if (!request.Headers.UserAgent.TryParseAdd(userAgent))
                throw new ClientException("Проверьте User-Agent.");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel).ConfigureAwait(false);
            if ((int)response.StatusCode is >= 300 and <= 399 && response.Headers.Location != null)
            {
                var next = CheckUrl(new Uri(url, response.Headers.Location).AbsoluteUri);
                if (next.IdnHost != url.IdnHost || next.Port != url.Port)
                    throw new ClientException("Источник перенаправляет на другой сервер. Проверьте адрес у провайдера.");
                url = next;
                continue;
            }
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
                throw new ProviderException(RefreshStatus.Denied, "Провайдер отклонил запрос. Проверьте доступ и лимит устройств.");
            if (response.StatusCode is HttpStatusCode.Gone)
                throw new ProviderException(RefreshStatus.Gone, "Ссылка больше не действует. Уточните адрес у провайдера.");
            if (response.StatusCode is HttpStatusCode.TooManyRequests)
                throw new ProviderException(RefreshStatus.Limited, "Источник ограничил частоту запросов. Повторите позже.");
            if ((int)response.StatusCode >= 500)
                throw new ProviderException(RefreshStatus.Network, "Источник временно недоступен. Повторите позже.");
            if (!response.IsSuccessStatusCode)
                throw new ClientException($"Ошибка подписки HTTP {(int)response.StatusCode}.");
            var body = await ReadFeed(response.Content, cancel).ConfigureAwait(false);
            cancel.ThrowIfCancellationRequested();
            ImportResult result = XrayImport.Parse(body);
            if (response.Headers.TryGetValues("routing", out var headers))
                foreach (var header in headers.Take(8))
                    if (!FeedRouting.Read(header.Trim(), result, fromHeader: true))
                        result.Warn("Неподдерживаемый заголовок маршрутизации. Другие параметры подписки сохранены.");
            ParseInfo(source, response.Headers.TryGetValues("subscription-userinfo", out var values) ? string.Join(";", values) : "");
            source.SuggestedRefreshHours = response.Headers.TryGetValues("profile-update-interval", out var hours) &&
                int.TryParse(hours.FirstOrDefault(), out var h) && h is >= 1 and <= 168 ? h : null;
            return result;
        }
        throw new ClientException("Слишком много перенаправлений.");
    }

    public static void ParseInfo(Subscription source, string info)
    {
        Dictionary<string, long> values = new(StringComparer.OrdinalIgnoreCase);
        foreach (var part in info.Split(';'))
        {
            var kv = part.Split('=', 2, StringSplitOptions.TrimEntries);
            if (kv.Length == 2 && long.TryParse(kv[1], out var number) && number >= 0)
                values[kv[0]] = number;
        }
        long u = values.GetValueOrDefault("upload"), d = values.GetValueOrDefault("download");
        source.UsedBytes = (values.ContainsKey("upload") || values.ContainsKey("download")) && u <= long.MaxValue - d ? u + d : null;
        source.TotalBytes = values.TryGetValue("total", out var total) && total > 0 ? total : null;
        source.Expires = values.TryGetValue("expire", out var end) && end is > 0 and <= 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(end) : null;
    }

    // A changed endpoint may keep its rules only when the rest of the
    // normalized outbound (including credentials and TLS settings) still matches.
    private static string MovedHostKey(Profile profile)
    {
        if (profile.Engine != Engine.Xray || profile.Payload.Length == 0)
            return "";
        var node = JsonNode.Parse(profile.Payload);
        if (node?["settings"] is not JsonObject settings || !settings.Remove("address"))
            return "";
        string fallback = profile.Protocol.ToUpperInvariant() + " · " + profile.Host;
        return XrayImport.Digest((profile.Name == fallback ? "" : profile.Name) + "\n" + node.ToJsonString());
    }

    private static Dictionary<Guid, Profile> MatchNodes(List<Profile> nodes, Dictionary<Guid, Profile> remaining)
    {
        if (remaining.Count == 0) return [];
        var matches = new Dictionary<Guid, Profile>(Math.Min(remaining.Count, nodes.Count));
        var candidates = new Dictionary<string, (Profile? Old, Profile? New)>(remaining.Count, StringComparer.Ordinal);

        // Reserve exact credentials for all nodes before trying weaker keys.
        // A duplicate on either side invalidates that key for the whole pass.
        void Match(Func<Profile, string> key)
        {
            if (remaining.Count == 0 || matches.Count == nodes.Count)
                return;
            candidates.Clear();
            foreach (var old in remaining.Values)
            {
                var id = key(old);
                if (!string.IsNullOrEmpty(id) && !candidates.TryAdd(id, (old, null)))
                    candidates[id] = default;
            }
            foreach (var node in nodes)
            {
                if (matches.ContainsKey(node.Id)) continue;
                var id = key(node);
                if (candidates.TryGetValue(id, out var pair) && pair.Old != null)
                    candidates[id] = pair.New == null ? (pair.Old, node) : default;
            }
            foreach (var (old, node) in candidates.Values)
            {
                if (old == null || node == null) continue;
                remaining.Remove(old.Id);
                matches.Add(node.Id, old);
            }
        }
        Match(p => p.Payload);
        Match(p => p.SourceId);
        Match(MovedHostKey);
        return matches;
    }

    public static UpdateStats Merge(ClientState model, Subscription sub, ImportResult input, bool allowReplaceMissing = true, bool automatic = false)
    {
        var nodes = sub.Filter is { Length: 0 } ? input.Profiles :
            input.Profiles.Where(p => p.Name.Contains(sub.Filter, StringComparison.OrdinalIgnoreCase)).ToList();
        if (nodes.Count == 0)
            throw new ClientException("После фильтрации не осталось узлов. Прежняя версия сохранена.");
        var remaining = model.Profiles.Where(p => p.SubscriptionId == sub.Id).ToDictionary(p => p.Id);
        var matches = MatchNodes(nodes, remaining);
        int added = 0, updated = 0, archived = 0;
        foreach (var incoming in nodes)
        {
            if (matches.TryGetValue(incoming.Id, out var match))
            {
                if (match.Payload != incoming.Payload || match.Name != incoming.Name || match.NodeTcpOnly != incoming.NodeTcpOnly || match.Archived && !match.ArchivedByUser)
                    updated++;
                match.Payload = incoming.Payload;
                match.NodeTcpOnly = incoming.NodeTcpOnly;
                match.SourceId = incoming.SourceId;
                match.Name = incoming.Name;
                match.Host = incoming.Host;
                match.Port = incoming.Port;
                match.Archived = match.ArchivedByUser;
            }
            else
            {
                incoming.SubscriptionId = sub.Id;
                model.Settings.InitializeNew(incoming);
                model.Profiles.Add(incoming);
                added++;
            }
        }
        if (allowReplaceMissing && input.RejectedNodes == 0)
            foreach (var item in remaining.Values)
            {
                if (item.Archived) continue;
                item.Archived = true;
                archived++;
            }
        string? pending = input.Proposals.Count != 0 ? JsonSerializer.Serialize(input.Proposals) : null;
        sub.PendingPolicy = pending != null && XrayImport.Digest(pending) != sub.ReviewedDigest ? pending : null;
        var stats = new UpdateStats(added, updated, archived, input.Warnings.Count);
        RefreshHistory.Record(sub, automatic, stats, input.RejectedNodes);
        int i = model.Subscriptions.FindIndex(x => x.Id == sub.Id);
        if (i >= 0)
            model.Subscriptions[i] = sub;
        else
            model.Subscriptions.Add(sub);
        if (!model.Selected.TryGetValue(0, out var selected) || !model.Profiles.Any(x => x.Id == selected && !x.Archived))
        {
            model.Selected.Remove(0);
            if (model.Pick(0) is { } next)
                model.Selected[0] = next.Id;
        }
        return stats;
    }

    public static void Review(ClientState state, Subscription source, PolicyProposal? choice, bool dns, bool routes, bool direct)
    {
        if (source.PendingPolicy == null)
            return;
        if (choice != null)
        {
            var current = JsonSerializer.Deserialize<List<PolicyProposal>>(source.PendingPolicy)!;
            var selected = JsonSerializer.Serialize(choice);
            if (!current.Any(x => JsonSerializer.Serialize(x) == selected))
                throw new ClientException("Состав предложений изменился. Откройте проверку заново.");
            SubscriptionPolicy.Approve(state, source, choice, dns, routes, direct);
        }
        source.ReviewedDigest = XrayImport.Digest(source.PendingPolicy);
        source.PendingPolicy = null;
    }

    public static IEnumerable<(string Label, string[] Domains)> DomainSources(Subscription source) =>
        SubscriptionPolicy.DomainSources(source);
}
