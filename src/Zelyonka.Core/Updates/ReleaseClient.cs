using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace Zelyonka.Core;

public sealed class ReleaseClient
{
    private const string Repository = "SkRe4karta/zelyonka-vpr";
    private const string Api = "https://api.github.com/repos/" + Repository + "/releases/latest";
    private static readonly HttpClient GitHub = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(12),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5)
    }) { Timeout = Timeout.InfiniteTimeSpan };

    private readonly HttpClient http;
    public ReleaseClient() : this(GitHub) { }
    internal ReleaseClient(HttpClient client) => http = client;
    internal sealed record Asset(string Name, long Size, string Digest);
    public sealed class Release
    {
        public Version Version { get; }
        public long Size => Installer.Size;
        internal Asset Installer { get; }
        internal Asset Checksums { get; }
        internal Release(Version version, Asset installer, Asset checksums) =>
            (Version, Installer, Checksums) = (version, installer, checksums);
    }

    private static ClientException Invalid() => new("Не удалось проверить файлы выпуска. Обновление не установлено.");
    private static string Url(Version version, string file) =>
        $"https://github.com/{Repository}/releases/download/v{version}/{file}";

    internal static Release? Parse(string json, Version current)
    {
        try
        {
            using var doc = JsonDocument.Parse(json, new() { MaxDepth = 32 });
            var root = doc.RootElement;
            if (root.GetProperty("draft").GetBoolean() || root.GetProperty("prerelease").GetBoolean()) return null;
            var tag = root.GetProperty("tag_name").GetString();
            if (tag is not { Length: > 1 and < 24 } || tag[0] != 'v' ||
                !Version.TryParse(tag[1..], out var version) || version.Build < 0 ||
                version.Revision != -1 || tag != "v" + version) throw Invalid();
            if (version <= current) return null;
            Asset Find(string name, long maxSize)
            {
                var asset = root.GetProperty("assets").EnumerateArray().Single(a => a.GetProperty("name").GetString() == name);
                var digest = asset.GetProperty("digest").GetString();
                if (asset.GetProperty("state").GetString() != "uploaded" ||
                    asset.GetProperty("browser_download_url").GetString() != Url(version, name) ||
                    !asset.GetProperty("size").TryGetInt64(out long size) || size <= 0 || size > maxSize ||
                    digest is not { Length: 71 } || !digest.StartsWith("sha256:", StringComparison.Ordinal) ||
                    !digest[7..].All(char.IsAsciiHexDigit)) throw Invalid();
                return new(name, size, digest[7..]);
            }
            return new Release(version, Find($"{ClientProduct.Title}-Setup-{version}.exe", 320L << 20),
                Find("SHA256SUMS.txt", 64 << 10));
        }
        catch (Exception e) when (e is InvalidOperationException or JsonException or KeyNotFoundException)
        {
            throw Invalid();
        }
    }

    public async Task<Release?> CheckAsync(CancellationToken cancel)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(TimeSpan.FromSeconds(22));
        using var response = await GetAsync(new Uri(Api), null, limit.Token).ConfigureAwait(false);
        await response.Content.LoadIntoBufferAsync(1024 * 1024, limit.Token).ConfigureAwait(false);
        var json = await response.Content.ReadAsStringAsync(limit.Token).ConfigureAwait(false);
        return Parse(json, Version.Parse(ClientProduct.Version.Split('-')[0]));
    }

    // Only the canonical repository URLs may redirect to GitHub's HTTPS release CDN.
    private async Task<HttpResponseMessage> GetAsync(Uri uri, Asset? asset, CancellationToken token)
    {
        for (int hop = 0; hop <= 3; hop++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.UserAgent.ParseAdd(ClientProduct.Agent);
            request.Headers.Accept.ParseAdd(asset == null ? "application/vnd.github+json" : "application/octet-stream");
            var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.OK)
            {
                if (asset == null || response.Content.Headers.ContentLength is not long length || length == asset.Size)
                    return response;
                response.Dispose();
                throw Invalid();
            }
            using (response)
            {
                if (asset == null || response.StatusCode is not (HttpStatusCode.Redirect or HttpStatusCode.MovedPermanently
                    or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect or HttpStatusCode.SeeOther))
                    throw new ClientException("GitHub не вернул данные обновления. Повторите проверку позже.");
                var next = response.Headers.Location;
                if (next is not { IsAbsoluteUri: true, Scheme: "https", IsDefaultPort: true, UserInfo.Length: 0 } ||
                    next.IdnHost is not ("release-assets.githubusercontent.com" or "objects.githubusercontent.com"))
                    throw Invalid();
                uri = next;
            }
        }
        throw Invalid();
    }

    public async Task StageAsync(Release release, string cache, IProgress<long> progress,
        Func<string, CancellationToken, Task> install, CancellationToken cancel)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(TimeSpan.FromMinutes(20));
        var token = limit.Token;
        var setup = release.Installer;
        var sums = release.Checksums;
        using (var response = await GetAsync(new Uri(Url(release.Version, sums.Name)), sums, token).ConfigureAwait(false))
        {
            await response.Content.LoadIntoBufferAsync(sums.Size, token).ConfigureAwait(false);
            var data = await response.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false);
            if (data.Length != sums.Size || !Matches(SHA256.HashData(data), sums.Digest)) throw Invalid();
            var lines = System.Text.Encoding.UTF8.GetString(data).Split('\n', StringSplitOptions.TrimEntries);
            var matching = lines.Where(x => x.EndsWith("  " + setup.Name, StringComparison.Ordinal)).ToArray();
            if (matching.Length != 1 || !matching[0].Equals(setup.Digest + "  " + setup.Name,
                    StringComparison.OrdinalIgnoreCase)) throw Invalid();
        }

        string directory = Path.Combine(cache, Guid.NewGuid().ToString("N"));
        string path = Path.Combine(directory, setup.Name);
        Directory.CreateDirectory(directory);
        bool created = false;
        try
        {
            using (var response = await GetAsync(new Uri(Url(release.Version, setup.Name)), setup, token).ConfigureAwait(false))
            await using (var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false))
            await using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, true))
            {
                created = true;
                var buffer = new byte[81920];
                long total = 0;
                long last = 0;
                int read;
                while ((read = await stream.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
                {
                    if ((total += read) > setup.Size) throw Invalid();
                    await output.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
                    if (total - last >= 512 * 1024 || total == setup.Size) progress.Report(last = total);
                }
                if (total != setup.Size) throw Invalid();
            }
            // Verify the exact file on disk and keep it read-locked until Setup exits.
            await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
            if (!Matches(await SHA256.HashDataAsync(file, token).ConfigureAwait(false), setup.Digest)) throw Invalid();
            token.ThrowIfCancellationRequested();
            await install(path, token).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                if (created) File.Delete(path);
                Directory.Delete(directory, false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static bool Matches(byte[] hash, string expected) =>
        Convert.ToHexString(hash).Equals(expected, StringComparison.OrdinalIgnoreCase);
}
