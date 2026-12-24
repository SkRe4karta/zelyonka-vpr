using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Zelyonka.Core;

static partial class Checks
{
    private sealed class BytesReceived : IProgress<long>
    {
        public long Count { get; private set; }
        public void Report(long value) => Count = value;
    }

    private static void CheckReleases()
    {
        const string version = "2.10.0";
        const string name = "zelenoglasska-Setup-" + version + ".exe";
        const string root = "https://github.com/SkRe4karta/zelyonka-vpr/releases/download/v" + version + "/";
        byte[] exe = "placeholder, never executed"u8.ToArray();
        static string Hash(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        byte[] checksums = Encoding.ASCII.GetBytes($"{Hash(exe)}  {name}\r\n");
        static object Asset(string file, byte[] bytes) => new
        {
            name = file, size = bytes.Length, digest = "sha256:" + Hash(bytes), state = "uploaded",
            browser_download_url = root + file
        };
        string Metadata(bool draft = false, bool preview = false, byte[]? manifest = null) =>
            JsonSerializer.Serialize(new
            {
                tag_name = "v" + version, draft, prerelease = preview,
                assets = new[] { Asset(name, exe), Asset("SHA256SUMS.txt", manifest ?? checksums) }
            });
        var current = new Version(2, 9, 8);
        var release = ReleaseClient.Parse(Metadata(), current)!;

        Check("Updates compare numeric stable versions and never offer older, equal or prerelease builds", () =>
        {
            Expect(release.Version == new Version(version) && release.Size == exe.Length);
            Expect(ReleaseClient.Parse(Metadata(), new Version(2, 11, 0)) == null);
            Expect(ReleaseClient.Parse(Metadata(), new Version(version)) == null);
            Expect(ReleaseClient.Parse(Metadata(true), current) == null && ReleaseClient.Parse(Metadata(preview: true), current) == null);
            foreach (string tag in new[] { "v02.10.0", "v2.10.0-rc.2", "v3.0", "v2.10.0.5", "v../2.10.0" })
                Reject(() => ReleaseClient.Parse(Metadata().Replace("v" + version, tag), current));
        });

        Check("Update manifest requires exact GitHub repository, canonical names, uploaded state and SHA-256", () =>
        {
            foreach (string broken in new[] { "{}", "[]", "{", Metadata().Replace(root, "https://invalid.example/"),
                Metadata().Replace("sha256:", "md5:"), Metadata().Replace(".exe", ".bat"),
                Metadata().Replace("uploaded", "open"), Metadata().Replace("SHA256SUMS.txt", "checksums.txt") })
                Reject(() => ReleaseClient.Parse(broken, current));
        });

        void Simulate(bool success, byte[]? setup = null, byte[]? sums = null, string? redirect = null,
            byte[]? publishedSums = null, bool cancel = false, bool failSetup = false)
        {
            bool called = false;
            var progress = new BytesReceived();
            var folder = Directory.CreateTempSubdirectory("zelenoglasska-update-");
            using var stop = new CancellationTokenSource();
            using var handler = new OfflineHandler((request, n) =>
            {
                Expect(request.Headers.Authorization == null && !request.Headers.Contains("Cookie"));
                if (n == 1) Expect(request.RequestUri!.AbsoluteUri == root + "SHA256SUMS.txt");
                if (n == 2)
                {
                    Expect(request.RequestUri!.AbsoluteUri == root + name);
                    if (cancel) stop.Cancel();
                    if (redirect != null)
                        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Redirect)
                            { Headers = { Location = new Uri(redirect) } });
                }
                if (n == 3) Expect(request.RequestUri!.AbsoluteUri == redirect);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                    { Content = new ByteArrayContent(n == 1 ? sums ?? checksums : setup ?? exe) });
            });
            using var http = new HttpClient(handler);
            var service = new ReleaseClient(http);
            var target = ReleaseClient.Parse(Metadata(manifest: publishedSums), current)!;
            void Run() => service.StageAsync(target, folder.FullName, progress, (path, _) =>
            {
                called = true;
                Expect(File.ReadAllBytes(path).SequenceEqual(exe) && Path.GetFileName(path) == name);
                if (failSetup) throw new ClientException("Test failure");
                return Task.CompletedTask;
            }, stop.Token).GetAwaiter().GetResult();
            try
            {
                if (cancel)
                {
                    try { Run(); throw new InvalidOperationException("Cancellation was ignored"); }
                    catch (OperationCanceledException) { }
                }
                else if (success) Run();
                else Reject(Run);
                Expect(called == (success || failSetup));
                if (success) Expect(progress.Count == exe.Length);
                Expect(!folder.EnumerateFileSystemInfos().Any());
            }
            finally { folder.Delete(false); }
        }

        Check("Only verified setup bytes reach installation, including after an allowed GitHub CDN redirect", () =>
        {
            Simulate(true);
            Simulate(true, redirect: "https://release-assets.githubusercontent.com/package");
        });
        Check("Tampered or truncated setup, conflicting checksums and unsafe redirects never reach installation", () =>
        {
            Simulate(false, setup: exe[..^1]);
            Simulate(false, setup: new byte[exe.Length]);
            Simulate(false, setup: [.. exe, 1]);
            Simulate(false, sums: new byte[checksums.Length]);
            byte[] inconsistent = Encoding.ASCII.GetBytes($"{new string('a', 64)}  {name}\n");
            Simulate(false, sums: inconsistent, publishedSums: inconsistent);
            foreach (string url in new[] { "https://github.com.example.org/package", "http://objects.githubusercontent.com/file",
                     "https://objects.githubusercontent.com:8888/file", "https://evil@objects.githubusercontent.com/file" })
                Simulate(false, redirect: url);
        });
        Check("Update cancellation and failed installation clean up the temporary executable", () =>
        {
            Simulate(false, cancel: true);
            Simulate(false, failSetup: true);
        });
    }
}
