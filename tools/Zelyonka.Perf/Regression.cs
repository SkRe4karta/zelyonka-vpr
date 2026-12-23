using System.Reflection;
using System.Text;
using System.Text.Json;
using static Zelyonka.Perf.Program;

namespace Zelyonka.Perf;

// These checks deliberately use only synthetic, in-memory content. Run after
// measurements so neither the cold render nor the allocation samples are primed.
internal static class Regression
{
    internal static string[] Check(System.Windows.Window window)
    {
        ValidateClones();
        CheckSelection();
        CheckTitles();
        ValidateDownloads();
        CheckProbes(window);
        return ["independent drafts", "profile order", "Unicode names", "bounded downloads", "ICMP grouping", "probe expiration"];
    }

    private static void CheckProbes(System.Windows.Window window)
    {
        var type = window.GetType();
        var group = type.GetMethod("ProbeGroups", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<IReadOnlyList<Profile>, bool, IEnumerable<int[]>>>();
        Profile[] targets =
        [
            new() { Host = "EXAMPLE.org", Port = 443 },
            new() { Host = "example.net", Port = 443 },
            new() { Host = "example.org", Port = 8443 }
        ];
        var icmp = group(targets, true).ToArray();
        Require(icmp.Length == 2 && icmp[0].SequenceEqual([0, 2]) && icmp[1].SequenceEqual([1]), "one ping per host");
        var https = group(targets, false).ToArray();
        Require(https.Length == 3 && https.Select(x => x.Single()).SequenceEqual([0, 1, 2]), "one HTTPS per profile");

        var sweep = Method<Action<long>>(window, "RemoveExpiredProbes");
        var samples = (System.Collections.IDictionary)type.GetField("measurements", Instance)!.GetValue(window)!;
        var result = Construct(type.GetNestedType("ProbeResult", BindingFlags.NonPublic)!, "OK", "Fixture", true, false);
        var value = samples.GetType().GetGenericArguments()[1];
        for (int i = 0; i < 128; ++i)
            samples[(Guid.NewGuid(), true)] = Construct(value, 0, 0L, result);
        samples[(targets[0].Id, false)] = Construct(value, 0, 299_999L, result);
        sweep(300_000);
        Require(samples.Count == 1 && samples.Contains((targets[0].Id, false)), "evict old samples only");
        samples.Clear();
    }

    private static void ValidateClones()
    {
        // Catch a future mutable field being introduced without an independent copy.
        var properties = typeof(Profile).GetProperties().Where(p => p.CanWrite &&
            !p.PropertyType.IsValueType && p.PropertyType != typeof(string)).ToList();
        var profile = new Profile
        {
            Engine = Engine.OlcRtc, Name = "Example",
            Rtc = new RtcOptions { Room = "First" },
            PendingMeeting = new MeetingChange(new RtcOptions { Room = "Next" }, "Example", ""),
            CustomRules = new RoutingPolicy { Items = [new RouteRule { Value = "example.org" }] }
        };
        var source = new ClientState { Profiles = [profile], Users = [new AccessUser()], Subscriptions = [new Subscription()] };
        string original = JsonSerializer.Serialize(source);
        var edit = source.Copy(source);
        Require(JsonSerializer.Serialize(edit) == original, "clone fidelity");
        foreach (var copy in new[] { edit.Profiles.Single(), source.Copy(profile) })
        {
            Require(copy != profile && properties.All(p => p.GetValue(profile) != null &&
                !ReferenceEquals(p.GetValue(profile), p.GetValue(copy))), "mutable property cloned");
            copy.Name = "Edited";
            copy.Rtc!.Room = "Second";
            copy.PendingMeeting!.Settings.Room = "Later";
            copy.CustomRules!.Items[0].Value = "example.net";
        }
        edit.Selected[1] = Guid.NewGuid();
        edit.Users[0].Name = "Changed";
        edit.Subscriptions[0].History.Clear();
        edit.Profiles.Clear();
        Require(JsonSerializer.Serialize(source) == original, "draft cannot mutate live state");
        var plain = XrayImport.Parse("trojan://synthetic@example.org:443?security=tls#Test").Profiles.Single();
        var clone = source.Copy(plain);
        Require(plain != clone && JsonSerializer.Serialize(plain) == JsonSerializer.Serialize(clone), "plain copy");
        clone.Alias = "Edited";
        Require(plain.Alias == "", "plain draft independence");
    }

    private static void CheckSelection()
    {
        var state = new ClientState();
        // Cover every combination of managed, favorite and archived for three
        // profiles. Stable first-in-list order breaks ties.
        for (int mask = 0; mask < 512; ++mask)
        {
            state.Profiles.Clear();
            for (int i = 0; i < 3; ++i)
            {
                int bits = mask >> (3 * i);
                state.Profiles.Add(new Profile
                {
                    Engine = Engine.WireGuard, Managed = (bits & 1) != 0,
                    Favorite = (bits & 2) != 0, Archived = (bits & 4) != 0
                });
            }
            state.Selected.Clear();
            var active = state.Profiles.Where(p => !p.Archived);
            var expected = active.OrderByDescending(p => p.Managed).ThenByDescending(p => p.Favorite).FirstOrDefault();
            Require(state.Pick(1) == expected && state.Pick(0) == null, "selection");
            state.Selected[1] = state.Profiles[2].Id;
            Require(state.Pick(1) == (state.Profiles[2].Archived ? expected : state.Profiles[2]), "manual selection");
        }
    }

    private static void CheckTitles()
    {
        foreach (var name in new[] { "ё😀 ч", "\u202eabcd\n\u200b\t", new string('я', 99) + "✅😀", " 😀 ", "https://example.org" })
        {
            string body = JsonSerializer.Serialize(new
            {
                remarks = name, protocol = "trojan",
                settings = new { address = "example.org", port = 443, password = "synthetic" },
                streamSettings = new { security = "tls" }
            });
            string expected = string.Concat(name.EnumerateRunes().Where(r => !Rune.IsControl(r) &&
                Rune.GetUnicodeCategory(r) != System.Globalization.UnicodeCategory.Format).Take(100).Select(r => r.ToString())).Trim();
            if (string.IsNullOrWhiteSpace(expected) || expected.Contains("://")) expected = "TROJAN";
            Require(XrayImport.Parse(body).Profiles.Single().Name == expected, "title sanitation");
        }
    }

    private sealed class NonSeekable(byte[] bytes, Action? afterFirst = null) : MemoryStream(bytes, false)
    {
        public override bool CanSeek => false;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int got = Read(buffer.Span[..Math.Min(buffer.Length, 973)]);
            afterFirst?.Invoke();
            return ValueTask.FromResult(got);
        }
    }

    private sealed class Feed(Queue<HttpContent> payloads) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Require(request.Headers.UserAgent.ToString() == "Fixture/1.0", "no accumulated headers");
            return Task.FromResult(new HttpResponseMessage { Content = payloads.Dequeue() });
        }
    }

    private static void ValidateDownloads()
    {
        var download = typeof(Subscriptions).GetMethod("DownloadAsync", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<Subscription, HttpClient, CancellationToken, Task<ImportResult>>>();
        var requests = new Queue<HttpContent>();
        var sub = new Subscription { Url = "https://example.org/sub", UserAgent = "Fixture/1.0" };
        using var http = new HttpClient(new Feed(requests));
        const string line = "trojan://synthetic@example.org:443?security=tls#Test";
        byte[] Bytes(int n) => Encoding.UTF8.GetBytes(line.PadRight(n));
        async Task<ImportResult> Fetch(HttpContent content, CancellationToken ct = default)
        {
            requests.Enqueue(content);
            return await download(sub, http, ct);
        }
        foreach (int length in new[] { 4095, 4096, 4097, 65536, XrayImport.Limit })
        {
            var payload = Bytes(length);
            foreach (var data in new HttpContent[] {new ByteArrayContent(payload), new StreamContent(new NonSeekable(payload))})
                Require(Fetch(data).GetAwaiter().GetResult().Profiles.Count == 1, "boundary payload");
        }
        foreach (var bad in new HttpContent[]
        {
            new ByteArrayContent(Bytes(XrayImport.Limit + 1)),
            new StreamContent(new NonSeekable(Bytes(XrayImport.Limit + 1))),
            new ByteArrayContent([0xff, 0x80])
        })
        {
            try { Fetch(bad).GetAwaiter().GetResult(); throw new InvalidDataException("rejected payload"); }
            catch (ClientException) { }
        }
        using var stop = new CancellationTokenSource();
        var interrupted = new StreamContent(new NonSeekable(Bytes(4096), stop.Cancel));
        try { Fetch(interrupted, stop.Token).GetAwaiter().GetResult(); throw new InvalidDataException("cancellation"); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        Require(requests.Count == 0, "no retries after cancellation");
    }
}
