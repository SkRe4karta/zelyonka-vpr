using System.Net;
using System.Text.Json;
using Zelyonka.Core;

static partial class Checks
{
    static void CheckRefresh()
    {
        Check("Subscription history survives reload, stays bounded and contains no request or response text", () =>
        {
            var state = new ClientState();
            var sub = new Subscription { Url = "https://feed.example.org/SECRET", AutoUpdate = true, RefreshHours = 2 };
            Expect(RefreshHistory.Due(sub, DateTimeOffset.UtcNow));
            Subscriptions.Merge(state, sub, XrayImport.Parse(Vless + "\n" + Trojan));
            var first = sub.LastSuccess!.Value;
            Expect(sub.History[0].Added == 2 && !sub.History[0].Automatic);
            Expect(!RefreshHistory.Due(sub, first.AddMinutes(119)) && RefreshHistory.Due(sub, first.AddHours(2)));
            for (int i = 0; i < 20; i++)
                RefreshHistory.Failure(sub, true, new HttpRequestException("SECRET"));
            var log = JsonSerializer.Serialize(sub.History);
            Expect(!log.Contains("SECRET") && !log.Contains("example.org") && !log.Contains(Id));
            Expect(sub.History.Count == RefreshHistory.Limit && sub.LastSuccess == first);
            var copy = state.Copy(state);
            var restored = copy.Subscriptions.Single();
            Expect(restored.History.Count == RefreshHistory.Limit && restored.History[0].Status == RefreshStatus.Network);
            Subscriptions.Merge(copy, restored, XrayImport.Parse(Vless + "\nunknown://unsupported"), automatic: true);
            Expect(restored.History[0].Rejected == 1 && restored.History[0].Automatic && copy.Profiles.All(x => !x.Archived));
            Subscriptions.Merge(copy, restored, XrayImport.Parse(Vless), automatic: true);
            Expect(restored.History[0].Archived == 1 && copy.Profiles.Count(x => x.Archived) == 1);
        });
        Check("Refresh backoff and manual recovery for HTTP 401, 403, 410, 429 and 503", () =>
        {
            foreach (var (code, status, minutes) in new[]{
                (401,RefreshStatus.Denied,-1),(403,RefreshStatus.Denied,-1),(410,RefreshStatus.Gone,-1),
                (429,RefreshStatus.Limited,120),(503,RefreshStatus.Network,30)})
            {
                var state = new ClientState();
                var source = new Subscription { Url = "https://feed.example.org/EXAMPLE", AutoUpdate = true, RefreshHours = 2 };
                Subscriptions.Merge(state, source, XrayImport.Parse(Vless));
                var original = state.Pick(0)?.Id;
                source.LastSuccess = DateTimeOffset.UtcNow.AddDays(-1);
                using var handler = new OfflineHandler((_, _) => Task.FromResult(
                    new HttpResponseMessage((HttpStatusCode)code) { Content = new StringContent("PRIVATE CONTENT") }));
                using var http = new HttpClient(handler);
                try
                {
                    Subscriptions.DownloadAsync(source, http, default).GetAwaiter().GetResult();
                    throw new InvalidOperationException();
                }
                catch (ClientException ex) { RefreshHistory.Failure(source, true, ex); }
                var last = source.History[0];
                Expect(last.Status == status && state.Pick(0)?.Id == original && handler.Count == 1);
                Expect(!RefreshHistory.Due(source, last.Time.AddMinutes(29)));
                if (minutes < 0)
                    Expect(!RefreshHistory.Due(source, last.Time.AddYears(1)));
                else
                    Expect(RefreshHistory.Due(source, last.Time.AddMinutes(minutes)));
                Subscriptions.Merge(state, source, XrayImport.Parse(Vless));
                Expect(RefreshHistory.Due(source, source.LastSuccess!.Value.AddHours(2)) && source.History[0].Status == RefreshStatus.Success);
            }
        });
    }
}
