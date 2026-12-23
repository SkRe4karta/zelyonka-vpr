using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using Zelyonka.Core;

static partial class Checks
{
    // This handler has no transport. Every response is constructed in memory.
    private sealed class OfflineHandler(Func<HttpRequestMessage, int, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        public int Count
        {
            get; private set;
        }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            return respond(request, ++Count);
        }
    }

    static void CheckHttp()
    {
        static Subscription Source() => new()
        {
            Url = "https://feed.example.org/synthetic",
            Name = "Feed",
            RefreshHours = 11
        };
        static HttpResponseMessage Reply(string body, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status)
            {
                Content = new StringContent(body)
            };
        static HttpResponseMessage Redirect(string target)
        {
            var response = Reply("", HttpStatusCode.Found);
            response.Headers.Location = new Uri(target, UriKind.RelativeOrAbsolute);
            return response;
        }
        Check("Subscription HTTP redirects remain on the same origin and interval stays user-controlled", () =>
        {
            var source = Source();
            using var handler = new OfflineHandler((request, index) =>
            {
                Expect(request.Method == HttpMethod.Get && request.Headers.UserAgent.ToString() == source.UserAgent);
                if (index == 1)
                    return Task.FromResult(Redirect("/nodes"));
                Expect(request.RequestUri!.AbsolutePath == "/nodes");
                var reply = Reply(Base64(Trojan + "\n" + Vless));
                reply.Headers.Add("subscription-userinfo", "upload=120; download=45; total=500; expire=1881234567");
                reply.Headers.Add("profile-update-interval", "2");
                return Task.FromResult(reply);
            });
            using var http = new HttpClient(handler);
            var parsed = Subscriptions.DownloadAsync(source, http, default).GetAwaiter().GetResult();
            Expect(parsed.Profiles.Count == 2 && source.RefreshHours == 11 && source.SuggestedRefreshHours == 2 && handler.Count == 2);
            Expect(source.UsedBytes == 165 && source.TotalBytes == 500 && source.Expires?.ToUnixTimeSeconds() == 1881234567);
        });
        Check("Forbidden sources and redirect loops cannot replace a working subscription", () =>
        {
            var state = new ClientState();
            var source = Source();
            Subscriptions.Merge(state, source, XrayImport.Parse(Vless));
            var previous = state.Pick(0)?.Id;
            foreach (var next in new[]{"https://other.example.org/path","https://feed.example.org:8080/nodes","http://feed.example.org/path",
                "//127.0.0.1/nodes","https://[::1]/","/new"})
            {
                using var handler = new OfflineHandler((_, _) => Task.FromResult(Redirect(next)));
                using var client = new HttpClient(handler);
                Reject(() => Subscriptions.DownloadAsync(source, client, default).GetAwaiter().GetResult());
                Expect(handler.Count == (next == "/new" ? 4 : 1));
                Expect(state.Pick(0)?.Id == previous);
            }
            foreach (var code in new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.Gone, HttpStatusCode.TooManyRequests })
            {
                using var client = new HttpClient(new OfflineHandler((_, _) => Task.FromResult(Reply("secret body", code))));
                try
                {
                    Subscriptions.DownloadAsync(source, client, default).GetAwaiter().GetResult();
                    throw new InvalidOperationException();
                }
                catch (ClientException ex) { Expect(!ex.Message.Contains("secret") && !ex.Message.Contains(source.Url)); }
            }
        });
        Check("Invalid UTF-8, oversized and HTML responses are rejected", () =>
        {
            foreach (var data in new[] { new byte[] { 0xC0, 0xC1 }, new byte[XrayImport.Limit + 1], Encoding.UTF8.GetBytes("<html>sign in</html>") })
            {
                using var client = new HttpClient(new OfflineHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(data) })));
                Reject(() => Subscriptions.DownloadAsync(Source(), client, default).GetAwaiter().GetResult());
            }
        });
        Check("Telemost authorization, temporary token exchange and join URL are isolated", () =>
        {
            var uri = Telemost.AuthorizationUri("clientid", "bound", "challenge");
            Expect(uri.Host == "oauth.yandex.ru" && uri.Query.Contains("code_challenge_method=S256") &&
                uri.Query.Contains("scope=" + Uri.EscapeDataString(Telemost.Scope)) && !uri.Query.Contains("secret"));
            using var handler = new OfflineHandler(async (message, n) =>
            {
                Expect(message.Method == HttpMethod.Post);
                var body = await message.Content!.ReadAsStringAsync();
                if (n == 1)
                {
                    Expect(message.RequestUri!.AbsoluteUri == "https://oauth.yandex.ru/token");
                    Expect(message.Headers.Authorization == null && body.Contains("code_verifier=temporary") && !body.Contains("client_secret"));
                    return Reply("""{"access_token":"fake-token"}""");
                }
                Expect(n == 2 && message.RequestUri!.AbsoluteUri == Telemost.Endpoint);
                Expect(message.Headers.Authorization?.Scheme == "OAuth" && message.Headers.Authorization.Parameter == "fake-token");
                var json = JsonNode.Parse(body)!;
                Expect(json["waiting_room_level"]!.ToString() == "PUBLIC");
                Expect(!json["is_auto_cloud_recording_enabled"]!.GetValue<bool>() && !json["is_auto_summarization_enabled"]!.GetValue<bool>());
                Expect(!body.Contains("fake-token") && !body.Contains("temporary") && !body.Contains("live_stream"));
                return Reply("""{"join_url":"https://telemost.yandex.ru/j/12345678901234","live_stream":{"watch_url":"https://telemost.yandex.ru/live/example"}}""");
            });
            using var http = new HttpClient(handler);
            var join = Telemost.ExchangeAsync(http, "clientid", "temporary", "test-code", default).GetAwaiter().GetResult();
            Expect(join == "12345678901234" && handler.Count == 2);
        });
        Check("Telemost denial or redirect stops without retrying conference creation", () =>
        {
            foreach (int failedAt in new[] { 1, 2 })
            {
                using var handler = new OfflineHandler((_, n) => Task.FromResult(n == failedAt
                    ? failedAt == 1 ? Redirect("https://other.example.org/") : Reply("no", HttpStatusCode.Forbidden)
                    : Reply("""{"access_token":"fake"}""")));
                using var http = new HttpClient(handler);
                Reject(() => Telemost.ExchangeAsync(http, "test", "temp", "demo", default).GetAwaiter().GetResult());
                Expect(handler.Count == failedAt);
            }
        });
        Check("OAuth browser response uses correct UTF8 length, no-store and no authorization code", () =>
        {
            foreach (var code in new string?[] { null, "", "SYNTHETIC_ABC" })
            {
                var raw = Encoding.UTF8.GetString(Telemost.BrowserReply(code));
                var parts = raw.Split("\r\n\r\n");
                Expect(parts.Length == 2 && raw.Contains("Cache-Control: no-store") &&
                    parts[0].Contains("Content-Length: " + Encoding.UTF8.GetByteCount(parts[1])));
                Expect(!raw.Contains("SYNTHETIC_ABC") && parts[1].Contains(ClientProduct.Title));
            }
        });
        Check("OAuth callback rejects duplicate hosts, body headers and ambiguous results", () =>
        {
            const string line = "GET /oauth/?code=12345&state=state HTTP/1.1\r\n";
            const string host = "Host: 127.0.0.1:39147\r\n";
            Expect(Telemost.ReadCode(line + host + host + "\r\n", "state") == null);
            Expect(Telemost.ReadCode(line + "\r\n" + host, "state") == null);
            Expect(Telemost.ReadCode(line.Replace("code=", "error=denied&code=") + host + "\r\n", "state") == null);
            Expect(Telemost.ReadCode(line.Replace("code=12345", "error=denied") + host + "\r\n", "state") == "");
        });
    }
}
