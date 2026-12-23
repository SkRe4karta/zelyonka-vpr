using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Zelyonka.Core;

public static class Telemost
{
    public const string Callback = "http://127.0.0.1:39147/oauth/";
    public const string Scope = "telemost-api:conferences.create";
    public const string Endpoint = "https://cloud-api.yandex.net/v1/telemost-api/conferences";
    public static string ReadMeeting(string body)
    {
        using var root = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 20, AllowDuplicateProperties = false });
        if (root.RootElement.ValueKind != JsonValueKind.Object || !root.RootElement.TryGetProperty("join_url", out var url) ||
            url.ValueKind != JsonValueKind.String || url.GetString() is not string link ||
            !link.StartsWith("https://telemost.yandex.ru/j/", StringComparison.OrdinalIgnoreCase))
            throw new ClientException("Сервис не вернул ссылку для участников.");
        return RtcConfig.NormalizeRoom(ServiceKind.Telemost, link);
    }

    private static string Encode(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    public static async Task<string> CreateAsync(string clientId, Action<Uri> launchBrowser, CancellationToken cancel)
    {
        var id = Validate.Text(clientId, "Client ID Яндекса", 80);
        if (id.Length < 12 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-'))
            throw new ClientException("Проверьте Client ID приложения Яндекс OAuth.");
        string state = Encode(RandomNumberGenerator.GetBytes(32));
        string verifier = Encode(RandomNumberGenerator.GetBytes(48));
        string challenge = Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromMinutes(4));
        var token = timeout.Token;
        string? code;
        using (var listener = new TcpListener(IPAddress.Loopback, new Uri(Callback).Port))
        {
            listener.ExclusiveAddressUse = true;
            try
            {
                listener.Start(4);
            }
            catch (SocketException) { throw new ClientException("Локальный порт 39147 занят. Вставьте готовую встречу или повторите позже."); }
            launchBrowser(AuthorizationUri(id, state, challenge));
            while (true)
            {
                token.ThrowIfCancellationRequested();
                using var socket = await listener.AcceptTcpClientAsync(token);
                using var requestTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                requestTimeout.CancelAfter(TimeSpan.FromSeconds(4));
                try
                {
                    using var stream = socket.GetStream();
                    var bytes = new byte[8192];
                    int n = 0;
                    while (n < bytes.Length && bytes.AsSpan(0, n).IndexOf("\r\n\r\n"u8) < 0)
                    {
                        var got = await stream.ReadAsync(bytes.AsMemory(n), requestTimeout.Token);
                        if (got == 0)
                            break;
                        n += got;
                    }
                    code = ReadCode(Encoding.ASCII.GetString(bytes, 0, n), state);
                    await stream.WriteAsync(BrowserReply(code), requestTimeout.Token);
                    if (code != null)
                        break;
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
                catch (IOException) { }
            }
        }
        if (code.Length == 0)
            throw new ClientException("Авторизация отменена. Можно вставить встречу вручную.");
        using var http = new HttpClient(new SocketsHttpHandler { UseCookies = false, AllowAutoRedirect = false, UseProxy = false })
        {
            Timeout = TimeSpan.FromSeconds(25),
            MaxResponseContentBufferSize = 65536
        };
        return await ExchangeAsync(http, id, verifier, code, token);
    }

    internal static byte[] BrowserReply(string? code)
    {
        string reply = code == null ? "400 Bad Request" : "200 OK";
        string msg = code switch
        {
            null => "Не удалось подтвердить ответ. Вернитесь в zelenoglasska.",
            "" => "Вход отменён. В zelenoglasska можно вставить готовую ссылку на встречу.",
            _ => "Ответ Яндекс ID получен. Вернитесь в zelenoglasska, чтобы проверить создание встречи. Эту вкладку можно закрыть."
        };
        int length = Encoding.UTF8.GetByteCount(msg);
        return Encoding.UTF8.GetBytes($"HTTP/1.1 {reply}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'\r\nContent-Length: {length}\r\n\r\n{msg}");
    }

    internal static Uri AuthorizationUri(string id, string state, string challenge) =>
        new("https://oauth.yandex.ru/authorize?response_type=code&client_id=" + Uri.EscapeDataString(id) +
            "&scope=" + Uri.EscapeDataString(Scope) + "&redirect_uri=" + Uri.EscapeDataString(Callback) +
            "&state=" + Uri.EscapeDataString(state) + "&code_challenge=" + Uri.EscapeDataString(challenge) + "&code_challenge_method=S256");

    internal static async Task<string> ExchangeAsync(HttpClient http, string id, string verifier, string code, CancellationToken token)
    {
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["client_id"] = id,
            ["code_verifier"] = verifier
        });
        using var response = await http.PostAsync("https://oauth.yandex.ru/token", form, token);
        if (!response.IsSuccessStatusCode)
            throw new ClientException("Яндекс ID не принял код. Проверьте Client ID и адрес возврата.");
        using var payload = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token), new JsonDocumentOptions { MaxDepth = 20, AllowDuplicateProperties = false });
        if (payload.RootElement.ValueKind != JsonValueKind.Object || !payload.RootElement.TryGetProperty("access_token", out var value) ||
            value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 and <= 4096 } key || key.Any(char.IsControl))
            throw new ClientException("Яндекс ID не выдал временный доступ.");
        using var post = new HttpRequestMessage(HttpMethod.Post, Endpoint);
        post.Headers.Authorization = new AuthenticationHeaderValue("OAuth", key);
        post.Content = JsonContent.Create(new
        {
            waiting_room_level = "PUBLIC",
            is_auto_cloud_recording_enabled = false,
            is_auto_summarization_enabled = false
        });
        using var meeting = await http.SendAsync(post, token);
        if (!meeting.IsSuccessStatusCode)
            throw new ClientException(meeting.StatusCode switch
            {
                HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized => "Нет доступа к созданию встреч. Проверьте тариф, аккаунт и права приложения.",
                HttpStatusCode.TooManyRequests => "Телемост временно ограничил запросы. Попробуйте позже.",
                _ => $"Не удалось создать встречу. Телемост вернул HTTP {(int)meeting.StatusCode}."
            });
        return ReadMeeting(await meeting.Content.ReadAsStringAsync(token));
    }

    public static string? ReadCode(string request, string state)
    {
        int end = request.IndexOf("\r\n\r\n", StringComparison.Ordinal);
        if (request.Length > 8192 || end < 0 || state.Length == 0)
            return null;
        var lines = request[..end].Split("\r\n");
        var first = lines[0].Split(' ');
        var hosts = lines.Skip(1).Where(l => l.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (first.Length != 3 || first[0] != "GET" || first[2] is not ("HTTP/1.1" or "HTTP/1.0") ||
            !first[1].StartsWith("/oauth/?", StringComparison.Ordinal) || hosts.Length != 1 ||
            hosts[0][5..].Trim() != "127.0.0.1:39147")
            return null;
        var parameters = new Dictionary<string, string>();
        foreach (string part in first[1][8..].Split('&'))
        {
            var pair = part.Split('=', 2);
            if (pair.Length != 2 || !parameters.TryAdd(pair[0], pair[1]))
                return null;
        }
        if (!parameters.TryGetValue("state", out var supplied) ||
            !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(supplied), Encoding.ASCII.GetBytes(state)))
            return null;
        if (parameters.ContainsKey("error"))
            return parameters.ContainsKey("code") ? null : "";
        return parameters.TryGetValue("code", out var code) && code.Length is >= 4 and <= 64 &&
               code.All(char.IsAsciiLetterOrDigit) ? code : null;
    }
}
