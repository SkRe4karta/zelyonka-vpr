using System.Net;

namespace Zelyonka.Windows;

// Explicit diagnostics only. A bridge check must never fall back to a
// direct request or use the system proxy. Keep the response out of logs.
internal static class ExitCheck
{
    internal static async Task<IPAddress> ReadAsync(LocalBridge? bridge, CancellationToken ct, bool extended = false)
    {
        using var sockets = new SocketsHttpHandler
        {
            UseCookies = false, AllowAutoRedirect = false,
            UseProxy = bridge != null,
            Proxy = bridge == null ? null : new WebProxy($"socks5://127.0.0.1:{bridge.Port}")
            {
                Credentials = new NetworkCredential(bridge.User, bridge.Password)
            },
            ConnectTimeout = TimeSpan.FromSeconds(extended ? 96 : bridge == null ? 9 : 18)
        };
        using var http = new HttpClient(sockets)
        {
            Timeout = TimeSpan.FromSeconds(extended ? 103 : bridge == null ? 13 : 25),
            MaxResponseContentBufferSize = 8192
        };
        return Parse(await http.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct));
    }

    internal static IPAddress Parse(string response)
    {
        var matches = response.Split('\n', StringSplitOptions.TrimEntries)
            .Where(s => s.StartsWith("ip=", StringComparison.Ordinal)).ToArray();
        if (matches.Length != 1 || !IPAddress.TryParse(matches[0][3..], out var address) ||
            address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || !Networks.IsPublic(address))
            throw new InvalidDataException();
        return address;
    }
}
