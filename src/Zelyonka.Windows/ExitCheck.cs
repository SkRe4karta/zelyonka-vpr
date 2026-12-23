using System.Net;
using System.Net.Sockets;

namespace Zelyonka.Windows;

// Application probes without a bridge must be bound to the active TUN.
// Never fall back to the system proxy or record a trace response in logs.
internal static class ExitCheck
{
    internal static bool NeedsProbe(Profile p) =>
        p is { Engine: Engine.OlcRtc, Rtc.Service: ServiceKind.Telemost };

    internal static bool NeedsTunnelProbe(Profile p, RoutingPolicy rules) =>
        p.TelemostVp8 && p.Access == AccessMode.Adapter && rules.OnFailure != FailPolicy.Off &&
        rules.Mode == TrafficMode.All && !rules.HasLists && !rules.Items.Any(rule => rule.Enabled);

    internal static async Task RequireTunnelAsync(IPAddress local, IPAddress expected, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var sockets = new SocketsHttpHandler
        {
            UseCookies = false, AllowAutoRedirect = false, UseProxy = false,
            ConnectCallback = async (ctx, token) =>
            {
                if (ctx.DnsEndPoint is not { Host: "1.1.1.1", Port: 443 })
                    throw new InvalidDataException();
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    socket.Bind(new IPEndPoint(local, 0));
                    await socket.ConnectAsync(IPAddress.Parse("1.1.1.1"), 443, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch { socket.Dispose(); throw; }
            }
        };
        using var http = new HttpClient(sockets) { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 8192 };
        try
        {
            var observed = Parse(await http.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct));
            if (!observed.Equals(expected))
                throw new ClientException("Внешний IP адаптера отличается от проверенного адреса Телемоста.");
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
        {
            ct.ThrowIfCancellationRequested();
            throw new ClientException("Телемост ответил, но HTTPS через адаптер не работает. Проверьте нагрузку и подключитесь снова.");
        }
    }

    internal static async Task<IPAddress> RequireMeetingAsync(LocalBridge bridge, CancellationToken ct, bool allowRetry = false)
    {
        ArgumentNullException.ThrowIfNull(bridge);
        ct.ThrowIfCancellationRequested();
        try { return await ReadAsync(bridge, ct); }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
        {
            ct.ThrowIfCancellationRequested();
            bool retry = allowRetry && e is OperationCanceledException or IOException or
                HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError or HttpRequestError.ResponseEnded };
            throw new ClientException("Встреча открыта, но проверка HTTPS через Телемост не прошла. Проверьте канал встречи и доступ VPS к 1.1.1.1.", retry);
        }
    }

    internal static async ValueTask<Stream> OpenBridge(DnsEndPoint endpoint, int expectedPort, LabSignals? metrics, CancellationToken ct)
    {
        if (endpoint.Host != "127.0.0.1" || endpoint.Port != expectedPort)
            throw new InvalidDataException();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, expectedPort, ct);
            return metrics == null ? new NetworkStream(client, ownsSocket: true) : metrics.Measure(client);
        }
        catch { client.Dispose(); throw; }
    }

    private static HttpClient ProbeClient(LocalBridge? bridge, bool extended, LabSignals? metrics)
    {
        var sockets = new SocketsHttpHandler
        {
            UseCookies = false, AllowAutoRedirect = false,
            UseProxy = bridge != null,
            Proxy = bridge == null ? null : new WebProxy($"socks5://127.0.0.1:{bridge.Port}")
            {
                Credentials = new NetworkCredential(bridge.User, bridge.Password)
            },
            ConnectTimeout = TimeSpan.FromSeconds(extended ? 96 : bridge == null ? 9 : 18)
        };
        if (bridge != null)
            sockets.ConnectCallback = (ctx, token) => OpenBridge(ctx.DnsEndPoint, bridge.Port, metrics, token);
        return new HttpClient(sockets)
        {
            Timeout = TimeSpan.FromSeconds(extended ? 103 : bridge == null ? 13 : 25),
            MaxResponseContentBufferSize = 8192
        };
    }

    internal static async Task<IPAddress> ReadAsync(LocalBridge? bridge, CancellationToken ct, bool extended = false,
        LabSignals? metrics = null)
    {
        using var http = ProbeClient(bridge, extended, metrics);
        return Parse(await http.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct));
    }

    // Independent olcbox probe. Only explicit diagnostics may use this
    // second site. A 204 cannot attest to the public IP of the exit.
    internal static async Task<bool> NoContentAsync(LocalBridge bridge, CancellationToken ct, LabSignals? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(bridge);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (metrics == null) timeout.CancelAfter(TimeSpan.FromSeconds(8));
        using var http = ProbeClient(bridge, metrics != null, metrics);
        using var reply = await http.GetAsync("https://www.google.com/generate_204", HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        return reply.StatusCode == HttpStatusCode.NoContent;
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
