using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;

namespace Zelyonka.Windows;

// Explicit --loopback-check only. Never opens a real profile, changes WinINET,
// or starts a tunnel. Even the test's direct outbound is pinned to our own socket.
internal static class LoopbackCheck
{
    private sealed class TestProxy(Uri url, NetworkCredential? credentials) : IWebProxy
    {
        public ICredentials? Credentials { get; set; } = credentials;
        public Uri GetProxy(Uri destination) => url;
        public bool IsBypassed(Uri host) => false;
    }

    private static async Task Serve(TcpListener target, string marker, CancellationToken cancel)
    {
        using var remote = await target.AcceptTcpClientAsync(cancel);
        using var stream = remote.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, false, 4096, true);
        string? first = await reader.ReadLineAsync(cancel);
        if (first == null || !first.StartsWith("GET /" + marker + " ", StringComparison.Ordinal))
            throw new InvalidOperationException("Unexpected HTTP request at test origin.");
        for (int i = 0; i < 64; i++)
        {
            var line = await reader.ReadLineAsync(cancel);
            if (line == null)
                throw new EndOfStreamException();
            if (line.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Proxy credential reached the test origin.");
            if (line.Length != 0)
                continue;
            string response = "HTTP/1.1 200 OK\r\nContent-Length: " + marker.Length + "\r\nConnection: close\r\n\r\n" + marker;
            await stream.WriteAsync(Encoding.ASCII.GetBytes(response), cancel);
            return;
        }
        throw new InvalidOperationException("Test origin header limit.");
    }

    internal static async Task Run(string directory)
    {
        var kit = new CoreKit(Path.Combine(AppContext.BaseDirectory, "cores"));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.ExclusiveAddressUse = true;
        target.Start(4);
        int targetPort = ((IPEndPoint)target.LocalEndpoint).Port;
        using var rejected = new TcpListener(IPAddress.Loopback, 0);
        rejected.ExclusiveAddressUse = true;
        rejected.Start(1);
        int deniedPort = ((IPEndPoint)rejected.LocalEndpoint).Port;
        var local = TransportHost.NewBridge(targetPort);
        var settings = new Preferences
        {
            LocalPort = local.Port,
            ProxyUser = local.User,
            ProxyPassword = local.Password,
            ProxyUdp = false,
            ProxyAuthentication = true
        };
        var policy = new RoutingPolicy
        {
            Mode = TrafficMode.Except,
            Items = [
            new RouteRule{Kind=RuleKind.Network,Value="127.0.0.1/32",PortRange=deniedPort.ToString(),Transport="tcp",Action=PathChoice.Block},
            new RouteRule{Kind=RuleKind.Application,Value=Environment.ProcessPath!,Transport="tcp",Action=PathChoice.Direct},
            new RouteRule{Kind=RuleKind.Network,Value="127.0.0.0/8",Action=PathChoice.Block}
        ]
        };
        var profile = XrayImport.Parse("trojan://synthetic@demo.invalid:443?security=tls").Profiles.Single();
        profile.Access = AccessMode.LocalProxy;
        var root = JsonNode.Parse(XrayConfig.Build(profile, settings, policy))!.AsObject();
        root.Remove("dns");
        root["outbounds"] = JsonNode.Parse("""
            [{"tag":"vpn","protocol":"blackhole"},{"tag":"block","protocol":"blackhole"},
             {"tag":"direct","protocol":"freedom","settings":{}}]
            """);
        root["outbounds"]![2]!["settings"]!["redirect"] = "127.0.0.1:" + targetPort;
        var inbound = root["inbounds"]!.AsArray().Single()!;
        string config = root.ToJsonString();
        if (inbound["listen"]!.ToString() != "127.0.0.1" || inbound["protocol"]!.ToString() != "socks" ||
            inbound["settings"]!["auth"]!.ToString() != "password" || config.Contains("demo.invalid"))
            throw new InvalidOperationException("Local isolation precondition.");
        await kit.ValidateAsync(Engine.Xray, config, timeout.Token);
        var passed = new List<string>();
        await using (var host = new TransportHost(kit))
        {
            await host.StartXray(profile, config, local.Port, timeout.Token);
            passed.Add("PASS local proxy launch, verified process and loopback listener");
            async Task Request(string scheme, bool login)
            {
                string marker = Guid.NewGuid().ToString("N");
                var auth = login ? new NetworkCredential(local.User, local.Password) : null;
                var proxy = new TestProxy(new Uri(scheme + "://127.0.0.1:" + local.Port), auth);
                using var handler = new SocketsHttpHandler { UseProxy = true, Proxy = proxy, AllowAutoRedirect = false, UseCookies = false };
                using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
                var origin = login ? Serve(target, marker, timeout.Token) : null;
                try
                {
                    using var response = await client.GetAsync($"http://127.0.0.1:{targetPort}/{marker}", timeout.Token);
                    if (login)
                    {
                        if (!response.IsSuccessStatusCode || await response.Content.ReadAsStringAsync(timeout.Token) != marker)
                            throw new InvalidOperationException("Local proxy did not deliver the expected data.");
                        await origin!;
                        passed.Add("PASS " + scheme + " authenticated local request, clean origin headers");
                    }
                    else
                    {
                        if (response.StatusCode != HttpStatusCode.ProxyAuthenticationRequired || target.Pending())
                            throw new InvalidOperationException("Missing local proxy challenge.");
                        passed.Add("PASS anonymous HTTP receives 407");
                    }
                }
                catch
                {
                    if (origin?.IsFaulted == true)
                        await origin;
                    timeout.Cancel();
                    throw;
                }
            }
            await Request("http", false);
            await Request("http", true);
            await Request("socks5", true);
            passed.Add("PASS Windows process path selects the direct route before a subnet block");
            var proxy = new TestProxy(new Uri("http://127.0.0.1:" + local.Port), new NetworkCredential(local.User, local.Password));
            using var client = new HttpClient(new SocketsHttpHandler { UseProxy = true, Proxy = proxy, AllowAutoRedirect = false, UseCookies = false });
            client.Timeout = TimeSpan.FromSeconds(6);
            try
            {
                using var response = await client.GetAsync($"http://127.0.0.1:{deniedPort}/blocked", timeout.Token);
                if (response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.ProxyAuthenticationRequired)
                    throw new InvalidOperationException("Priority route did not block the target.");
            }
            catch (HttpRequestException) when (!host.Exited) { }
            if (host.Exited || target.Pending() || rejected.Pending())
                throw new InvalidOperationException("Blocked request reached a socket.");
            passed.Add("PASS higher priority TCP port block wins over application and subnet");
        }
        // A closed connection can still be in TIME_WAIT. Check the actual
        // listener table instead of trying to bind over an old connection.
        if (ListenerOwner.IsReady(local.Port, Environment.ProcessId))
            throw new InvalidOperationException("The listener remained active after shutdown.");
        passed.Add("PASS child stopped and local port released");
        File.WriteAllLines(Path.Combine(directory, "loopback.log"), passed);
    }
}
