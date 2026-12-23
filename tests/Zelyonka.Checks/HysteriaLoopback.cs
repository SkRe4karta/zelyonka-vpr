using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;

static partial class Checks
{
    // An isolated TLS authority, proxy credentials and a one-request HTTP target.
    // The test server redirects every request to the loopback target, even on a bad request.
    static async Task Hy2Loopback(CoreKit kit, bool masked)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(18));
        var ct = limit.Token;
        const string name = "fixture.test";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(name);
        req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddHours(1));
        string password = NewKey(), mask = masked ? NewKey() : "";
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.Start();
        int destination = ((IPEndPoint)target.LocalEndpoint).Port;
        int port, local;
        using (var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using (var tcp = new TcpListener(IPAddress.Loopback, 0))
        {
            tcp.Start();
            local = ((IPEndPoint)tcp.LocalEndpoint).Port;
        }
        var remote = JsonSerializer.Serialize(new
        {
            log = new { disabled = true },
            inbounds = new[] { new
            {
                type = "hysteria2", tag = "lab", listen = "127.0.0.1", listen_port = port,
                tls = new { enabled = true, certificate = cert.ExportCertificatePem(), key = key.ExportPkcs8PrivateKeyPem() },
                users = new[] { new { name = "lab", password } },
                obfs = masked ? new { type = "salamander", password = mask } : null
            } },
            outbounds = new[] { new { type = "direct", tag = "target" } },
            route = new { rules = new[] { new { action = "route", outbound = "target",
                inbound = "lab", override_address = "127.0.0.1", override_port = destination },
            } }
        });
        var p = XrayImport.CreateHysteria("Local", "127.0.0.1", port, password, name, mask);
        p.Access = AccessMode.LocalProxy;
        var settings = new Preferences { LocalPort = local, ProxyAuthentication = true, ProxyPassword = NewKey(), ProxyUdp = false };
        var client = JsonNode.Parse(XrayConfig.Build(p, settings, new() { Mode = TrafficMode.All }))!;
        var tls = client["outbounds"]![0]!["streamSettings"]!["tlsSettings"]!;
        tls["disableSystemRoot"] = true;
        tls["certificates"] = JsonSerializer.SerializeToNode(new[] { new
        {
            usage = "verify", certificate = cert.ExportCertificatePem().Split('\n')
        } });
        using var sing = kit.OpenVerified(CoreKit.SingBox);
        using var xray = kit.OpenVerified(CoreKit.Xray);
        using var server = new Process { StartInfo = kit.StartInfo(CoreKit.SingBox, "run", "-c", "stdin") };
        using var proxy = new Process { StartInfo = kit.StartInfo(CoreKit.Xray, "run", "-format", "json", "-config", "stdin:") };
        async Task Start(Process process, string config, Func<IPEndPoint[]> listeners, int expected)
        {
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            await process.StandardInput.WriteAsync(config.AsMemory(), ct);
            process.StandardInput.Close();
            var socket = new IPEndPoint(IPAddress.Loopback, expected);
            while (!listeners().Contains(socket))
            {
                if (process.HasExited) throw new ClientException(Path.GetFileName(process.StartInfo.FileName) + " startup failed");
                await Task.Delay(50, ct);
            }
        }
        try
        {
            var net = IPGlobalProperties.GetIPGlobalProperties();
            await Start(server, remote, net.GetActiveUdpListeners, port);
            await Start(proxy, client.ToJsonString(), net.GetActiveTcpListeners, local);
            using var http = new HttpClient(new SocketsHttpHandler
            {
                Proxy = new WebProxy($"socks5://127.0.0.1:{local}")
                    { Credentials = new NetworkCredential(settings.ProxyUser, settings.ProxyPassword) },
                AllowAutoRedirect = false
            });
            // The requested port cannot reach the answer unless sing-box received and rewrote the request.
            var response = http.GetStringAsync("http://127.0.0.1:1/", ct);
            var incoming = target.AcceptTcpClientAsync(ct).AsTask();
            if (await Task.WhenAny(incoming, response) == response) await response;
            using var peer = await incoming;
            using var stream = peer.GetStream();
            using var reader = new StreamReader(stream);
            Expect(await reader.ReadLineAsync(ct) == "GET / HTTP/1.1");
            while (await reader.ReadLineAsync(ct) is { Length: > 0 }) { }
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npass"u8.ToArray(), ct);
            Expect(await response == "pass");
        }
        finally
        {
            foreach (var child in new[] { proxy, server })
                try { if (!child.HasExited) child.Kill(); child.WaitForExit(3000); }
                catch (InvalidOperationException) { }
        }
    }
}
