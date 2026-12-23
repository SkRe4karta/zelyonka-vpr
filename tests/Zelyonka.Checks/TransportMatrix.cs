using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Zelyonka.Windows;

static partial class Checks
{
    static void CheckTransportMatrix(CoreKit kit, string fixture)
    {
        using var locked = new FileStream(fixture, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (locked.Length > 64 * 1024 * 1024 ||
            Convert.ToHexString(SHA256.HashData(locked)) != "529554DB02CF8DBD4A460B9DD996D885137F4FDE3DBAF8BF018C15DDC5417C1C")
            throw new ClientException("Unexpected HTTPS fixture. Rebuild with the pinned Go toolchain.");
        // Every protocol must release the same addresses for its successor.
        bool recovery = Environment.GetEnvironmentVariable("ZV_MATRIX_RECOVERY") == "1";
        using var lab = new TransferLab(recovery);
        foreach (var test in MatrixCase.All())
        {
            Check($"{test.Name} | validation, HTTPS via SOCKS5 + HTTP CONNECT, auth, disconnect, restart", () =>
            {
                var pair = test.Create(lab, kit);
                lab.Exercise(kit, pair, fixture).GetAwaiter().GetResult();
            });
        }
        if (recovery) lab.CheckDecoy().GetAwaiter().GetResult();
    }

    sealed record Pair(string ClientCore, string ClientConfig, string? ServerCore, string ServerConfig, bool UdpPeer);

    // All endpoints are synthetic. Proxy, peer and origin bind only on loopback.
    // The local decoy never answers. Any unprotected access, including a
    // connection that did not finish its TLS handshake, fails the case.
    // WireGuard transports use only a virtual address inside the peer stack.
    sealed partial class TransferLab : IDisposable
    {
        public const string ServerName = "fixture.test";
        const string VirtualPeer = "10.77.0.1";
        readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        readonly X509Certificate2 certificate;
        readonly Socket directTcp = ReservePort();
        readonly UdpClient directUdp;
        readonly Task tcpHit;
        readonly Task udpHit;
        int unexpectedDial;
        readonly bool recovery;
        readonly IPGlobalProperties net = IPGlobalProperties.GetIPGlobalProperties();
        bool virtualDestination;
        public int OriginPort { get; }
        public int PeerPort { get; }
        public string CertPem => certificate.ExportCertificatePem();
        public string KeyPem => key.ExportPkcs8PrivateKeyPem();
        public Preferences Settings { get; }

        public TransferLab(bool recovery)
        {
            this.recovery = recovery;
            var subject = new SubjectAlternativeNameBuilder();
            subject.AddDnsName(ServerName);
            subject.AddIpAddress(IPAddress.Loopback);
            subject.AddIpAddress(IPAddress.Parse(VirtualPeer));
            var req = new CertificateRequest($"CN={ServerName}", key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(subject.Build());
            certificate = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddHours(1));
            using var origin = ReservePort();
            OriginPort = ((IPEndPoint)origin.LocalEndPoint!).Port;
            directTcp.Listen(32);
            directUdp = new UdpClient((IPEndPoint)directTcp.LocalEndPoint!);
            tcpHit = WatchTcp();
            udpHit = WatchUdp();
            using var peer = ReservePort();
            using var proxy = ReservePort();
            PeerPort = ((IPEndPoint)peer.LocalEndPoint!).Port;
            Settings = new Preferences
            {
                LocalPort = ((IPEndPoint)proxy.LocalEndPoint!).Port,
                ProxyAuthentication = true, ProxyPassword = NewKey(), ProxyUdp = false, AllowLan = false
            };
        }

        static Socket ReservePort(int remaining = 20)
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                using var udp = new UdpClient((IPEndPoint)socket.LocalEndPoint!);
                return socket;
            }
            catch (SocketException e) when (remaining > 0 && e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            {
                socket.Dispose();
                return ReservePort(remaining - 1);
            }
            catch { socket.Dispose(); throw; }
        }

        public void Dispose()
        {
            directUdp.Dispose();
            directTcp.Dispose();
            certificate.Dispose();
            key.Dispose();
        }

        public JsonNode BuildClient(Profile profile)
        {
            profile.Access = AccessMode.LocalProxy;
            virtualDestination = profile.Engine is Engine.WireGuard or Engine.AmneziaWG;
            Settings.ProxyUdp = recovery && virtualDestination;
            string payload = profile.Payload;
            try
            {
                if (profile.Engine == Engine.Xray)
                {
                    var invalid = JsonNode.Parse(payload)!;
                    invalid["settings"]!["port"] = 0;
                    profile.Payload = invalid.ToJsonString();
                }
                else profile.Payload = payload.Replace("PublicKey", "MissingKey", StringComparison.OrdinalIgnoreCase);
                Reject(() => XrayConfig.Build(profile, Settings, new() { Mode = TrafficMode.All }));
            }
            finally { profile.Payload = payload; }
            var client = JsonNode.Parse(XrayConfig.Build(profile, Settings, new() { Mode = TrafficMode.All }))!;
            var inbound = client["inbounds"]!.AsArray().Single()!;
            Expect(inbound["listen"]!.GetValue<string>() == "127.0.0.1" && inbound["protocol"]!.GetValue<string>() == "socks");
            var outbound = client["outbounds"]![0]!;
            Expect(outbound["tag"]!.GetValue<string>() == "vpn");
            Expect(!client["routing"]!["rules"]!.AsArray().Any(r => r!["outboundTag"]?.ToString() == "direct"));
            // Constrain the unused direct outbound to a monitored loopback
            // port. A routing regression must not address an actual LAN host.
            var direct = client["outbounds"]!.AsArray().Single(o => o!["tag"]?.ToString() == "direct")!;
            var decoy = (IPEndPoint)directTcp.LocalEndPoint!;
            direct["settings"] = JsonSerializer.SerializeToNode(new
            {
                redirect = decoy.ToString(),
                finalRules = new object[]
                {
                    new { action = "allow", ip = new[] { "127.0.0.1/32" }, port = decoy.Port },
                    new { action = "block" }
                }
            });
            if (outbound["streamSettings"]?["tlsSettings"] is JsonObject tls)
            {
                tls["disableSystemRoot"] = true;
                tls["certificates"] = JsonSerializer.SerializeToNode(new[] { new
                {
                    usage = "verify", certificate = CertPem.Split('\n')
                } });
            }
            return client;
        }

        bool Bound(int port, bool udp) => (udp ? net.GetActiveUdpListeners() : net.GetActiveTcpListeners())
            .Contains(new IPEndPoint(IPAddress.Loopback, port));

        async Task<Process> Start(CoreKit kit, string core, string config, int port, bool udp, CancellationToken ct)
        {
            var info = core == CoreKit.SingBox ? kit.StartInfo(core, "run", "-c", "stdin")
                : kit.StartInfo(core, "run", "-format", "json", "-config", "stdin:");
            Expect(!info.UseShellExecute && info.CreateNoWindow && !Bound(port, udp));
            var process = Process.Start(info) ?? throw new ClientException("Could not start test core.");
            try
            {
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                await process.StandardInput.WriteAsync(config.AsMemory(), ct);
                process.StandardInput.Close();
                while (!Bound(port, udp))
                {
                    if (process.HasExited) throw new ClientException(core + " failed to open fixture socket");
                    await Task.Delay(30, ct);
                }
                return process;
            }
            catch
            {
                using (process) await Stop(process, port, udp);
                throw;
            }
        }

        async Task Stop(Process child, int port, bool udp)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            if (!child.HasExited) child.Kill();
            await child.WaitForExitAsync(limit.Token);
            while (Bound(port, udp)) await Task.Delay(25, limit.Token);
        }

        HttpClient Client(string password, bool httpConnect = false)
        {
            var port = Settings.LocalPort;
            var scheme = httpConnect ? "http" : "socks5";
            return new(new SocketsHttpHandler
            {
                UseCookies = false, AllowAutoRedirect = false,
                Proxy = new WebProxy($"{scheme}://127.0.0.1:{port}")
                {
                    Credentials = new NetworkCredential(Settings.ProxyUser, password)
                },
                ConnectCallback = (ctx, ct) =>
                {
                    if (ctx.DnsEndPoint.Host != "127.0.0.1" || ctx.DnsEndPoint.Port != port)
                        Interlocked.Exchange(ref unexpectedDial, 1);
                    return ExitCheck.OpenBridge(ctx.DnsEndPoint, port, null, ct);
                },
                SslOptions = new()
                {
                    CertificateChainPolicy = new()
                    {
                        TrustMode = X509ChainTrustMode.CustomRootTrust,
                        CustomTrustStore = { certificate },
                        DisableCertificateDownloads = true, RevocationMode = X509RevocationMode.NoCheck
                    }
                }
            })
            {
                BaseAddress = virtualDestination ? new Uri($"https://{VirtualPeer}:443/") : new Uri($"https://{directTcp.LocalEndPoint}/"),
                MaxResponseContentBufferSize = 1024 * 1024
            };
        }

        static async Task Transfer(HttpClient client, int size, CancellationToken ct)
        {
            var body = RandomNumberGenerator.GetBytes(size);
            using var request = new ByteArrayContent(body);
            using var response = await client.PostAsync("/", request, ct);
            response.EnsureSuccessStatusCode();
            var echo = await response.Content.ReadAsByteArrayAsync(ct);
            Expect(body.SequenceEqual(echo));
        }

        static Task RoundTrip(HttpClient client, CancellationToken ct, params int[] sizes) =>
            Task.WhenAll(sizes.Select(size => Transfer(client, size, ct)));

        async Task RequireFailure(string password, CancellationToken ct)
        {
            using var client = Client(password);
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(1));
            try
            {
                await Transfer(client, 17, limit.Token);
                throw new ClientException("Unexpected successful probe");
            }
            catch (HttpRequestException) { }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
            ct.ThrowIfCancellationRequested();
        }

        async Task<Process> StartFixture(string path, Pair pair, int count, CancellationToken ct)
        {
            var wire = pair.ServerCore == null;
            var port = wire ? PeerPort : OriginPort;
            var config = JsonSerializer.Serialize(new
            {
                Certificate = CertPem, Key = KeyPem, Port = port, Count = count,
                Engine = wire ? pair.ClientCore == CoreKit.Awg ? "AmneziaWG" : "WireGuard" : "HTTPS",
                Config = wire ? pair.ServerConfig : ""
            });
            Expect(!Bound(port, wire));
            var process = Process.Start(new ProcessStartInfo(Path.GetFullPath(path))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
                StandardInputEncoding = new UTF8Encoding(false), RedirectStandardOutput = true, RedirectStandardError = true
            })!;
            try
            {
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                await process.StandardInput.WriteLineAsync(config.AsMemory(), ct);
                await process.StandardInput.FlushAsync(ct);
                while (!Bound(port, wire))
                {
                    if (process.HasExited) throw new ClientException($"HTTPS fixture failed with code {process.ExitCode}");
                    await Task.Delay(30, ct);
                }
                return process;
            }
            catch
            {
                using (process) await Stop(process, port, wire);
                throw;
            }
        }

        static async Task CompleteFixture(Process process)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            process.StandardInput.Close();
            await process.WaitForExitAsync(limit.Token);
            if (process.ExitCode != 0) throw new ClientException($"HTTPS fixture exited with code {process.ExitCode}");
        }

        public async Task Exercise(CoreKit kit, Pair pair, string fixture)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(recovery ? 85 : 25));
            var ct = limit.Token;
            var wire = pair.ServerCore == null;
            using var serverFile = pair.ServerCore == null ? null : kit.OpenVerified(pair.ServerCore);
            using var clientFile = kit.OpenVerified(pair.ClientCore);
            for (int cycle = 0; cycle < 2; cycle++)
            {
                int requests = cycle == 0 ? recovery && !wire ? 4 : 3 : 1;
                using var origin = await StartFixture(fixture, pair, requests, ct);
                Process? server = null;
                try
                {
                    if (pair.ServerCore != null) server = await Start(kit, pair.ServerCore, pair.ServerConfig, PeerPort, pair.UdpPeer, ct);
                    using var proxy = await Start(kit, pair.ClientCore, pair.ClientConfig, Settings.LocalPort, false, ct);
                    try
                    {
                        using var http = Client(Settings.ProxyPassword, httpConnect: cycle != 0);
                        if (cycle == 0)
                        {
                            await RequireFailure(NewKey(), ct);
                            await RoundTrip(http, ct, 131071, 65537, 4097);
                            if (recovery && wire) await VerifyDatagrams(true, ct);
                            Expect(!(server ?? origin).HasExited && !proxy.HasExited);
                            if (server != null) await Stop(server, PeerPort, pair.UdpPeer);
                            else await CompleteFixture(origin);
                            await RequireFailure(Settings.ProxyPassword, ct);
                            if (recovery && wire) await VerifyDatagrams(false, ct);
                            RequireProtected(proxy);
                            if (recovery)
                                await RestorePeer(kit, pair, fixture, proxy, http, ct);
                        }
                        else await RoundTrip(http, ct, 32767);
                        RequireProtected(proxy);
                    }
                    finally { await Stop(proxy, Settings.LocalPort, false); }
                    if (!wire || cycle != 0) await CompleteFixture(origin);
                }
                finally
                {
                    try
                    {
                        if (server != null)
                            using (server) await Stop(server, PeerPort, pair.UdpPeer);
                    }
                    finally { await Stop(origin, wire ? PeerPort : OriginPort, wire); }
                }
            }
        }
    }
}
