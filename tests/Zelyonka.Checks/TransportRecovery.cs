using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

static partial class Checks
{
    sealed partial class TransferLab
    {
        async Task WatchTcp()
        {
            try { using var connection = await directTcp.AcceptAsync(); }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
        }

        async Task WatchUdp()
        {
            try { await directUdp.ReceiveAsync(); }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
        }

        // The detectors are armed throughout the entire matrix. Retain even
        // short-lived connection attempts. After the last child exits, prove
        // both detectors work with explicit probes to their loopback sockets.
        public async Task CheckDecoy()
        {
            Expect(!tcpHit.IsCompleted && !udpHit.IsCompleted && Volatile.Read(ref unexpectedDial) == 0);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            using var tcp = new TcpClient(AddressFamily.InterNetwork);
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var target = (IPEndPoint)directTcp.LocalEndPoint!;
            await tcp.ConnectAsync(target, timeout.Token);
            await udp.SendAsync(new byte[] { 1 }, target, timeout.Token);
            await Task.WhenAll(tcpHit, udpHit).WaitAsync(timeout.Token);
            Console.WriteLine("      TCP and UDP direct-path controls detected after shutdown");
        }

        void RequireProtected(Process proxy)
        {
            Expect(!proxy.HasExited && Bound(Settings.LocalPort, false));
            Expect(Volatile.Read(ref unexpectedDial) == 0);
            Expect(!tcpHit.IsCompleted && !udpHit.IsCompleted);
        }

        // Do not touch the running proxy or its configuration. The replacement
        // server listens at the original address using the original keys.
        async Task RestorePeer(CoreKit kit, Pair pair, string fixture, Process proxy, HttpClient http, CancellationToken ct)
        {
            using var restored = pair.ServerCore == null
                ? await StartFixture(fixture, pair, 1, ct)
                : await Start(kit, pair.ServerCore, pair.ServerConfig, PeerPort, pair.UdpPeer, ct);
            try
            {
                var watch = Stopwatch.StartNew();
                int attempts = 0;
                using var reconnect = CancellationTokenSource.CreateLinkedTokenSource(ct);
                reconnect.CancelAfter(TimeSpan.FromSeconds(60));
                while (true)
                {
                    RequireProtected(proxy);
                    Expect(!restored.HasExited);
                    attempts++;
                    using var attempt = CancellationTokenSource.CreateLinkedTokenSource(reconnect.Token);
                    attempt.CancelAfter(TimeSpan.FromSeconds(5));
                    try
                    {
                        await Transfer(http, 8191, attempt.Token);
                        break;
                    }
                    catch (HttpRequestException) { }
                    catch (OperationCanceledException) when (!reconnect.IsCancellationRequested) { }
                    await Task.Delay(TimeSpan.FromMilliseconds(250), reconnect.Token);
                }
                watch.Stop();
                if (pair.ServerCore == null)
                {
                    await VerifyDatagrams(true, ct);
                    await CompleteFixture(restored);
                }
                RequireProtected(proxy);
                Console.WriteLine($"      Same proxy, restored peer, HTTPS in {watch.ElapsedMilliseconds} ms, attempts={attempts}");
            }
            finally { await Stop(restored, PeerPort, pair.UdpPeer); }
        }

        // SOCKS5 UDP ASSOCIATE on the authenticated local proxy. Only the
        // encrypted outer link uses OS sockets. Its peer echoes from memory.
        async Task VerifyDatagrams(bool online, CancellationToken ct)
        {
            using var control = new TcpClient(AddressFamily.InterNetwork);
            await control.ConnectAsync(IPAddress.Loopback, Settings.LocalPort, ct);
            using var stream = control.GetStream();
            using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            async Task<byte[]> Exchange(byte[] request, int length)
            {
                await stream.WriteAsync(request, ct);
                var reply = new byte[length];
                await stream.ReadExactlyAsync(reply, ct);
                return reply;
            }
            var auth = await Exchange([5, 1, 2], 2);
            Expect(auth is [5, 2]);
            byte[] user = Encoding.ASCII.GetBytes(Settings.ProxyUser);
            byte[] password = Encoding.ASCII.GetBytes(Settings.ProxyPassword);
            var result = await Exchange([1, (byte)user.Length, ..user, (byte)password.Length, ..password], 2);
            Expect(result is [1, 0]);
            var local = (IPEndPoint)socket.Client.LocalEndPoint!;
            var reply = await Exchange([5, 3, 0, 1, 127, 0, 0, 1, (byte)(local.Port >> 8), (byte)local.Port], 10);
            Expect(reply is [5, 0, 0, 1, 127, 0, 0, 1, _, _]);
            int relayPort = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(8));
            Expect(relayPort is >= 1024 and <= 65535);
            socket.Connect(IPAddress.Loopback, relayPort);

            using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(online ? TimeSpan.FromSeconds(8) : TimeSpan.FromMilliseconds(750));
            var packet = new byte[1210];
            packet[3] = 1;
            IPAddress.Parse(VirtualPeer).GetAddressBytes().CopyTo(packet, 4);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(8), 7777);
            for (int i = 0; i < (online ? 512 : 1); i++)
            {
                RandomNumberGenerator.Fill(packet.AsSpan(10));
                Expect(await socket.SendAsync(packet, budget.Token) == packet.Length);
                try
                {
                    var response = await socket.ReceiveAsync(budget.Token);
                    Expect(online && response.Buffer.SequenceEqual(packet));
                }
                catch (OperationCanceledException) when (!online && !ct.IsCancellationRequested) { return; }
            }
            Expect(online);
            Console.WriteLine("      SOCKS5 UDP, 512 datagrams x 1200 bytes verified");
        }
    }
}
