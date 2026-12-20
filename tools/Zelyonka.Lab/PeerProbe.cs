using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Zelyonka.Windows;

namespace Zelyonka.Lab;

internal static class PeerProbe
{
    // This observes only datagrams addressed to a disposable loopback socket.
    // Two fresh instances are needed: a peer ignores a repeated initiation.
    internal static async Task<byte[]> Batch(CoreKit kit, Profile p, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(14));
        ct = limit.Token;
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var reserve = new TcpListener(IPAddress.Loopback, 0);
        reserve.Start(1);
        var local = LocalBridge.Ephemeral(((IPEndPoint)reserve.LocalEndpoint).Port);
        var config = WireConfig.Parse(p.Payload);
        int count = 1 + int.Parse(config.Interface.GetValueOrDefault("Jc", "0"));
        if (count is < 1 or > 9 || config.Peers.Count != 1)
            throw new ClientException("Стенд поддерживает один пир и Jc до 8.");
        p.Access = AccessMode.LocalProxy;
        var settings = new Preferences { LocalPort = local.Port, ProxyAuthentication = true,
            ProxyUser = local.User, ProxyPassword = local.Password, ProxyUdp = false };
        var body = JsonNode.Parse(XrayConfig.Build(p, settings, new RoutingPolicy { Mode = TrafficMode.All }))!;
        var peer = body["outbounds"]![0]!["settings"]!["peers"]![0]!;
        peer["endpoint"] = probe.Client.LocalEndPoint!.ToString();
        string file = CoreKit.EngineFile(p.Engine);
        using var guard = kit.OpenVerified(file);
        reserve.Stop();
        using var process = Process.Start(kit.StartInfo(file, "run", "-format", "json", "-config", "stdin:"))
            ?? throw new ClientException("Не удалось запустить ядро.");
        try
        {
            _ = process.StandardError.BaseStream.CopyToAsync(Stream.Null);
            _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            await process.StandardInput.WriteAsync(body.ToJsonString().AsMemory(), ct);
            process.StandardInput.Close();
            while (!process.HasExited && !ListenerOwner.IsReady(local.Port, process.Id)) await Task.Delay(60, ct);
            if (process.HasExited) throw new ClientException("Ядро не открыло локальный порт.");
            using var handler = new SocketsHttpHandler { AllowAutoRedirect = false,
                Proxy = new WebProxy("socks5://127.0.0.1:" + local.Port) {
                    Credentials = new NetworkCredential(local.User, local.Password)
                }, UseProxy = true };
            using var http = new HttpClient(handler);
            // The test endpoint is only there to trigger the core on first use.
            // No response is ever passed to the core, so no user traffic is sent.
            _ = http.GetAsync("https://1.1.1.1/", ct).ContinueWith(t => { _ = t.Exception; }, TaskScheduler.Default);
            using var data = new MemoryStream();
            for (int i = 0; i < count; i++)
            {
                var datagram = await probe.ReceiveAsync(ct);
                if (!IPAddress.IsLoopback(datagram.RemoteEndPoint.Address) || datagram.Buffer.Length is < 1 or > 2048)
                    throw new ClientException("Неожиданный размер запроса.");
                data.WriteByte((byte)(datagram.Buffer.Length >> 8));
                data.WriteByte((byte)datagram.Buffer.Length);
                data.Write(datagram.Buffer);
            }
            return data.ToArray();
        }
        finally
        {
            if (!process.HasExited) process.Kill();
            await process.WaitForExitAsync(CancellationToken.None);
        }
    }

    internal static async Task<int> Network(CoreKit kit, Profile p, CancellationToken ct)
    {
        var data = await Batch(kit, p, ct);
        using var socket = new UdpClient(AddressFamily.InterNetwork);
        socket.Connect(IPAddress.Parse(p.Host), p.Port);
        int at = 0;
        while (at < data.Length)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(at));
            at += 2;
            await socket.SendAsync(data.AsMemory(at, length), ct);
            at += length;
        }
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(3300);
        try { return (await socket.ReceiveAsync(limit.Token)).Buffer.Length; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return 0; }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset) { return 0; }
    }
}
