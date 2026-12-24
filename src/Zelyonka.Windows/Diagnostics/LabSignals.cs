using System.Collections.Concurrent;
using System.Diagnostics.Tracing;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Zelyonka.Windows;

// Opt-in for the lab only. Counts from a fixed vocabulary can be sent over
// SSH. Never echo log text, URIs, keys, IPs, room IDs or subscriber labels.
internal sealed class LabSignals
{
    private static readonly string[] Tokens = [
        "guest joined", "guest media ready", "guest peer timeout", "guest connection error",
        "guest state confirmed", "guest state failed", "guest state dns failed", "guest control write failed",
        "guest control remote closed", "guest control remote error", "guest control timeout",
        "guest control unexpected eof", "guest control read failed", "guest control reset", "guest control aborted",
        "guest certificate error", "guest admission refused", "guest disconnected", "guest local port busy",
        "handshake initiation", "handshake response", "handshake did not complete", "invalid handshake",
        "receiving keepalive", "sending keepalive", "bind send err", "bind recv err", "no route",
        "failed to create tcp", "failed to dial", "connection refused", "connection reset", "network is unreachable",
        "no such host", "lookup ", "i/o timeout", "context deadline exceeded", "x509:", "tls handshake",
        "telemost api", "api error", "status 400", "status 401", "status 403", "status 404", "status 429",
        "waiting room", "admission", "unauthorized", "forbidden", "refused: reason=", "conference end",
        "websocket", "ice", "stun", "turn:", "goolom", "dtls", "failed to connect", "invalid config",
        "vp8", "transport", "reconnect attempt", "session", "opened (device=", "socks5", "panic:", "fatal", "error",
        "publisher state: connected", "subscriber state: connected", "publisher state: failed", "subscriber state: failed",
        "remote video track", "no peer in room", "peer did not answer", "incompatible olcrtc protocol",
        "key does not match the peer", "handshake", "timed out", "media ready", "selected pair", "connected to",
        "tunnel to ", "openstream failed", "connect failed", "direct to", "refusing more", "tcp connect",
        "authentication failed", "unknown socks", "failed to process", "no response", "failed to read",
        "socks: failed", "unexpected eof", "deadline", "connected to server", "datachannel", "seichannel", "videochannel",
        "failed to establish connection", "failed to find an available destination", "half-open", "liveness",
        "session ready", "stalled", "session ended", "ping timeout", "keyframe", "starved", "no feedback",
        "peer released", "exit reports", "peer confirmation", "slow consumer", "retransmit", "smux", "kcp",
        "nothing acknowledged", "peer answers again", "smaller frames", "answered over", "incoming frame bad",
        "pushed packets answered", "peer restart detected", "remote not ready", "authenticated peer", "frame token mismatch"
    ];
    private readonly ConcurrentDictionary<string,int> counts = new();

    // Measure the test socket only. Discard SOCKS negotiation and authentication
    // from the totals. Only the opt-in lab modes instantiate this stream.
    internal Stream Measure(Socket socket) => new ProbeStream(socket, this);

    private sealed class ProbeStream(Socket socket, LabSignals owner) : NetworkStream(socket, ownsSocket: true)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = await base.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (owner.counts.ContainsKey("tls_handshakestart"))
                owner.counts.AddOrUpdate("tls_rx", n, (_, bytes) => bytes + n);
            return n;
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await base.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            int n = buffer.Length;
            if (owner.counts.ContainsKey("tls_handshakestart"))
                owner.counts.AddOrUpdate("tls_tx", n, (_, bytes) => bytes + n);
        }
    }

    // Measure the local HTTPS probe only. Never read or store event payloads.
    internal sealed class TlsEvents : EventListener
    {
        private readonly LabSignals? metrics;
        internal TlsEvents(LabSignals metrics) => this.metrics = metrics;
        protected override void OnEventSourceCreated(EventSource source)
        {
            if (source.Name == "System.Net.Security") EnableEvents(source, EventLevel.Informational);
        }
        protected override void OnEventWritten(EventWrittenEventArgs ev)
        {
            if (ev.EventName == "HandshakeStart")
            {
                metrics?.counts.TryAdd("tls_tx", 0);
                metrics?.counts.TryAdd("tls_rx", 0);
            }
            if (ev.EventName is "HandshakeStart" or "HandshakeStop" or "HandshakeFailed")
                metrics?.counts.TryAdd("tls_" + ev.EventName.ToLowerInvariant(), 1);
        }
    }

    internal static string DebugJson(string json)
    {
        var root = JsonNode.Parse(json)!.AsObject();
        root["log"] = new JsonObject { ["loglevel"] = "debug", ["access"] = "none" };
        return root.ToJsonString();
    }

    internal async Task Collect(Stream source)
    {
        var data = new byte[4096];
        var positions = new int[Tokens.Length];
        try
        {
            int read;
            while ((read = await source.ReadAsync(data).ConfigureAwait(false)) > 0)
            {
                foreach (byte value in data.AsSpan(0, read))
                {
                    int ch = value is >= 65 and <= 90 ? value+32 : value;
                    for (int i = 0; i < Tokens.Length; ++i)
                    {
                        string marker = Tokens[i];
                        int n = positions[i];
                        n = marker[n] == ch ? n + 1 : marker[0] == ch ? 1 : 0;
                        if (n == marker.Length)
                        {
                            counts.AddOrUpdate(marker, 1, (_, old) => Math.Min(99999, old+1));
                            n = 0;
                        }
                        positions[i] = n;
                    }
                }
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException) { }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    internal void Summary(int code)
    {
        using var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false));
        output.WriteLine($"result={code} " + string.Join(" ", counts.OrderBy(p => p.Key)
            .Select(p => string.Concat(p.Key.Trim().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '_')) + "=" + p.Value)));
    }
}
