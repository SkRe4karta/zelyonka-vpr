namespace Zelyonka.Core;

// Service presence and a prior handshake are insufficient. The caller also
// validates a fresh HTTPS exit on the laptop between the two measurements.
public sealed record GuestEvidence(bool LocalSocket, bool AutoStart, long Received, long Sent, bool Verified)
{
    public static GuestEvidence Compare(IReadOnlyDictionary<string, long> before,
        IReadOnlyDictionary<string, long> after, IReadOnlyDictionary<string, long> path)
    {
        long Delta(string key) =>
            before.TryGetValue(key, out long first) && first >= 0 &&
            after.TryGetValue(key, out long last) && last >= first ? last - first : 0;
        bool HasPeer(IReadOnlyDictionary<string, long> values) =>
            values.GetValueOrDefault("server_ok") == 1 && values.GetValueOrDefault("peer_ok") == 1;
        bool local = path.GetValueOrDefault("guest_socket") == 1;
        bool enabled = path.GetValueOrDefault("enabled") == 1 && path.GetValueOrDefault("wire_enabled") == 1;
        long rx = Delta("in_bytes"), tx = Delta("out_bytes");
        return new(local, enabled, rx, tx, local && rx > 0 && tx > 0 &&
            HasPeer(before) && HasPeer(after) && after.GetValueOrDefault("handshake") == 1);
    }
}
