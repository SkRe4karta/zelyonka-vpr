using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Zelyonka.Windows;

// Only invoked by explicit lab exercises. A direct UDP query avoids the Windows
// resolver cache. Bind to the actual adapter, use no search suffix or EDNS.
internal static class LabDns
{
    internal static byte[] Question()
    {
        // Standard recursive A/IN question for example.org.
        byte[] packet = [0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            7, 101, 120, 97, 109, 112, 108, 101, 3, 111, 114, 103, 0, 0, 1, 0, 1];
        RandomNumberGenerator.Fill(packet.AsSpan(0, 2));
        return packet;
    }

    // A fixed query needs only the matching question and a complete IPv4
    // answer for it. Never follow arbitrary compression pointers.
    internal static bool Matches(ReadOnlySpan<byte> question, ReadOnlySpan<byte> answer)
    {
        if (question.Length != 29 || answer.Length is < 45 or > 512 ||
            !answer[..2].SequenceEqual(question[..2]) || (answer[2] & 0xFA) != 0x80 || (answer[3] & 0x0F) != 0 ||
            BinaryPrimitives.ReadUInt16BigEndian(answer[4..]) != 1 || BinaryPrimitives.ReadUInt16BigEndian(answer[6..]) == 0 ||
            !answer[12..29].SequenceEqual(question[12..])) return false;
        var record = answer[29..];
        if (record[0] == 0xC0 && record[1] == 12) record = record[2..];
        else if (record.StartsWith(question[12..25])) record = record[13..];
        else return false;
        return record.Length >= 14 && record[..4].SequenceEqual(question[25..]) &&
            BinaryPrimitives.ReadUInt16BigEndian(record[8..]) == 4;
    }

    internal static async Task<bool> Probe(IPAddress local, Func<bool> routed, TextWriter log, CancellationToken ct)
    {
        if (local.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(local) || local.Equals(IPAddress.Any))
            return false;
        for (int attempt = 1; attempt <= 2 && routed(); attempt++)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                using var udp = new UdpClient(new IPEndPoint(local, 0));
                var target = new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53);
                udp.Connect(target);
                var packet = Question();
                if (!routed()) return false;
                await udp.SendAsync(packet, timeout.Token);
                var reply = await udp.ReceiveAsync(timeout.Token);
                if (reply.RemoteEndPoint.Equals(target) && Matches(packet, reply.Buffer) && routed())
                {
                    log.WriteLine($"udp_dns=1 attempt={attempt}");
                    return true;
                }
                log.WriteLine($"udp_dns_invalid=1 attempt={attempt}");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                log.WriteLine($"udp_dns_timeout=1 attempt={attempt}");
            }
            catch (SocketException e)
            {
                log.WriteLine($"udp_dns_socket={e.SocketErrorCode} attempt={attempt}");
            }
        }
        log.WriteLine("udp_dns=0");
        return false;
    }
}
