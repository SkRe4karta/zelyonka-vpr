using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Zelyonka.Windows;

internal static class ListenerOwner
{
    internal static async Task WaitForRelease(int proxy, int meeting, CancellationToken cancel)
    {
        if (proxy == 0 && meeting == 0)
            return;
        var properties = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
        int clear = 0;
        while (clear < 2)
        {
            cancel.ThrowIfCancellationRequested();
            bool busy = properties.GetActiveTcpListeners().Any(e =>
                (e.Port == proxy || e.Port == meeting) &&
                (e.Address.Equals(System.Net.IPAddress.Loopback) || e.Address.Equals(System.Net.IPAddress.Any)));
            clear = busy ? 0 : clear + 1;
            if (clear < 2)
                await Task.Delay(75, cancel).ConfigureAwait(false);
        }
    }

    // IPv4 only. All application listeners must bind to 127.0.0.1, never 0.0.0.0.
    public static bool IsReady(int port, int processId)
    {
        const uint ipv4 = 2, ownerPidListener = 3, insufficientBuffer = 122;
        int length = 0;
        byte[]? data = null;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            var code = GetExtendedTcpTable(data, ref length, false, ipv4, ownerPidListener, 0);
            if (code == insufficientBuffer && length is > 0 and <= 16_777_216)
            {
                data = new byte[length];
                continue;
            }
            if (code != 0 || data == null || length < 4 || data.Length < length)
                break;
            int count = BinaryPrimitives.ReadInt32LittleEndian(data);
            const int rowSize = 24;
            if (count < 0 || count > (length - 4) / rowSize)
                break;
            for (int i = 0; i < count; i++)
            {
                var row = data.AsSpan(4 + i * rowSize, rowSize);
                if (BinaryPrimitives.ReadUInt16BigEndian(row[8..]) != port)
                    continue;
                uint address = BinaryPrimitives.ReadUInt32BigEndian(row[4..]);
                if (address != 0x7f000001 && address != 0)
                    continue;
                if (address == 0 || BinaryPrimitives.ReadInt32LittleEndian(row[20..]) != processId)
                    throw new ClientException("Локальный порт занят другим процессом или доступен за пределами компьютера.", false);
                return true;
            }
            return false;
        }
        throw new ClientException("Windows не удалось проверить владельца локального порта.");
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[]? data, ref int length, bool order,
        uint addressFamily, uint tableClass, uint reserved);
}
