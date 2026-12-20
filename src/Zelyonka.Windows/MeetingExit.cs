using System.Security.Cryptography;

namespace Zelyonka.Windows;

// Detect only olcRTC's bounded refusal signal. Never retain stdout, room metadata or error text.
internal static class MeetingExit
{
    internal static async Task<bool> IsRefusalAsync(Stream errors)
    {
        var buffer = new byte[4096];
        int position = 0;
        bool refused = false;
        try
        {
            int read;
            while ((read = await errors.ReadAsync(buffer).ConfigureAwait(false)) > 0)
            {
                ReadOnlySpan<byte> marker = "refused: reason="u8;
                if (refused) continue;
                for (int i = 0; i < read; i++)
                {
                    if (buffer[i] == marker[position]) position++;
                    else position = buffer[i] == marker[0] ? 1 : 0;
                    if (position == marker.Length)
                    {
                        refused = true;
                        break;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
        finally { CryptographicOperations.ZeroMemory(buffer); }
        return refused;
    }
}
