using System.Security.Cryptography;

namespace Zelyonka.Windows;

internal enum MeetingPhase
{
    Joining, Open, Recovering, Ended, Refused
}

// Consume the pinned olcRTC CLI stream continuously. Only a bounded match
// position per marker and the phase survive each read. Do not retain lines,
// device names, session identifiers or provider response text.
internal sealed class MeetingSignals
{
    private static readonly (byte[] Marker, MeetingPhase Phase)[] Patterns =
    [
        ("refused: reason="u8.ToArray(), MeetingPhase.Refused),
        ("guest admission refused"u8.ToArray(), MeetingPhase.Refused),
        ("guest authenticated peer"u8.ToArray(), MeetingPhase.Open),
        ("Client link reported conference end:"u8.ToArray(), MeetingPhase.Ended),
        (" - tearing down smux session"u8.ToArray(), MeetingPhase.Recovering),
        ("client reconnect attempt="u8.ToArray(), MeetingPhase.Recovering),
        (" opened (device="u8.ToArray(), MeetingPhase.Open),
        (" reopened (device="u8.ToArray(), MeetingPhase.Open)
    ];
    private readonly int[] positions = new int[Patterns.Length];
    private volatile MeetingPhase phase;
    internal MeetingPhase Phase => phase;

    internal async Task ObserveAsync(Stream errors)
    {
        var buffer = new byte[4096];
        try
        {
            int read;
            while ((read = await errors.ReadAsync(buffer).ConfigureAwait(false)) > 0)
            {
                Consume(buffer.AsSpan(0, read));
                CryptographicOperations.ZeroMemory(buffer.AsSpan(0, read));
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private void Consume(ReadOnlySpan<byte> part)
    {
        foreach (byte b in part)
        {
            if (phase is MeetingPhase.Ended or MeetingPhase.Refused)
                return;
            for (int i = 0; i < Patterns.Length; i++)
            {
                var (marker, signal) = Patterns[i];
                int position = positions[i];
                position = marker[position] == b ? position + 1 : marker[0] == b ? 1 : 0;
                if (position == marker.Length)
                {
                    positions[i] = 0;
                    phase = signal;
                }
                else
                    positions[i] = position;
            }
        }
    }

    internal void RequireLive()
    {
        if (phase == MeetingPhase.Refused)
            throw new ClientException("Сервис отклонил вход во встречу. Проверьте ссылку и права доступа. Повторные попытки остановлены.", false);
        if (phase == MeetingPhase.Ended)
            throw new ClientException("Встреча завершена. Укажите новую встречу в профиле и на VPS. Повторные попытки остановлены.", false);
    }
}
