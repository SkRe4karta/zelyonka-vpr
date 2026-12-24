using System.Security.Cryptography;

namespace Zelyonka.Windows;

internal enum MeetingPhase
{
    Joining, Open, Recovering, Ended, Refused, PeerTimeout, Certificate, Socket, Transport, Disconnected,
    RemoteClose, RemoteError, UnexpectedEnd, WriteFailed, ReadFailed, SocketTimeout, Reset, Aborted,
    WaitingForAck, AckResumed
}

// Consume the pinned olcRTC CLI stream continuously. Only a bounded match
// position per marker and the phase survive each read. Do not retain lines,
// device names, session identifiers or provider response text.
internal sealed class MeetingSignals
{
    internal const string PeerTimeout = "Гость на VPS перестал отвечать через Телемост.";
    internal const string Certificate = "Не удалось подтвердить сертификат Телемоста. Повторные попытки остановлены.";
    internal const string Socket = "Телемост не открыл управляющее соединение WebSocket.";
    internal const string Transport = "Гостевое соединение с Телемостом не установлено.";
    internal const string Disconnected = "Телемост закрыл гостевой канал.";
    private static readonly (MeetingPhase Phase, string Message, string Counter)[] ControlReasons =
    [
        (MeetingPhase.RemoteClose, "Сервер Телемоста завершил управляющее соединение.", "guest_remote_closed"),
        (MeetingPhase.RemoteError, "Сервер Телемоста вернул ошибку управляющего соединения.", "guest_remote_error"),
        (MeetingPhase.UnexpectedEnd, "Соединение с Телемостом оборвалось без уведомления о закрытии.", "guest_abrupt_end"),
        (MeetingPhase.WriteFailed, "Телемост не принял служебное сообщение.", "guest_write_failed"),
        (MeetingPhase.ReadFailed, "Не удалось получить служебное сообщение Телемоста.", "guest_read_failed"),
        (MeetingPhase.SocketTimeout, "Истекло время ожидания служебного сообщения Телемоста.", "guest_control_timeout"),
        (MeetingPhase.Reset, "Сброшено подключение TCP к Телемосту.", "guest_control_reset"),
        (MeetingPhase.Aborted, "Локальный сетевой стек прервал соединение с Телемостом.", "guest_control_aborted")
    ];

    internal static string? ControlCounter(string problem)
    {
        foreach (var item in ControlReasons)
            if (problem.StartsWith(item.Message, StringComparison.Ordinal)) return item.Counter;
        return null;
    }
    private static readonly (byte[] Marker, MeetingPhase Phase)[] Patterns =
    [
        ("refused: reason="u8.ToArray(), MeetingPhase.Refused),
        ("guest admission refused"u8.ToArray(), MeetingPhase.Refused),
        ("guest authenticated peer"u8.ToArray(), MeetingPhase.Open),
        ("guest peer timeout"u8.ToArray(), MeetingPhase.PeerTimeout),
        ("guest certificate error"u8.ToArray(), MeetingPhase.Certificate),
        ("guest websocket error"u8.ToArray(), MeetingPhase.Socket),
        ("guest connection error"u8.ToArray(), MeetingPhase.Transport),
        ("guest disconnected"u8.ToArray(), MeetingPhase.Disconnected),
        ("guest control remote closed"u8.ToArray(), MeetingPhase.RemoteClose),
        ("guest control remote error"u8.ToArray(), MeetingPhase.RemoteError),
        ("guest control unexpected eof"u8.ToArray(), MeetingPhase.UnexpectedEnd),
        ("guest control write failed"u8.ToArray(), MeetingPhase.WriteFailed),
        ("guest control read failed"u8.ToArray(), MeetingPhase.ReadFailed),
        ("guest control timeout"u8.ToArray(), MeetingPhase.SocketTimeout),
        ("guest control reset"u8.ToArray(), MeetingPhase.Reset),
        ("guest control aborted"u8.ToArray(), MeetingPhase.Aborted),
        ("guest rejoining "u8.ToArray(), MeetingPhase.Recovering),
        ("guest resumed"u8.ToArray(), MeetingPhase.Open),
        ("nothing acknowledged for "u8.ToArray(), MeetingPhase.WaitingForAck),
        ("the peer answers again after "u8.ToArray(), MeetingPhase.AckResumed),
        ("Client link reported conference end:"u8.ToArray(), MeetingPhase.Ended),
        (" - tearing down smux session"u8.ToArray(), MeetingPhase.Recovering),
        ("client reconnect attempt="u8.ToArray(), MeetingPhase.Recovering),
        (" opened (device="u8.ToArray(), MeetingPhase.Open),
        (" reopened (device="u8.ToArray(), MeetingPhase.Open)
    ];
    private readonly int[] positions = new int[Patterns.Length];
    private volatile MeetingPhase phase;
    private volatile bool waitingForAck;
    private int interruptions;
    internal bool Repairing => waitingForAck || phase == MeetingPhase.Recovering;
    internal int Interruptions => Volatile.Read(ref interruptions);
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
            if (phase is MeetingPhase.Ended or MeetingPhase.Refused or MeetingPhase.Certificate)
                return;
            for (int i = 0; i < Patterns.Length; i++)
            {
                var (marker, signal) = Patterns[i];
                int position = positions[i];
                position = marker[position] == b ? position + 1 : marker[0] == b ? 1 : 0;
                if (position == marker.Length)
                {
                    positions[i] = 0;
                    // Track data delivery independently of session liveness. A
                    // working control channel doesn't mean user data is moving.
                    if (signal is MeetingPhase.WaitingForAck or MeetingPhase.AckResumed)
                    {
                        waitingForAck = signal == MeetingPhase.WaitingForAck;
                        if (waitingForAck) Interlocked.Increment(ref interruptions);
                        continue;
                    }
                    if (signal == MeetingPhase.Recovering) Interlocked.Increment(ref interruptions);
                    if (signal == MeetingPhase.Open) waitingForAck = false;
                    // Closing a failed transport emits a generic disconnect.
                    // Preserve the first cause but prioritize terminal errors.
                    if (phase is MeetingPhase.Joining or MeetingPhase.Open or MeetingPhase.Recovering ||
                        signal is MeetingPhase.Refused or MeetingPhase.Ended or MeetingPhase.Certificate)
                        phase = signal;
                }
                else
                    positions[i] = position;
            }
        }
    }

    internal void RequireLive()
    {
        foreach (var item in ControlReasons)
            if (phase == item.Phase) throw new ClientException(item.Message);
        switch (phase)
        {
            case MeetingPhase.PeerTimeout: throw new ClientException(PeerTimeout);
            case MeetingPhase.Certificate: throw new ClientException(Certificate, false);
            case MeetingPhase.Socket: throw new ClientException(Socket);
            case MeetingPhase.Transport: throw new ClientException(Transport);
            case MeetingPhase.Disconnected: throw new ClientException(Disconnected);
        }
        if (phase == MeetingPhase.Refused)
            throw new ClientException("Сервис отклонил вход во встречу. Проверьте ссылку и права доступа. Повторные попытки остановлены.", false);
        if (phase == MeetingPhase.Ended)
            throw new ClientException("Встреча завершена. Укажите новую встречу в профиле и на VPS. Повторные попытки остановлены.", false);
    }
}
