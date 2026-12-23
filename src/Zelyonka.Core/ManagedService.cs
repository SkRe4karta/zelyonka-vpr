using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Zelyonka.Core;

public sealed record MeetingChange(RtcOptions Settings, string Alias, string Digest);

// A lab peer already has its own protected room and key. Synchronize only
// transport options and require the complete server config to match afterwards.
public sealed record MeetingTuning(Guid ProfileId, RtcTransport Transport, int Frames, int Batch, int Payload,
    string IceAddress, string Digest)
{
    public static MeetingTuning From(Profile profile)
    {
        if (profile is not { Managed: true, Engine: Engine.OlcRtc, PendingInstall: false,
            PendingMeeting: null, ServiceRunning: true, Rtc: { Service: ServiceKind.Telemost, Guest: false } rtc } ||
            ManagedService.Digest(ManagedService.Config(rtc)) != profile.ServiceDigest)
            throw new ClientException("Сначала сверьте конфигурацию Телемоста на сервере.");
        return new(profile.Id, rtc.Transport, rtc.Frames, rtc.BatchSize, rtc.MaxPayload, rtc.ServerIceAddress, profile.ServiceDigest);
    }

    public void Apply(ClientState state, string address)
    {
        var server = state.Servers.Single(s => s.Address == address);
        var profile = state.Profiles.Single(p => p.Id == ProfileId && p.ServerId == server.Id);
        if (profile.Rtc is not { Service: ServiceKind.Telemost, Guest: false } ||
            Transport == RtcTransport.TelemostWireGuard || (IceAddress != "" && IceAddress != address))
            throw new ClientException("Сверьте сервер и встречу.");
        var edited = state.Copy(profile);
        var rtc = edited.Rtc!;
        rtc.Transport = Transport;
        rtc.Frames = Frames;
        rtc.BatchSize = Batch;
        rtc.MaxPayload = Payload;
        rtc.ServerIceAddress = IceAddress;
        if (ManagedService.Digest(ManagedService.Config(rtc)) != Digest)
            throw new ClientException("Параметры встречи отличаются от конфигурации сервера.");
        ManagedService.Stage(profile, edited);
        ManagedService.Reconcile(profile, new(true, Digest));
    }
}

public enum RoomLink { Unknown, Connecting, Up, Down }

public sealed record ServiceReport(bool Running, string Digest, RoomLink Link = RoomLink.Unknown)
{
    internal static ServiceReport Parse(string response)
    {
        var match = Regex.Match(response, @"\Azv=(running|stopped)\ndigest=([a-f0-9]{64})(?:\nlink=(up|down|connecting|unknown))?\z", RegexOptions.CultureInvariant);
        if (!match.Success || (match.Groups[1].Value == "stopped" && match.Groups[3].Success))
            throw new ClientException("Служба не вернула подтверждение состояния. Проверьте её статус.");
        return new(match.Groups[1].Value == "running", match.Groups[2].Value, match.Groups[3].Value switch
        {
            "up" => RoomLink.Up, "down" => RoomLink.Down, "connecting" => RoomLink.Connecting, _ => RoomLink.Unknown
        });
    }
}

public static class ManagedService
{
    internal static string Hash(ReadOnlySpan<byte> content) => Convert.ToHexStringLower(SHA256.HashData(content));
    internal static string Digest(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        try
        {
            return Hash(bytes);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static string Config(RtcOptions options) => RtcConfig.Build(options).Replace("\r\n", "\n");
    private static void Verify(Profile profile)
    {
        if (!profile.Managed || profile.ServerId == null || !Regex.IsMatch(profile.ServiceDigest, @"\A[a-f0-9]{64}\z"))
            throw new ClientException("Нет подтверждения принадлежности службы этому профилю.");
    }

    // Persist the proposal in the vault before opening the write session. The
    // old room/key remain authoritative until a known digest is read back.
    public static void Stage(Profile current, Profile edited)
    {
        Verify(current);
        if (current.PendingInstall || current.PendingMeeting != null)
            throw new ClientException("Сначала проверьте статус предыдущей операции на VPS.");
        if (current.Id != edited.Id || current.ServerId != edited.ServerId || current.Engine != Engine.OlcRtc ||
            edited.Engine != Engine.OlcRtc || edited.Rtc == null || current.Rtc == null)
            throw new ClientException("Встреча не принадлежит этой службе.");
        if (current.Rtc.Guest != edited.Rtc.Guest || current.Rtc.WireProfileId != edited.Rtc.WireProfileId ||
            current.Rtc.WirePort != edited.Rtc.WirePort)
            throw new ClientException("Для смены ядра или привязки WireGuard установите отдельную службу встречи.");
        var copy = new ClientState().Copy(edited.Rtc);
        current.PendingMeeting = new(copy, edited.Alias, Digest(Config(copy)));
    }

    public static bool Reconcile(Profile current, ServiceReport report)
    {
        Verify(current);
        bool applied = false;
        if (current.PendingMeeting is { } change && report.Digest == change.Digest)
        {
            if (Digest(Config(change.Settings)) != change.Digest)
                throw new ClientException("Локальная копия встречи изменилась. Параметры не обновлены.");
            current.Rtc = change.Settings;
            current.Alias = change.Alias;
            current.ServiceDigest = change.Digest;
            applied = true;
        }
        else if (current.ServiceDigest != report.Digest)
            throw new ClientException("Настройки службы на VPS не совпали с сохранёнными. Обновление остановлено.");
        current.PendingInstall = false;
        current.PendingMeeting = null;
        current.ServiceLastChecked = DateTimeOffset.UtcNow;
        current.ServiceRunning = report.Running;
        return applied;
    }

    internal static string Command(Profile profile, HostAction action)
    {
        Verify(profile);
        string verb = action switch
        {
            HostAction.Status => "status",
            HostAction.Start => "start",
            HostAction.Stop => "stop",
            HostAction.Restart => "restart",
            HostAction.ReplaceMeeting => "meeting",
            _ => throw new ClientException("Неизвестная операция.")
        };
        if (action == HostAction.ReplaceMeeting && (profile.Engine != Engine.OlcRtc || profile.PendingMeeting == null || profile.PendingInstall))
            throw new ClientException("Сначала сохраните параметры новой встречи.");
        string expected = profile.PendingMeeting?.Digest ?? "none";
        // Keep stop available for an unrecognised image. Only the diagnostic
        // status command may recognise retired guest binaries.
        string[] image = action == HostAction.Stop ? [] : profile.Engine switch
        {
            Engine.OlcRtc when profile.Rtc is { Guest: true } => action == HostAction.Status
                ? ["guest", CoreKit.Digest(CoreKit.GuestServer).ToLowerInvariant(),
                    CoreKit.GuestServerV1.ToLowerInvariant(), CoreKit.GuestServerV2.ToLowerInvariant()]
                : ["guest", CoreKit.Digest(CoreKit.GuestServer).ToLowerInvariant()],
            Engine.OlcRtc when profile.Rtc != null => ["rtc", CoreKit.Digest(CoreKit.RtcServer).ToLowerInvariant()],
            Engine.AmneziaWG or Engine.WireGuard => ["wire"],
            _ => throw new ClientException("Неизвестный тип службы VPS.")
        };
        return RemoteHost.Script("manage.sh",
            [profile.TunnelName, profile.Id.ToString("N"), verb, expected, profile.ServiceDigest, .. image]);
    }
}
