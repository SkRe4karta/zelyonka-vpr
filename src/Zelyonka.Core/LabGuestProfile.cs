namespace Zelyonka.Core;

// Sent once over the pinned SSH session. No WireGuard secret, SSH credential,
// endpoint, routing rule, executable path or client setting crosses this boundary.
public sealed record LabGuestProfile(Guid ServerId, string Fingerprint, Guid ProfileId, string Digest,
    Guid WireId, string WireDigest, int Port, string Room, string Key, int Frames, int Batch)
{
    public const string Name = "Телемост + WireGuard · VPS";

    public override string ToString() => Name;

    private static ClientException Mismatch() =>
        new("Сверьте VPS, отпечаток SSH, профиль WireGuard и состояние службы Телемоста. Данные не заменены.");

    private static Server Target(ClientState state, string address)
    {
        if (state.Servers is not [var host] || host.Address != address || host.Endpoint != address ||
            host.Id == Guid.Empty || host.Username != "root" || host.Login != LoginKind.Password ||
            host.KeyPath.Length != 0 || host.Port != 22 || host.Fingerprint.Length < 16) throw Mismatch();
        return host;
    }

    public static LabGuestProfile From(ClientState state, string address)
    {
        var host = Target(state, address);
        var guests = state.Profiles.Where(p => p.Rtc?.Guest == true).ToArray();
        if (guests is not [{ Managed: true, PendingInstall: false, PendingMeeting: null, Archived: false,
            ServiceRunning: true, Engine: Engine.OlcRtc, Rtc: { Guest: true } rtc } guest] ||
            guest.ServerId != host.Id || guest.Id == Guid.Empty ||
            guest.ServiceDigest != ManagedService.Digest(ManagedService.Config(rtc))) throw Mismatch();
        var wire = GuestChannel.Resolve(state, guest)!;
        if (wire.Host != address || !wire.ServiceRunning ||
            state.Profiles.Any(p => p.Id != guest.Id && p.Rtc is { Service: ServiceKind.Telemost } other &&
                other.Room == rtc.Room)) throw Mismatch();
        return new(host.Id, host.Fingerprint, guest.Id, guest.ServiceDigest, wire.Id, wire.ServiceDigest,
            wire.Port, rtc.Room, rtc.Key, rtc.Frames, rtc.BatchSize);
    }

    // Idempotent if an SSH connection closed after the previous write.
    // The local peer and server must already be present. Never replace a profile.
    public bool AddTo(ClientState state, string address)
    {
        var host = Target(state, address);
        if (host.Id != ServerId || host.Fingerprint != Fingerprint || ProfileId == Guid.Empty ||
            !state.Profiles.Any(p => p.Id == WireId && p.ServiceDigest == WireDigest &&
                p.ServerId == ServerId && p.Host == address && p.Port == Port && p.ServiceRunning && GuestChannel.Eligible(p)))
            throw Mismatch();
        if (state.Profiles.Any(p => p.Rtc?.Guest == true))
        {
            if (From(state, address) != this) throw Mismatch();
            return false;
        }
        var guest = RtcConfig.Create(Name, new RtcOptions
        {
            Service = ServiceKind.Telemost, Transport = RtcTransport.TelemostWireGuard,
            WireProfileId = WireId, WirePort = Port, Room = Room, Key = Key, Frames = Frames,
            BatchSize = Batch, Udp = true
        });
        guest.Id = ProfileId;
        guest.ServerId = ServerId;
        guest.Managed = true;
        guest.ServiceDigest = ManagedService.Digest(ManagedService.Config(guest.Rtc!));
        if (guest.ServiceDigest != Digest || guest.Rtc!.Room != Room || guest.Rtc.Key != Key ||
            state.Profiles.Any(p => p.TunnelName == guest.TunnelName ||
                p.Rtc is { Service: ServiceKind.Telemost } rtc && rtc.Room == Room)) throw Mismatch();
        _ = GuestChannel.Resolve(state, guest);
        ManagedService.Reconcile(guest, new ServiceReport(true, Digest));
        state.Settings.InitializeNew(guest);
        state.Add(guest);
        return true;
    }
}
