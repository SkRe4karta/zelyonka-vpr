using System.Text.Json.Nodes;

namespace Zelyonka.Core;

// The saved meeting contains a reference only. The session gets its own
// snapshot of the managed WireGuard peer over the existing protected IPC.
public static class GuestChannel
{
    // No implicit switch away from a custom resolver. Only the guest itself
    // may resolve conference names during protected reconnects.
    public static bool UseRecoveryDns(Profile meeting, Preferences settings) =>
        meeting is { Engine: Engine.OlcRtc, Rtc.Guest: true, Access: AccessMode.Adapter, GuestRecoveryDns: true } &&
        settings.AutoReconnect && !DnsPlan.Intercept(meeting) && !meeting.UseTcpDns &&
        string.IsNullOrWhiteSpace(meeting.Dns) && string.IsNullOrWhiteSpace(settings.GlobalDns) &&
        Validate.List(settings.DefaultDns).SequenceEqual(["1.1.1.1", "1.0.0.1"]);

    // Both lab endpoints derive this temporary view of the same installed
    // pair. No lab/profile data or passwords leave the vault via a command.
    public static Profile Trial(Profile original, Profile wire)
    {
        if (original is not { Managed: true, PendingInstall: false, PendingMeeting: null,
            Engine: Engine.OlcRtc, Rtc: { Guest: false, Service: ServiceKind.Telemost } })
            throw new ClientException("Сначала проверьте установленную службу olcRTC с Яндекс Телемостом.");
        var copy = new ClientState().Copy(original);
        copy.Rtc = new RtcOptions
        {
            Transport = RtcTransport.TelemostWireGuard, Service = ServiceKind.Telemost,
            WireProfileId = wire.Id, WirePort = wire.Port, Frames = 30, BatchSize = 8, Udp = true,
            Room = original.Rtc.Room, Key = original.Rtc.Key
        };
        RequirePair(copy, wire);
        return copy;
    }

    public static bool Eligible(Profile p) =>
        p is { Engine: Engine.WireGuard, Managed: true, PendingInstall: false, Archived: false,
            ServerId: not null, Port: >= 1024 and <= 65535 } && p.Id != Guid.Empty;

    public static Profile? Resolve(ClientState state, Profile meeting)
    {
        if (meeting.Engine != Engine.OlcRtc || meeting.Rtc?.Guest != true) return null;
        var wire = state.Profiles.SingleOrDefault(p => p.Id == meeting.Rtc.WireProfileId);
        RequirePair(meeting, wire);
        return state.Copy(wire!);
    }

    public static void RequirePair(Profile meeting, Profile? wire)
    {
        if (meeting is not { Engine: Engine.OlcRtc, Rtc.Guest: true } || wire == null || !Eligible(wire) ||
            wire.Id != meeting.Rtc.WireProfileId || wire.ServerId != meeting.ServerId || wire.Port != meeting.Rtc.WirePort)
            throw new ClientException("Нужен связанный профиль WireGuard с этого VPS. Проверьте установку, порт и архив.", false);
        RtcConfig.Check(meeting.Rtc);
        var parsed = WireConfig.Parse(wire.Payload);
        if (parsed.Amnezia || parsed.Peers.Count != 1 || !parsed.Peers[0].TryGetValue("Endpoint", out string? endpoint) ||
            Validate.ParseEndpoint(endpoint).Port != wire.Port)
            throw new ClientException("Для этого режима требуется один установленный пир обычного WireGuard.", false);
    }

    public static (Profile Profile, string Json) Build(Profile meeting, Profile wire, LocalBridge socks, int mediaPort)
    {
        RequirePair(meeting, wire);
        if (mediaPort is < 1024 or > 65535 || mediaPort == socks.Port)
            throw new ClientException("Каналу встречи и локальному прокси нужны разные свободные порты.");
        var cfg = WireConfig.Parse(wire.Payload);
        // Replace the endpoint before Xray sees the profile. No DNS resolution,
        // external endpoint or alternative peer can fall back to direct WG.
        cfg.Peers[0]["Endpoint"] = "127.0.0.1:" + mediaPort;
        var local = new Profile
        {
            Engine = Engine.WireGuard, Access = AccessMode.LocalProxy, Protocol = "WireGuard",
            Name = "Телемост + WireGuard", Mtu = 1280, Payload = cfg.Write()
        };
        var settings = new Preferences
        {
            LocalPort = socks.Port, ProxyAuthentication = true, ProxyUser = socks.User, ProxyPassword = socks.Password,
            ProxyUdp = true, AllowLan = false, UseIPv6 = false
        };
        string json = XrayConfig.Build(local, settings, new RoutingPolicy { Mode = TrafficMode.All });
        var root = JsonNode.Parse(json)!.AsObject();
        var primary = root["outbounds"]![0]!;
        var listener = root["inbounds"]!.AsArray().Single()!;
        if (listener["listen"]?.ToString() != "127.0.0.1" || listener["settings"]?["auth"]?.ToString() != "password" ||
            primary["tag"]?.ToString() != "vpn" || primary["protocol"]?.ToString() != "wireguard" ||
            primary["settings"]?["peers"]?.AsArray().Single()?["endpoint"]?.ToString() != "127.0.0.1:" + mediaPort ||
            root["routing"]!["rules"]!.AsArray().Any(r => r!["outboundTag"]?.ToString() == "direct"))
            throw new ClientException("Не удалось изолировать локальный канал встречи.", false);
        return (local, json);
    }
}
