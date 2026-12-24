using System.Text.Json;
using System.Text.Json.Serialization;

namespace Zelyonka.Core;

public enum Engine
{
    Xray, WireGuard, AmneziaWG, OlcRtc
}
public enum TrafficMode
{
    All, Except, Only
}
public enum FailPolicy
{
    Selective, Strict, Off
}
public enum PathChoice
{
    Tunnel, Direct, Block
}
public enum RuleKind
{
    Application, Domain, DomainTree, Network
}
public enum AccessMode
{
    Adapter, SystemProxy, LocalProxy
}
public enum TunDriver
{
    Xray, SingBox, Tun2Proxy
}
public enum ServiceKind
{
    Telemost, Jitsi, WbStream
}
public enum RtcTransport
{
    Vp8, DataChannel, Sei, Video, TelemostWireGuard, VideoTile
}
public enum LoginKind
{
    Key, Password
}
public enum Theme
{
    System, Light, Dark
}

public sealed class ClientState
{
    public int Version { get; set; } = 1;
    public List<Profile> Profiles { get; set; } = [];
    public List<AccessUser> Users { get; set; } = [];
    public List<Subscription> Subscriptions { get; set; } = [];
    public List<NamedDomainList> DomainLists { get; set; } = [];
    public List<Server> Servers { get; set; } = [];
    public RoutingPolicy Rules { get; set; } = new();
    public Preferences Settings { get; set; } = new();
    public Dictionary<int, Guid> Selected { get; set; } = [];
    public Profile? Pick(int tab)
    {
        Guid selected = Selected.GetValueOrDefault(tab);
        Profile? first = null;
        int best = -1;
        foreach (var profile in Profiles)
        {
            if (profile.Tab != tab || profile.Archived) continue;
            if (profile.Id == selected) return profile;
            int priority = (tab == 1 && profile.Managed ? 2 : 0) + (profile.Favorite ? 1 : 0);
            if (priority <= best) continue;
            best = priority;
            first = profile;
        }
        return first;
    }
    public void Add(Profile profile)
    {
        Profiles.Add(profile);
        Selected[profile.Tab] = profile.Id;
    }
    public RoutingPolicy Policy(Profile p) => SubscriptionPolicy.Resolve(this, p);
    public T Copy<T>(T obj)
    {
        if (typeof(T) == typeof(Profile) && obj is Profile profile)
            return (T)(object)profile.CopyForEdit();
        if (typeof(T) == typeof(ClientState) && obj is ClientState state && state.Profiles != null)
        {
            // A UI edit takes a snapshot of the entire state. Do not encode
            // thousands of immutable outbound strings (and secrets) to JSON.
            var shell = (ClientState)state.MemberwiseClone();
            shell.Profiles = [];
            var copy = CopyJson(shell);
            copy.Profiles = state.Profiles.ConvertAll(p => p?.CopyForEdit()!);
            return (T)(object)copy;
        }
        return CopyJson(obj);
    }

    internal static T CopyJson<T>(T obj)
    {
        var buffer = JsonSerializer.SerializeToUtf8Bytes(obj);
        try
        {
            return JsonSerializer.Deserialize<T>(buffer)!;
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer); }
    }
}

public sealed class Preferences
{
    public bool TableLayout { get; set; }
    public bool Expanded
    {
        get; set;
    }
    public Theme Theme
    {
        get; set;
    }
    public bool Advanced
    {
        get; set;
    }
    public bool TrayOnClose { get; set; } = true;
    public bool CheckAppUpdates { get; set; } = true;
    public DateTimeOffset? LastAppCheck { get; set; }
    public bool ConnectAtLaunch { get; set; }
    public int LastProtocolTab { get; set; }
    public bool SkipConnectPrompt { get; set; }
    public bool ShowNotifications { get; set; } = true;
    public bool AutoReconnect { get; set; } = true;
    public bool AllowLan
    {
        get; set;
    }
    public bool UseIPv6 { get; set; } = true;
    public int ReconnectLimit { get; set; } = 3;
    public int SshTimeout { get; set; } = 15;
    public int DownloadTimeout { get; set; } = 20;
    public int LocalPort { get; set; } = 10808;
    public bool ProxyUdp { get; set; } = true;
    public bool ProxyAuthentication
    {
        get; set;
    }
    public string ProxyUser { get; set; } = "zelyonka";
    public string ProxyPassword { get; set; } = "";
    public string DefaultDns { get; set; } = "1.1.1.1, 1.0.0.1";
    public string GlobalDns { get; set; } = "";
    public string UpstreamInterface { get; set; } = "auto";
    public string YandexClientId { get; set; } = "";
    public AccessMode DefaultAccess
    {
        get; set;
    }
    public ServiceKind DefaultService
    {
        get; set;
    }
    public bool DefaultRtcUdp
    {
        get; set;
    }
    public string RtcDns { get; set; } = "1.1.1.1:53";
    public int DefaultMtu { get; set; } = 1420;
    public int DefaultAwgMtu { get; set; } = 1380;
    public bool DefaultSniff
    {
        get; set;
    }
    public bool DefaultBlockQuic
    {
        get; set;
    }
    public string DefaultStrategy { get; set; } = "AsIs";
    public int DefaultKeepalive { get; set; } = 25;
    public bool DefaultPsk { get; set; } = true;
    public int SubscriptionHours { get; set; } = 24;
    public bool AutoRefreshNew { get; set; } = true;
    public void InitializeNew(Profile p)
    {
        p.Access = DefaultAccess;
        if (p.Engine != Engine.Xray)
            return;
        p.SniffRoutes = DefaultSniff;
        p.BlockQuic = DefaultBlockQuic;
        p.DomainStrategy = DefaultStrategy;
    }
    public bool MaskHosts { get; set; } = true;
    public bool MaskImports { get; set; } = true;
    public bool ClearPastedSecrets
    {
        get; set;
    }
    public bool ShowFavoritesFirst { get; set; } = true;
    public bool MinimizeOnConnect
    {
        get; set;
    }
    public int LastTab
    {
        get; set;
    }
}

public sealed class Profile
{
    // Apart from these three optional objects, a Profile holds only value
    // types and immutable strings. Regression.ValidateClones checks the list.
    internal Profile CopyForEdit() =>
        Rtc == null && PendingMeeting == null && CustomRules == null
            ? (Profile)MemberwiseClone()
            : ClientState.CopyJson(this);

    public Guid Id { get; set; } = Guid.NewGuid();
    public Engine Engine
    {
        get; set;
    }
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port
    {
        get; set;
    }
    public string Protocol { get; set; } = "";
    // Canonical sanitized outbound JSON or validated native tunnel configuration.
    public string Payload { get; set; } = "";
    public bool Favorite
    {
        get; set;
    }
    public bool Archived
    {
        get; set;
    }
    public bool ArchivedByUser
    {
        get; set;
    }
    public bool UseServerAddress
    {
        get; set;
    }
    public bool Managed
    {
        get; set;
    }
    public bool PendingInstall
    {
        get; set;
    }
    public string ServiceDigest { get; set; } = "";
    public MeetingChange? PendingMeeting
    {
        get; set;
    }
    public bool ServiceRunning
    {
        get; set;
    }
    public DateTimeOffset? ServiceLastChecked
    {
        get; set;
    }
    public string Network { get; set; } = "";
    public Guid? ServerId
    {
        get; set;
    }
    public Guid? SubscriptionId
    {
        get; set;
    }
    public string SourceId { get; set; } = "";
    public string Alias { get; set; } = "";
    public string Region { get; set; } = "";
    public string City { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Dns { get; set; } = "";
    public int? Mtu
    {
        get; set;
    }
    public AccessMode Access { get; set; } = AccessMode.Adapter;
    public TunDriver Driver { get; set; }
    public bool LocalResolver { get; set; }
    public bool WireWebCompatibility { get; set; } = true;
    [JsonIgnore] public bool WireTcpFallback => Access == AccessMode.Adapter &&
        Engine is Engine.WireGuard or Engine.AmneziaWG && WireWebCompatibility;
    [JsonIgnore] public bool TelemostVp8 => Engine == Engine.OlcRtc &&
        Rtc is { Service: ServiceKind.Telemost, Transport: RtcTransport.Vp8 };
    [JsonIgnore] public bool RejectClientQuic => BlockQuic || WireTcpFallback || TelemostVp8;
    [JsonIgnore] public bool SeparateTun => Access == AccessMode.Adapter && Driver != TunDriver.Xray;
    public bool Mux
    {
        get; set;
    }
    public int MuxConcurrency { get; set; } = 8;
    public bool FragmentTls { get; set; }
    public int FragmentBytes { get; set; } = 128;
    public int FragmentDelayMs { get; set; } = 1;
    public int TcpKeepAlive
    {
        get; set;
    }
    public bool BlockQuic
    {
        get; set;
    }
    public bool NodeTcpOnly
    {
        get; set;
    }
    public bool RouteOnly { get; set; } = true;
    public bool GuestRecoveryDns { get; set; } = true;
    public bool UseTcpDns
    {
        get; set;
    }
    public bool DisableDnsCache
    {
        get; set;
    }
    public int DnsTimeout { get; set; } = 5;
    public string DnsHttps { get; set; } = "";
    public string SplitDns { get; set; } = "";
    public string QueryStrategy { get; set; } = "UseIP";
    public bool SniffRoutes
    {
        get; set;
    }
    public string DomainStrategy { get; set; } = "AsIs";
    public RtcOptions? Rtc
    {
        get; set;
    }
    public RoutingPolicy? CustomRules
    {
        get; set;
    }
    public DateTimeOffset Created { get; set; } = DateTimeOffset.UtcNow;
    [JsonIgnore] public int Tab => Engine switch { Engine.Xray => 0, Engine.OlcRtc => 2, _ => 1 };
    [JsonIgnore] public string Title => string.IsNullOrWhiteSpace(Alias) ? Name : Alias;
    [JsonIgnore] public string TunnelName => "zv" + Id.ToString("N")[..13];
    [JsonIgnore]
    public string TypeLabel => Engine switch
    {
        Engine.Xray => Protocol == "hysteria" ? "Hysteria 2" : Protocol.ToUpperInvariant(),
        Engine.OlcRtc => Rtc?.ProviderLabel ?? "olcRTC",
        Engine.AmneziaWG => Protocol == WireConfig.Awg20Protocol ? "AmneziaWG 2.0" : "AmneziaWG 3.1",
        _ => "WireGuard"
    };
}

public sealed class Subscription
{
    // A user label such as "VPN: 東京" is not a URI. If a link was pasted into
    // the label, identify the subscription by the actual site, never its path.
    [JsonIgnore]
    public string DisplayName
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(Name) && !Name.Contains("://", StringComparison.Ordinal)) return Name;
            return Uri.TryCreate(Url, UriKind.Absolute, out var address) && address.Scheme == "https" && address.Host.Length != 0
                ? address.IdnHost : "Подписка";
        }
    }

    // Keep approval on the feed. A rotated or newly added node inherits it
    // without modifying the user's per-profile DNS and rule overrides.
    public PolicyProposal? Policy { get; set; }
    public bool PolicyEnabled { get; set; } = true;
    public DateTimeOffset? PolicyAccepted { get; set; }
    public bool Favorite { get; set; }
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public int RefreshHours { get; set; } = 24;
    public int? SuggestedRefreshHours
    {
        get; set;
    }
    public bool AutoUpdate
    {
        get; set;
    }
    public string UserAgent { get; set; } = ClientProduct.Agent;
    public string Filter { get; set; } = "";
    public string? PendingPolicy
    {
        get; set;
    }
    public string? ReviewedDigest
    {
        get; set;
    }
    public DateTimeOffset? LastSuccess
    {
        get; set;
    }
    public List<RefreshEntry> History { get; set; } = [];
    public DateTimeOffset? Expires
    {
        get; set;
    }
    public long? UsedBytes
    {
        get; set;
    }
    public long? TotalBytes
    {
        get; set;
    }
}

public sealed class Server
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string Address { get; set; } = "";
    public string EndpointOverride { get; set; } = "";
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "root";
    public LoginKind Login
    {
        get; set;
    }
    public string KeyPath { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string LastPlatform { get; set; } = "";
    public DateTimeOffset? VerifiedAt
    {
        get; set;
    }
    [JsonIgnore] public string Endpoint => string.IsNullOrEmpty(EndpointOverride) ? Address : EndpointOverride;
}

public sealed class RtcOptions
{
    // The relationship is local. No copy of the peer's private key is saved here.
    public Guid? WireProfileId { get; set; }
    public int WirePort { get; set; }
    [JsonIgnore] public bool Guest => Transport == RtcTransport.TelemostWireGuard;
    public ServiceKind Service { get; set; } = ServiceKind.Telemost;
    public string Room { get; set; } = "";
    public string Key { get; set; } = "";
    public RtcTransport Transport
    {
        get; set;
    }
    public int Frames { get; set; } = 30;
    public int BatchSize { get; set; } = 64;
    public bool Udp
    {
        get; set;
    }
    public int UdpFlows { get; set; } = 1024;
    public int PingInterval { get; set; } = 10;
    public int Timeout { get; set; } = 15;
    public int Failures { get; set; } = 4;
    public string Resolver { get; set; } = "1.1.1.1:53";
    public int SessionMinutes
    {
        get; set;
    }
    public int MaxPayload
    {
        get; set;
    }
    public string ServerIceAddress { get; set; } = "";
    public bool Stats
    {
        get; set;
    }
    public int StatsPort { get; set; } = 18808;
    [JsonIgnore]
    public string ProviderLabel => Service switch
    {
        ServiceKind.Telemost when Guest => "Телемост + WireGuard",
        ServiceKind.Telemost => "Яндекс Телемост",
        ServiceKind.Jitsi => "Jitsi Meet",
        _ => "WB Stream"
    };
}

public class ClientException(string message, bool canRetry = true) : Exception(message)
{
    public bool CanRetry { get; } = canRetry;
}
