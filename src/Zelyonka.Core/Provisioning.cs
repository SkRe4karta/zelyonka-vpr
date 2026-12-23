using System.Formats.Tar;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Zelyonka.Core;

public sealed class DeployChoice
{
    public Engine Engine
    {
        get; set;
    }
    public string Name { get; set; } = "";
    public int Port { get; set; } = 51820;
    public string Subnet { get; set; } = "10.77.0.0/24";
    public string Dns { get; set; } = "1.1.1.1, 1.0.0.1";
    public int Mtu { get; set; } = 1380;
    public int Keepalive { get; set; } = 25;
    public bool UsePsk { get; set; } = true;
    public bool Awg20 { get; set; }
    public string AwgExtras { get; set; } = "";
    public Profile? GuestWire { get; set; }
    public RtcOptions? Meeting
    {
        get; set;
    }
}

internal sealed class NativeIngress
{
    public string Table { get; }
    public string Chain { get; }
    public string Marker => $"ingress={Table}/{Chain}";

    public NativeIngress(string target)
    {
        var m = Regex.Match(target, @"\A([a-zA-Z][a-zA-Z0-9_]{0,40})/([a-zA-Z][a-zA-Z0-9_]{0,40})\z");
        if (!m.Success)
            throw new ClientException("VPS не подтвердил имя входной цепочки nftables.");
        Table = m.Groups[1].Value;
        Chain = m.Groups[2].Value;
    }
}

public sealed class HostReport
{
    internal NativeIngress? Ingress { get; init; }
    public string Platform { get; init; } = "";
    public bool Forwarding
    {
        get; init;
    }
    public string[] Packages { get; init; } = [];
    public string[] Warnings { get; init; } = [];
    public string Summary(ProvisionPlan plan)
    {
        bool wire = plan.Kind != "rtc";
        return string.Join("\n", new[]{
            Platform+" · x86-64  /  systemd",
            $"Новая служба {plan.Profile.TunnelName}.service",
            plan.Profile.Protocol == WireConfig.Awg20Protocol ? "Формат AmneziaWG 2.0 · ядро amneziawg-go 3.1" : null,
            plan.Profile.Rtc is { Guest: true } g ? $"Гость Телемоста передаёт пакеты локальному WireGuard на 127.0.0.1:{g.WirePort}. Новый внешний порт не открывается." : null,
            "/etc/zelyonka-vpr/"+plan.Profile.TunnelName,
            wire?$"UDP {plan.Profile.Port} · {plan.Profile.Network}":$"Сервис — {plan.Profile.TypeLabel}. Убедитесь, что обе стороны могут войти во встречу.",
            wire?"Клиент добавит в iptables правила для входящего UDP на внешнем интерфейсе VPS, пересылки IPv4 и NAT.":null,
            wire && Ingress != null ? $"В nftables (inet {Ingress.Table} {Ingress.Chain}) служба откроет UDP {plan.Profile.Port} для всех IPv4-адресов. При остановке её правило удалится." : null,
            wire?"Правила в панели хостинга останутся без изменений.":null,
            wire&&!Forwarding?"Будет включена системная пересылка IPv4. Это влияет и на другие интерфейсы VPS.":null,
            Packages.Length>0?"Установка через apt — "+string.Join(", ",Packages)+". Пакеты сохранятся даже при откате.":null,
            "Существующие службы и конфигурации не заменяются."
        }.Where(l => l != null).Concat(Warnings));
    }
}

public sealed class ProvisionPlan
{
    public Profile Profile
    {
        get;
    }
    public string Kind => Profile.Engine switch { Engine.WireGuard => "wg", Engine.AmneziaWG => "awg", _ => "rtc" };
    private readonly string serverConfig;
    private readonly string? wireDigest;
    internal int Port => Kind == "rtc" ? Profile.Rtc!.Stats ? Profile.Rtc.StatsPort : 0 : Profile.Port;
    private ProvisionPlan(Profile client, string config, string? dependency = null)
    {
        Profile = client;
        wireDigest = dependency;
        serverConfig = config.Replace("\r\n", "\n");
        Profile.Managed = true;
        Profile.PendingInstall = true;
        Profile.ServiceDigest = ManagedService.Digest(serverConfig);
    }

    internal static (string Private, string Public) MakePair()
    {
        var key = new X25519PrivateKeyParameters(new SecureRandom());
        byte[] raw = key.GetEncoded();
        try
        {
            return (Convert.ToBase64String(raw), Convert.ToBase64String(key.GeneratePublicKey().GetEncoded()));
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }
    private static string NextKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    public static string DefaultExtras()
    {
        // Generated on the client for a new installation only. No options are guessed when importing a file.
        var headers = new List<string>();
        for (int i = 1; i <= 4; i++)
            headers.Add("H" + i + " = " + RandomNumberGenerator.GetInt32(i * 10000000, (i + 1) * 10000000));
        return "Jc = 4\nJmin = 40\nJmax = 100\nS1 = 32\nS2 = 48\nS3 = 16\nS4 = 20\n" +
            string.Join("\n", headers) + "\nRandomTrailers = true\nHeaderProtectionKey = " + NextKey();
    }

    public static string Awg20Extras()
    {
        // The pinned client and server accept the older UAPI subset. Give
        // every message type a non-overlapping interval, with no 3.x fields.
        var result = new StringBuilder("Jc = 4\nJmin = 40\nJmax = 100\nS1 = 16\nS2 = 16\nS3 = 16\nS4 = 16");
        for (int i = 1; i <= 4; i++)
        {
            int lo = RandomNumberGenerator.GetInt32(i * 10_000_000, (i + 1) * 10_000_000 - 1023);
            result.Append($"\nH{i} = {lo}-{lo + 1023}");
        }
        return result.ToString();
    }

    public static ProvisionPlan Prepare(Server server, DeployChoice input)
    {
        Validate.Text(input.Name, "Название");
        if (input.Awg20 && input.Engine != Engine.AmneziaWG)
            throw new ClientException("Формат 2.0 доступен только для AmneziaWG.");
        if (input.Engine == Engine.OlcRtc)
        {
            if (input.Meeting == null)
                throw new ClientException("Сначала укажите параметры встречи.");
            var rtc = RtcConfig.Create(input.Name, input.Meeting);
            rtc.ServerId = server.Id;
            if (input.Meeting.Guest)
                GuestChannel.RequirePair(rtc, input.GuestWire);
            return new ProvisionPlan(rtc, RtcConfig.Build(input.Meeting), input.Meeting.Guest ? input.GuestWire!.ServiceDigest : null);
        }
        if (input.Engine is not (Engine.WireGuard or Engine.AmneziaWG))
            throw new ClientException("Для этого типа автоматическая установка недоступна.");
        bool awg = input.Engine == Engine.AmneziaWG;
        var network = Networks.Parse(input.Subnet, true);
        if (network.PrefixLength != 24 || !new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16" }.Any(s => IPNetwork.Parse(s).Contains(network.BaseAddress)))
            throw new ClientException("Для новой установки выберите частную подсеть IPv4 с префиксом /24.");
        string prefix = network.BaseAddress.ToString()[..^1];
        int port = Validate.Number(input.Port.ToString(), "UDP-порт", 1024, 65535);
        int mtu = Validate.Number(input.Mtu.ToString(), "MTU", 1280, 1500);
        int keep = Validate.Number(input.Keepalive.ToString(), "Keepalive", 0, 65535);
        string dns = string.Join(", ", Validate.Dns(input.Dns));
        if (!Validate.Dns(dns).Any(ip => !ip.Contains(':')))
            throw new ClientException("Эта установка VPS требует DNS IPv4.");
        var host = MakePair();
        var local = MakePair();
        var psk = input.UsePsk ? NextKey() : "";
        string extras = awg ? input.AwgExtras?.Trim() ?? "" : "";
        if (awg && extras.Length == 0)
            extras = input.Awg20 ? Awg20Extras() : DefaultExtras();
        if (extras.Contains('[') || extras.Contains(']') || extras.Contains('\0'))
            throw new ClientException("В блок дополнительных полей вставьте только параметры AmneziaWG.");
        string client = $"""
            [Interface]
            PrivateKey = {local.Private}
            Address = {prefix}2/32
            MTU = {mtu}
            DNS = {dns}
            {extras}

            [Peer]
            PublicKey = {host.Public}
            {(input.UsePsk ? "PresharedKey = " + psk : "")}
            Endpoint = {Validate.Endpoint(server.Endpoint, port)}
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = {keep}
            """;
        var config = WireConfig.Parse(client);
        if (config.Interface.Keys.Any(k => k is "Table" or "ListenPort") ||
            config.Interface["DNS"] != dns || config.Interface["Address"] != prefix + "2/32" ||
            (awg && !config.Amnezia))
            throw new ClientException("Проверьте дополнительные поля AmneziaWG.");
        var profile = config.CreateProfile(input.Name, awg);
        if (input.Awg20)
        {
            config.RequireAwg20();
            profile.Protocol = WireConfig.Awg20Protocol;
        }
        profile.ServerId = server.Id;
        profile.UseServerAddress = true;
        profile.Network = network.ToString();
        static string Hex(string key) => Convert.ToHexStringLower(Convert.FromBase64String(key));
        string peerConfig = awg ? string.Join('\n', new[]{
            "private_key="+Hex(host.Private),"listen_port="+port
        }.Concat(config.AmneziaOptions()).Concat(new[]{"public_key="+Hex(local.Public),
            input.UsePsk?"preshared_key="+Hex(psk):"","allowed_ip="+prefix+"2/32"}).Where(x => x != "")) :
            $"""
            [Interface]
            PrivateKey = {host.Private}
            ListenPort = {port}

            [Peer]
            PublicKey = {local.Public}
            {(input.UsePsk ? "PresharedKey = " + psk : "")}
            AllowedIPs = {prefix}2/32
            """;
        return new ProvisionPlan(profile, peerConfig + "\n");
    }

    internal static string Resource(string name)
    {
        using var stream = typeof(ProvisionPlan).Assembly.GetManifestResourceStream("Zelyonka.Core.Deploy." + name)
            ?? throw new ClientException("Не найден ресурс установщика.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Replace("\r\n", "\n");
    }

    public HostReport Review(string text)
    {
        var rows = text.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        string Get(string name) => rows.FirstOrDefault(x => x.StartsWith(name + "=", StringComparison.Ordinal))?[(name.Length + 1)..].Trim() ?? "";
        if (Get("zv") != "checked" || Get("platform") is not ("ubuntu 22.04" or "ubuntu 24.04" or "ubuntu 26.04" or "debian 12" or "debian 13"))
            throw new ClientException("Проверка VPS не вернула подтверждение.");
        if (Kind != "rtc")
        {
            if (Get("forward") is not ("0" or "1") || rows.Count(l => l.StartsWith("forward=")) != 1)
                throw new ClientException("VPS не подтвердил режим пересылки IPv4. Установка остановлена.");
            var net = Networks.Parse(Profile.Network);
            foreach (string route in rows.Where(l => l.StartsWith("route=")))
            {
                var other = Networks.Parse(route[6..]);
                if (other.PrefixLength != 0 && Networks.Intersects(net, other))
                    throw new ClientException("Подсеть пересекается с сетью VPS. Укажите другую подсеть.");
            }
        }
        if (rows.Count(l => l.StartsWith("packages=")) != 1)
            throw new ClientException("Отсутствует список пакетов VPS.");
        var missing = Validate.List(Get("packages")).Distinct().ToArray();
        if (missing.Any(s => s is not ("iptables" or "wireguard-tools" or "python3-minimal" or "python3")))
            throw new ClientException("Сервер запросил неизвестный пакет.");
        var targets = rows.Where(l => l.StartsWith("ingress=", StringComparison.Ordinal)).ToArray();
        if (targets.Length > 1 || Kind == "rtc" && targets.Length != 0)
            throw new ClientException("VPS вернул неожиданные настройки входного фильтра.");
        var ingress = targets.Length == 0 ? null : new NativeIngress(Get("ingress"));
        var notices = new List<string>();
        if (Get("panel") == "yes")
            notices.Add("Активна панель x-ui. Её настройки и службы сохранятся.");
        if (Get("filter") == "drop")
            notices.Add("Пересылка по умолчанию заблокирована. Более ранние правила могут ограничить работу VPN.");
        if (Get("docker") == "yes")
            notices.Add("Обнаружен Docker. Его цепочки могут ограничить пересылку.");
        if (Get("firewall") != "")
            notices.Add("На VPS работает файрвол. Его политика остаётся без изменений.");
        return new HostReport { Platform = Get("platform"), Forwarding = Get("forward") == "1", Ingress = ingress, Packages = missing, Warnings = notices.ToArray() };
    }

    private string Unit()
    {
        string id = Profile.TunnelName, dir = "/etc/zelyonka-vpr/" + id;
        // A reboot may start both units. Order the guest after its peer without
        // allowing it to start or stop a WireGuard service on the user's behalf.
        string after = Profile.Rtc is { Guest: true, WireProfileId: Guid peer } ?
            " zv" + peer.ToString("N")[..13] + ".service" : "";
        string run = Kind switch
        {
            "rtc" => $"""
                Type=simple
                DynamicUser=yes
                RuntimeDirectory={id}
                LoadCredential=config:{dir}/config
                BindReadOnlyPaths={dir}/engine:/run/{id}/engine
                ExecStart=/run/{id}/engine %d/config
                ProtectSystem=strict
                ProtectHome=yes
                PrivateDevices=yes
                Restart={(Profile.Rtc!.Guest ? "on-failure" : "always")}
                RestartSec={(Profile.Rtc.Guest ? 10 : 5)}
                KillSignal=SIGTERM
                TimeoutStopSec=10s
                """,
            "awg" => $"""
                Type=simple
                ExecStartPre=/bin/sh {dir}/network check
                ExecStart={dir}/engine -f {id}
                ExecStartPost=/bin/sh {dir}/network up
                ExecStopPost=/bin/sh {dir}/network down
                Restart=on-failure
                RestartSec=10
                """,
            _ => $"""
                Type=oneshot
                RemainAfterExit=yes
                ExecStartPre=/bin/sh {dir}/network check
                ExecStart=/bin/sh {dir}/network up
                ExecStopPost=/bin/sh {dir}/network down
                """
        };
        return $"""
            [Unit]
            Description={ClientProduct.Title} {id}
            After=network-online.target{after}
            Wants=network-online.target

            [Service]
            UMask=0077
            NoNewPrivileges=yes
            PrivateTmp=yes
            StandardOutput=null
            StandardError=null
            {run}

            [Install]
            WantedBy=multi-user.target
            """ + "\n";
    }

    internal static string NetworkScript(Profile profile, bool forwarding, bool ingress = false)
    {
        var network = Networks.Parse(profile.Network, true);
        // Keep the plain and extended hooks byte-compatible with the repair
        // operation for installations made by older releases.
        const string hook = "python3 -I \"$folder/ingress.py\" \"$op\" \"$unit\" \"$wan\" \"$port\"\n";
        return Resource("network.sh").Replace("@INGRESS@", ingress ? hook : "")
            .Replace("@UNIT@", profile.TunnelName).Replace("@NET@", network.ToString())
            .Replace("@NETCHECK@", Resource("net-check.awk").Trim())
            .Replace("@GATEWAY@", network.BaseAddress.ToString()[..^1] + "1")
            .Replace("@PORT@", Validate.Port(profile.Port.ToString()).ToString()).Replace("@MTU@", profile.Mtu!.Value.ToString())
            .Replace("@KIND@", profile.Engine == Engine.WireGuard ? "wg" : "awg").Replace("@FORWARD@", forwarding ? "0" : "1");
    }

    internal byte[] Package(CoreKit kit, HostReport report)
    {
        string id = Profile.TunnelName;
        using var result = new MemoryStream();
        using (var archive = new TarWriter(result, TarEntryFormat.Ustar, true))
        {
            void Entry(string name, Stream content)
            {
                archive.WriteEntry(new UstarTarEntry(TarEntryType.RegularFile, name) { DataStream = content });
            }
            void TextEntry(string name, string text)
            {
                using var buffer = new MemoryStream(Encoding.UTF8.GetBytes(text.Replace("\r\n", "\n")));
                Entry(name, buffer);
            }
            TextEntry("config", serverConfig);
            TextEntry("owner", Profile.Id.ToString("N") + "\n");
            TextEntry("unit", Unit());
            if (Kind is "rtc" or "awg")
            {
                var serverCore = Profile.Rtc?.Guest == true ? CoreKit.GuestServer : CoreKit.RtcServer;
                using var binary = kit.OpenVerified(Kind == "rtc" ? serverCore : CoreKit.AwgServer);
                Entry("engine", binary);
            }
            if (Kind == "awg")
                TextEntry("apply.py", Resource("apply.py"));
            if (Kind != "rtc")
            {
                if (report.Ingress is { } target)
                    TextEntry("ingress.py", RemoteHost.IngressScript(target.Table, target.Chain));
                TextEntry("network", NetworkScript(Profile, report.Forwarding, report.Ingress != null));
            }
        }
        var payload = result.ToArray();
        CryptographicOperations.ZeroMemory(result.GetBuffer());
        return payload;
    }

    internal string CheckCommand()
    {
        if (Profile.Rtc is not { Guest: true } guest)
            return RemoteHost.Script("check.sh", Profile.TunnelName, Kind, Port.ToString());
        if (guest.WireProfileId is not Guid peer || wireDigest?.Length != 64 ||
            ManagedService.Config(guest) != serverConfig)
            throw new ClientException("Сначала сверьте профиль WireGuard и параметры встречи.");
        return RemoteHost.Script("check.sh", Profile.TunnelName, Kind, Port.ToString(), peer.ToString("N"),
            guest.WirePort.ToString(), wireDigest);
    }
    internal string InstallCommand(byte[] data, HostReport approved) => RemoteHost.Script("install.sh", [Profile.TunnelName,Kind,
        Convert.ToHexStringLower(SHA256.HashData(data)),approved.Forwarding?"0":"1",Port.ToString(),..approved.Packages])
        .Replace("@APPROVED_INGRESS@", approved.Ingress?.Marker ?? "");
}
