using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace Zelyonka.Core;

public sealed class LocalBridge(int port, string user, string password)
{
    public int Port { get; } = Validate.Port(port.ToString());
    public string User { get; } = Validate.Text(user, "Пользователь", 64);
    public string Password { get; } = Validate.Text(password, "Пароль", 128);
    public static LocalBridge Ephemeral(int port) => new(port, "zv", Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24)));
}

public static class RtcConfig
{
    // Applied only to a new Telemost profile or on explicit request. Changing
    // persisted defaults would also change the digest of deployed profiles.
    public static void ApplyOlcbox(RtcOptions options, bool rotate)
    {
        if (options.Service != ServiceKind.Telemost || options.Transport is not (RtcTransport.Vp8 or RtcTransport.Sei))
            throw new ClientException("Выберите VP8 или SEI в Телемосте.");
        options.Frames = 60;
        options.BatchSize = 64;
        options.PingInterval = 10;
        options.Timeout = 5;
        options.Failures = 3;
        options.SessionMinutes = rotate ? 360 : 0;
    }

    public static string NewKey() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    public static string NormalizeRoom(ServiceKind service, string input)
    {
        string raw = Validate.Text(input, "Встреча", 1024);
        static bool ValidId(string id) => id.Length is >= 3 and <= 160 &&
            id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
        if (service != ServiceKind.Jitsi && ValidId(raw))
            return raw;
        if (!raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || raw.Contains('\\') || raw.Contains('%') ||
            raw.Contains("..") || raw.Contains("/./") || !Uri.TryCreate(raw, UriKind.Absolute, out var uri) ||
            uri.UserInfo.Length != 0 || !uri.IsDefaultPort || uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.IsLoopback)
            throw new ClientException("Нужна ссылка HTTPS на встречу без дополнительных параметров.");
        string host = Validate.Host(uri.IdnHost);
        string[] parts = uri.AbsolutePath.TrimEnd('/').Split('/');
        string id = parts[^1];
        if (!ValidId(id))
            throw new ClientException("Проверьте идентификатор встречи.");
        return service switch
        {
            ServiceKind.Telemost when host == "telemost.yandex.ru" && parts is ["", "j", _] => id,
            ServiceKind.Jitsi when parts is ["", _] && host.Contains('.') &&
                (!IPAddress.TryParse(host, out var address) || Networks.IsPublic(address)) => "https://" + host + "/" + id,
            ServiceKind.WbStream when host == "stream.wb.ru" && parts is ["", "meet", _] => id,
            ServiceKind.Telemost => throw new ClientException("Нужен ID или ссылка участника https://telemost.yandex.ru/j/…"),
            ServiceKind.WbStream => throw new ClientException("Вставьте идентификатор комнаты WB Stream."),
            _ => throw new ClientException("Укажите ссылку HTTPS на комнату Jitsi Meet.")
        };
    }

    public static void Check(RtcOptions o)
    {
        if (!Enum.IsDefined(o.Service) || !Enum.IsDefined(o.Transport))
            throw new ClientException("Неизвестный сервис или канал.");
        o.Room = NormalizeRoom(o.Service, o.Room);
        o.Key = o.Key.Trim().ToLowerInvariant();
        if (o.Key.Length != 64 || !o.Key.All(char.IsAsciiHexDigit) || o.Key.All(x => x == '0'))
            throw new ClientException("Нужен общий ключ olcRTC из 64 шестнадцатеричных символов.");
        if (o.Guest)
        {
            if (o.Service != ServiceKind.Telemost || o.WireProfileId is not Guid id || id == Guid.Empty ||
                o.WirePort is < 1024 or > 65535)
                throw new ClientException("Выберите профиль WireGuard, установленный на этом VPS.");
            if (!o.Udp || o.Frames is < 10 or > 60 || o.BatchSize is < 1 or > 16 ||
                o.ServerIceAddress.Length != 0 || o.Stats || o.MaxPayload != 0 || o.SessionMinutes != 0)
                throw new ClientException("Для Телемоста с WireGuard нужны UDP, 10–60 кадров/с и пакет от 1 до 16. Дополнительные параметры olcRTC отключены.");
            return;
        }
        if (o.WireProfileId != null || o.WirePort != 0)
            throw new ClientException("Привязка WireGuard доступна только в режиме Телемост + WireGuard.");
        if (o.Transport == RtcTransport.DataChannel && o.Service == ServiceKind.WbStream)
            throw new ClientException("Для этого сервиса выберите канал VP8 или SEI.");
        var ep = Validate.ParseEndpoint(o.Resolver);
        if (!IPAddress.TryParse(ep.Host, out _))
            throw new ClientException("Для DNS ядра нужен IP и порт.");
        o.Resolver = Validate.Endpoint(ep.Host, ep.Port);
        if (o.ServerIceAddress.Length != 0)
        {
            if (!IPAddress.TryParse(Validate.Host(o.ServerIceAddress), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
                IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.GetAddressBytes()[0] >= 224)
                throw new ClientException("Укажите локальный IPv4 сетевого интерфейса VPS для ICE.");
            o.ServerIceAddress = ip.ToString();
        }
        Validate.Number(o.Frames.ToString(), "Частота кадров", 1, 120);
        Validate.Number(o.BatchSize.ToString(), "Размер пакета", 1, 256);
        Validate.Number(o.PingInterval.ToString(), "Интервал", 1, 300);
        Validate.Number(o.Timeout.ToString(), "Ожидание", 1, 300);
        Validate.Number(o.Failures.ToString(), "Пропуски", 1, 20);
        Validate.Number(o.UdpFlows.ToString(), "Потоки UDP", 1, 16384);
        Validate.Number(o.SessionMinutes.ToString(), "Сеанс", 0, 10080);
        if (o.MaxPayload != 0)
            Validate.Number(o.MaxPayload.ToString(), "Размер сообщения", 256, 65535);
        if (o.Stats)
            Validate.Number(o.StatsPort.ToString(), "Порт статистики", 1024, 65535);
    }

    public static Profile Create(string name, RtcOptions o)
    {
        Check(o);
        return new Profile { Name = Validate.Text(name, "Название"), Protocol = "olcRTC", Engine = Engine.OlcRtc, Rtc = o };
    }

    // JSON is a subset of YAML. Encoding values as JSON never admits user-supplied YAML keys or aliases.
    public static string Build(RtcOptions o, LocalBridge? client = null)
    {
        Check(o);
        if (o.Guest)
        {
            if (client?.Port is < 1024)
                throw new ClientException("Для локального канала нужен свободный порт от 1024.");
            return JsonSerializer.Serialize(new
            {
                protocol = "zv-guest-wg-1",
                mode = client == null ? "srv" : "cnc",
                auth = new { provider = "telemost" },
                room = new { id = o.Room },
                crypto = new { key = o.Key },
                wire = new { port = client?.Port ?? o.WirePort },
                video = new { fps = o.Frames, batch = o.BatchSize }
            });
        }
        var net = new Dictionary<string, string>
        {
            ["transport"] = o.Transport switch
            {
                RtcTransport.Vp8 => "vp8channel",
                RtcTransport.Sei => "seichannel",
                RtcTransport.Video or RtcTransport.VideoTile => "videochannel",
                RtcTransport.DataChannel => "datachannel",
                _ => throw new ClientException("Неизвестный канал olcRTC.")
            },
            ["dns"] = o.Resolver
        };
        bool server = client == null;
        if (server && o.ServerIceAddress.Length != 0)
            net["ice_local_ip"] = o.ServerIceAddress;
        var body = new Dictionary<string, object>
        {
            ["mode"] = server ? "srv" : "cnc",
            ["auth"] = new { provider = o.Service switch { ServiceKind.Telemost => "telemost", ServiceKind.Jitsi => "jitsi", _ => "wbstream" } },
            ["room"] = new { id = o.Room },
            ["crypto"] = new { key = o.Key },
            ["net"] = net,
            ["debug"] = false,
            ["liveness"] = new { interval = o.PingInterval + "s", timeout = o.Timeout + "s", failures = o.Failures },
            ["udp"] = new { enabled = o.Udp, max_flows = o.UdpFlows },
            ["traffic"] = new { max_payload_size = o.MaxPayload }
        };
        if (o.Transport == RtcTransport.Vp8)
            body["vp8"] = new
            {
                fps = o.Frames,
                batch_size = o.BatchSize
            };
        if (o.Transport == RtcTransport.Sei)
            body["sei"] = new
            {
                fps = o.Frames,
                batch_size = o.BatchSize,
                fragment_size = 900,
                ack_timeout_ms = 2000
            };
        // The two native video presets must agree at both ends.
        if (o.Transport is RtcTransport.Video or RtcTransport.VideoTile)
        {
            bool tile = o.Transport == RtcTransport.VideoTile;
            body["video"] = new
            {
                width = tile ? 1080 : 1920, height = 1080, fps = o.Frames,
                codec = tile ? "tile" : "qrcode", qr_size = 0, qr_recovery = "low", tile_module = 4, tile_rs = 20
            };
        }
        if (client != null)
            body["socks"] = new
            {
                host = "127.0.0.1",
                port = client.Port,
                user = client.User,
                pass = client.Password
            };
        if (server && o.Stats)
            body["stats"] = new
            {
                listen = "127.0.0.1:" + o.StatsPort
            };
        if (o.SessionMinutes != 0)
            body["lifecycle"] = new
            {
                max_session_duration = o.SessionMinutes + "m"
            };
        return JsonSerializer.Serialize(body, new JsonSerializerOptions { WriteIndented = true });
    }
}
