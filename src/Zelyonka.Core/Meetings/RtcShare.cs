using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

// olcRTC URI v1 is a client convention, not a URL to be opened or fetched.
// Only the fields required by a client cross the boundary. SSH, ICE, listeners,
// the local resolver and the names of people in the cabinet stay on this PC.
public static class RtcShare
{
    public const int Limit = 16 * 1024;
    private const string Prefix = "olcrtc://";
    private static ClientException Invalid() => new("Проверьте ссылку olcrtc:// или клиентский файл olcRTC с одним ключом.");

    private static RtcOptions Client(RtcOptions source)
    {
        if (source.Guest) throw new ClientException("Для этого подключения нужен связанный профиль WireGuard.");
        var copy = new ClientState().Copy(source);
        copy.Stats = false;
        copy.ServerIceAddress = "";
        copy.Resolver = new RtcOptions().Resolver;
        RtcConfig.Check(copy);
        return copy;
    }

    public static string Configuration(RtcOptions source) =>
        RtcConfig.Build(Client(source), LocalBridge.Ephemeral(10808));

    // olcbox LocationConfig has one key. It has no representation for server
    // credentials, the personal DNS override, limits or a guest WireGuard peer.
    public static bool CanShareOlcbox(RtcOptions o) => o.Transport switch
    {
        RtcTransport.Vp8 => o.BatchSize is >= 1 and <= 64,
        RtcTransport.Sei => o.Service != ServiceKind.Jitsi && o.Frames == 60 && o.BatchSize == 64,
        RtcTransport.DataChannel => o.Service == ServiceKind.Jitsi,
        _ => false
    };

    public static string OlcboxLocation(RtcOptions source)
    {
        var o = Client(source);
        if (!CanShareOlcbox(o)) throw Invalid();
        return JsonSerializer.Serialize(new
        {
            id = o.Room, key = o.Key,
            bypass_provider = o.Service switch
            {
                ServiceKind.Telemost => "telemost", ServiceKind.Jitsi => "jitsi", _ => "wbstream"
            },
            transport = o.Transport switch
            {
                RtcTransport.Vp8 => "vp8channel", RtcTransport.Sei => "seichannel", _ => "datachannel"
            },
            vp8_fps = o.Frames, vp8_batch = o.BatchSize
        });
    }

    private static JsonObject FromOlcbox(JsonObject doc)
    {
        if (doc.Any(f => f.Key is not ("name" or "id" or "key" or "bypass_provider" or "transport" or
            "vp8_fps" or "vp8_batch" or "dns_server") || f.Value is not JsonValue)) throw Invalid();
        string? Value(string key) => doc[key]?.GetValue<string>();
        string provider = Value("bypass_provider") ?? "wbstream";
        string transport = Value("transport") ?? "vp8channel";
        if (transport is not ("vp8channel" or "seichannel" or "datachannel") ||
            transport == "datachannel" && provider != "jitsi" ||
            transport == "seichannel" && provider == "jitsi") throw Invalid();
        return new JsonObject
        {
            ["mode"] = "cnc",
            ["room"] = new JsonObject { ["id"] = Value("id") },
            ["crypto"] = new JsonObject { ["key"] = Value("key") },
            ["auth"] = new JsonObject { ["provider"] = provider },
            ["net"] = new JsonObject { ["transport"] = transport },
            ["vp8"] = new JsonObject { ["fps"] = Value("vp8_fps") ?? "60", ["batch_size"] = Value("vp8_batch") ?? "64" },
            ["sei"] = new JsonObject { ["fps"] = "60", ["batch_size"] = "64" }
        };
    }

    public static string Link(RtcOptions source)
    {
        var o = Client(source);
        string provider = o.Service switch
        {
            ServiceKind.Telemost => "telemost",
            ServiceKind.Jitsi => "jitsi",
            ServiceKind.WbStream => "wbstream",
            _ => throw Invalid()
        };
        string channel = o.Transport switch
        {
            RtcTransport.Vp8 => $"vp8channel<vp8-fps={o.Frames}&vp8-batch={o.BatchSize}>",
            RtcTransport.Sei => $"seichannel<fps={o.Frames}&batch={o.BatchSize}&frag=900&ack-ms=2000>",
            RtcTransport.DataChannel => "datachannel",
            RtcTransport.Video or RtcTransport.VideoTile =>
                $"videochannel<video-w={(o.Transport == RtcTransport.Video ? 1920 : 1080)}&video-h=1080&video-fps={o.Frames}" +
                $"&video-codec={(o.Transport == RtcTransport.Video ? "qrcode" : "tile")}&video-qr-size=0&video-qr-recovery=low&video-tile-module=4&video-tile-rs=20>",
            _ => throw Invalid()
        };
        return $"{Prefix}{provider}?{channel}@{o.Room}#{o.Key}$olcRTC";
    }

    public static RtcOptions Read(string text, string localResolver = "1.1.1.1:53", bool defaultUdp = false)
    {
        if (string.IsNullOrWhiteSpace(text) || Encoding.UTF8.GetByteCount(text) > Limit) throw Invalid();
        text = text.Trim();
        try
        {
            bool link = text.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);
            var root = link ? ParseLink(text[Prefix.Length..]) : SubscriptionYaml.ReadDocument(text);
            bool location = root.ContainsKey("id") && root.ContainsKey("key");
            if (location) root = FromOlcbox(root);
            string? Field(string group, string key) => root[group]?[key]?.GetValue<string>();
            int Number(string group, string key, int fallback, string suffix = "")
            {
                string? value = Field(group, key);
                if (value == null) return fallback;
                if (!value.EndsWith(suffix, StringComparison.Ordinal) ||
                    !int.TryParse(value.AsSpan(0, value.Length - suffix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out int number))
                    throw Invalid();
                return number;
            }

            if (root["mode"]?.GetValue<string>() != "cnc" || root["crypto"] is not JsonObject { Count: 1 } ||
                root.ContainsKey("protocol") || root.ContainsKey("wire") || root.ContainsKey("include"))
                throw Invalid();
            var o = new RtcOptions
            {
                Service = Field("auth", "provider") switch
                {
                    "telemost" => ServiceKind.Telemost,
                    "jitsi" => ServiceKind.Jitsi,
                    "wbstream" => ServiceKind.WbStream,
                    _ => throw Invalid()
                },
                Transport = Field("net", "transport") switch
                {
                    "vp8channel" => RtcTransport.Vp8,
                    "seichannel" => RtcTransport.Sei,
                    "datachannel" => RtcTransport.DataChannel,
                    "videochannel" => Field("video", "codec") switch
                    {
                        "tile" => RtcTransport.VideoTile, "qrcode" => RtcTransport.Video, _ => throw Invalid()
                    },
                    _ => throw Invalid()
                },
                Room = Field("room", "id") ?? throw Invalid(),
                Key = Field("crypto", "key") ?? throw Invalid(),
                Resolver = localResolver,
                Udp = Field("udp", "enabled") switch
                {
                    null => defaultUdp, "true" => true, "false" => false, _ => throw Invalid()
                }
            };
            if ((location || link) && o.Service == ServiceKind.Telemost && o.Transport is RtcTransport.Vp8 or RtcTransport.Sei)
                RtcConfig.ApplyOlcbox(o, rotate: false);
            if (o.Transport == RtcTransport.Sei &&
                (Number("sei", "fragment_size", 900) != 900 || Number("sei", "ack_timeout_ms", 2000) != 2000)) throw Invalid();
            if (o.Transport is RtcTransport.Video or RtcTransport.VideoTile)
            {
                int width = o.Transport == RtcTransport.Video ? 1920 : 1080;
                if (Number("video", "width", width) != width || Number("video", "height", 1080) != 1080 ||
                    Number("video", "qr_size", 0) != 0 || Field("video", "qr_recovery") is not (null or "low") ||
                    Number("video", "tile_module", 4) != 4 || Number("video", "tile_rs", 20) != 20) throw Invalid();
                o.Frames = Number("video", "fps", o.Frames);
            }
            if (o.Transport is RtcTransport.Vp8 or RtcTransport.Sei)
            {
                string channel = o.Transport == RtcTransport.Vp8 ? "vp8" : "sei";
                o.Frames = Number(channel, "fps", o.Frames);
                o.BatchSize = Number(channel, "batch_size", o.BatchSize);
            }
            o.PingInterval = Number("liveness", "interval", o.PingInterval, "s");
            o.Timeout = Number("liveness", "timeout", o.Timeout, "s");
            o.Failures = Number("liveness", "failures", o.Failures);
            o.UdpFlows = Number("udp", "max_flows", o.UdpFlows);
            o.MaxPayload = Number("traffic", "max_payload_size", o.MaxPayload);
            o.SessionMinutes = Number("lifecycle", "max_session_duration", o.SessionMinutes, "m");
            RtcConfig.Check(o);
            return o;
        }
        catch (Exception ex) when (ex is ClientException or InvalidOperationException or ArgumentException or FormatException)
        {
            throw Invalid(); // Do not surface the offending scalar (it may be a key).
        }
    }

    private static JsonObject ParseLink(string raw)
    {
        if (raw.Any(char.IsControl)) throw Invalid();
        string[] fields = raw.Split('$', 2)[0].Split(['?', '@', '#']);
        if (fields.Length != 4 || !raw.StartsWith($"{fields[0]}?{fields[1]}@{fields[2]}#", StringComparison.Ordinal))
            throw Invalid();
        string[] channel = fields[1].Split('<', 2);
        var root = new JsonObject
        {
            ["mode"] = "cnc",
            ["auth"] = new JsonObject { ["provider"] = fields[0] },
            ["net"] = new JsonObject { ["transport"] = channel[0] },
            ["room"] = new JsonObject { ["id"] = fields[2] },
            ["crypto"] = new JsonObject { ["key"] = fields[3] }
        };
        if (channel.Length == 1) return root;
        if (!channel[1].EndsWith('>')) throw Invalid();
        string group = channel[0] switch
        {
            "vp8channel" => "vp8", "seichannel" => "sei", "videochannel" => "video", _ => throw Invalid()
        };
        var parameters = new JsonObject();
        foreach (string part in channel[1][..^1].Split('&'))
        {
            string[] pair = part.Split('=');
            if (pair.Length != 2) throw Invalid();
            string key = (group, pair[0]) switch
            {
                ("vp8", "vp8-fps") or ("sei", "fps") => "fps",
                ("vp8", "vp8-batch") or ("sei", "batch") => "batch_size",
                ("sei", "frag") => "fragment_size",
                ("sei", "ack-ms") => "ack_timeout_ms",
                ("video", "video-w") => "width",
                ("video", "video-h") => "height",
                ("video", "video-fps" or "video-codec" or "video-qr-size" or "video-qr-recovery" or "video-tile-module" or "video-tile-rs")
                    => pair[0][6..].Replace('-', '_'),
                _ => throw Invalid()
            };
            parameters.Add(key, pair[1]);
        }
        root[group] = parameters;
        return root;
    }
}
