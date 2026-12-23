using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

public static class XrayConfig
{
    public static void CheckProxyLogin(string username, string password)
    {
        if (username.Length is 0 or > 64 || username.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))
            throw new ClientException("Логин прокси может содержать латинские буквы, цифры, точку, дефис и подчёркивание.");
        if (password.Length is < 12 or > 128 || password.Any(c => c < '!' || c > '~'))
            throw new ClientException("Пароль прокси должен содержать 12–128 печатных символов ASCII без пробелов.");
    }

    static JsonNode Node(object data) => JsonSerializer.SerializeToNode(data)!;
    public static string Build(Profile p, Preferences settings, RoutingPolicy policy, LocalBridge? bridge = null, string? rtcPath = null)
    {
        if (p.Archived)
            throw new ClientException("Сервер архивирован. Восстановите профиль.");
        p = DnsPlan.ForLaunch(p, settings);
        bool globalDns = !string.IsNullOrWhiteSpace(settings.GlobalDns);
        if (!Enum.IsDefined(p.Access) || !Enum.IsDefined(p.Driver) || !Enum.IsDefined(policy.Mode) || !Enum.IsDefined(policy.OnFailure))
            throw new ClientException("Проверьте режим подключения и защиты.");
        if (p.DomainStrategy is not ("AsIs" or "IPIfNonMatch" or "IPOnDemand") ||
           p.QueryStrategy is not ("UseIP" or "UseIPv4" or "UseIPv6"))
            throw new ClientException("Проверьте стратегию DNS.");
        bool adapter = p.Access == AccessMode.Adapter;
        policy.NormalizeLists();
        AlternateTun.Check(p, settings, policy);
        bool rtc = p.Engine == Engine.OlcRtc;
        bool udpLimited = p.NodeTcpOnly || rtc && p.Rtc?.Udp != true;
        // A lossy VP8 datagram can stall name resolution and HTTP/3 while TCP
        // is usable. Keep DNS in the tunnel and leave other UDP flows alone.
        bool telemostVp8 = rtc && p.Rtc is { Service: ServiceKind.Telemost, Transport: RtcTransport.Vp8 };
        bool tcpDns = udpLimited || p.UseTcpDns || telemostVp8;
        bool ipv6 = settings.UseIPv6;
        if (policy.Items.Count > 1024)
            throw new ClientException("Допустимо не более 1024 правил на профиль.");
        var selected = policy.Effective().ToArray();
        foreach (var rule in selected)
            rule.Normalize();
        var dns = DnsPlan.Upstreams(p, settings);
        var resolution = DnsPlan.Build(p, dns, tcpDns, ipv6);
        // Keep both Windows routes captured. Do not return an AAAA-only destination
        // for an IPv4-only peer, and never turn IPv6 into an unprotected bypass.
        bool v4Web = p.WireTcpFallback && p.QueryStrategy != "UseIPv6" &&
            WireConfig.Parse(p.Payload).Allowed.All(net => net.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
        if (v4Web) resolution["queryStrategy"] = "UseIPv4";
        var outbound = Outbound(p, dns, bridge);
        outbound["tag"] = "vpn";
        var direct = Node(new
        {
            protocol = "freedom",
            tag = "direct",
            settings = new
            {
            }
        });
        if (globalDns || !adapter && DnsPlan.Intercept(p))
        {
            // SOCKS/HTTP clients can pass a domain without ever making a port-53 request.
            var strategy = resolution["queryStrategy"]!.ToString() switch
            {
                "UseIPv4" => "ForceIPv4",
                "UseIPv6" => "ForceIPv6",
                _ => "ForceIP"
            };
            outbound["targetStrategy"] = strategy;
            direct["streamSettings"] = Node(new { sockopt = new { domainStrategy = strategy } });
        }
        var block = Node(new
        {
            protocol = "blackhole",
            tag = "block",
            settings = new
            {
            }
        });
        bool guardedDefault = selected.Any(r => NeedsEvidence(r, policy.Default));
        var outs = guardedDefault ? new JsonArray(block, outbound, direct) :
            policy.Default == PathChoice.Direct ? new JsonArray(direct, outbound, block) : new JsonArray(outbound, direct, block);
        bool hasDomains = selected.Any(x => x.Kind is RuleKind.Domain or RuleKind.DomainTree);
        var sniff = new
        {
            enabled = p.SniffRoutes || hasDomains,
            destOverride = new[] { "http", "tls", "quic" },
            routeOnly = p.RouteOnly
        };
        var ins = new JsonArray();
        if (adapter)
        {
            int mtu = Validate.Number((p.Mtu ?? (p.Tab == 1 ? 1420 : 1500)).ToString(), "MTU", ipv6 ? 1280 : 576, 9000);
            string[] routes = ipv6 ? ["0.0.0.0/0", "::/0"] : ["0.0.0.0/0"];
            string[] gateway = ipv6 ? ["198.18.96.1/30", "fd75:76:7072::1/126"] : ["198.18.96.1/30"];
            // The independent broker guards both processes. Xray's all-process
            // filter would also deny the separate meeting transport its own sockets.
            string[] guard = rtc ? ["windnsclient", "misconfigtun"] : policy.OnFailure == FailPolicy.Off ? ["dns", "misconfigtun"] :
                [settings.AllowLan ? "allexceptlan" : "all", "misconfigtun"];
            ins.Add(Node(new
            {
                tag = "adapter",
                protocol = "tun",
                settings = new
                {
                    name = p.TunnelName,
                    desc = ClientProduct.Title,
                    mtu,
                    gateway,
                    dns,
                    autoSystemRoutingTable = routes,
                    autoOutboundsInterface = Validate.Text(settings.UpstreamInterface, "Интерфейс", 128),
                    autoSystemWfpBlockLeak = guard
                },
                sniffing = sniff
            }));
        }
        else
        {
            int port = Validate.Number(settings.LocalPort.ToString(), "Порт прокси", 1024, 65535);
            if (port == bridge?.Port)
                throw new ClientException("Порты прокси совпали.");
            var local = new JsonObject
            {
                ["auth"] = "noauth",
                ["udp"] = settings.ProxyUdp && p.Access == AccessMode.LocalProxy,
                ["ip"] = "127.0.0.1"
            };
            if (p.Access == AccessMode.LocalProxy && settings.ProxyAuthentication)
            {
                CheckProxyLogin(settings.ProxyUser, settings.ProxyPassword);
                local["auth"] = "password";
                local["accounts"] = Node(new[] { new { user = settings.ProxyUser, pass = settings.ProxyPassword } });
            }
            ins.Add(Node(new
            {
                tag = "local",
                listen = "127.0.0.1",
                port,
                protocol = "socks",
                settings = local,
                sniffing = sniff
            }));
        }
        var rules = new JsonArray();
        if (rtc && adapter)
        {
            // The provider connection is made by olcRTC; only that exact process may bypass its own bridge.
            if (string.IsNullOrEmpty(rtcPath) || !Path.IsPathFullyQualified(rtcPath))
                throw new ClientException("Не задан путь к ядру olcRTC.");
            rules.Add(Node(new
            {
                type = "field",
                process = new[] { rtcPath.Replace('\\', '/') },
                outboundTag = "direct"
            }));
        }
        rules.Add(Node(new
        {
            type = "field",
            inboundTag = new[] { "resolver" },
            outboundTag = "vpn"
        }));
        if (!ipv6)
            rules.Add(Node(new
            {
                type = "field",
                ip = new[] { "::/0" },
                outboundTag = "block"
            }));
        if (adapter || DnsPlan.Intercept(p))
        {
            bool redirect = v4Web || DnsPlan.Intercept(p);
            if (redirect)
                outs.Add(Node(new
                {
                    tag = "dns-resolver",
                    protocol = "dns",
                    settings = new
                    {
                    }
                }));
            else if (tcpDns)
            {
                outs.Add(Node(new
                {
                    tag = "dns-tcp",
                    protocol = "dns",
                    settings = new
                    {
                        rewriteNetwork = "tcp",
                        rewriteAddress = dns[0],
                        rewritePort = 53,
                        rules = new[] { new { action = "direct" } }
                    },
                    streamSettings = new
                    {
                        sockopt = new
                        {
                            dialerProxy = "vpn"
                        }
                    }
                }));
            }
            rules.Add(Node(new
            {
                type = "field",
                port = "53",
                network = "udp,tcp",
                outboundTag = redirect ? "dns-resolver" : tcpDns ? "dns-tcp" : "vpn"
            }));
        }
        if (p.RejectClientQuic || telemostVp8)
            rules.Add(Node(new
            {
                type = "field",
                network = "udp",
                port = "443",
                outboundTag = "block"
            }));
        var prior = new List<RouteRule>();
        static bool NeedsEvidence(RouteRule prior, PathChoice action) =>
            action != PathChoice.Block && (prior.Action == PathChoice.Block || prior.Action == PathChoice.Tunnel && action == PathChoice.Direct);
        // A missing SNI, PID or destination must never turn a protected higher-priority
        // match into direct access. Ask for the missing evidence, then fail closed.
        int intervals = 0;
        void CheckedRule(JsonObject candidate, PathChoice action, RouteRule? trigger = null, bool last = false)
        {
            if (prior.Count == 0 || action == PathChoice.Block)
            {
                rules.Add(candidate);
                return;
            }
            var known = candidate.ContainsKey("ip") ? Evidence.Address : candidate.ContainsKey("process") ? Evidence.Process :
                candidate.ContainsKey("domain") ? Evidence.Domain : Evidence.None;
            var earlier = prior.Where(p => NeedsEvidence(p, action) && RouteSlices.Kind(p) != known);
            var slices = RouteSlices.Split(trigger?.Transport ?? "", trigger?.PortRange ?? "", earlier);
            bool additional = false;
            foreach (var group in slices.GroupBy(s => (s.Needs, s.Transport)).OrderByDescending(g => (int)g.Key.Needs))
            {
                if ((intervals += group.Count()) > 65536 || rules.Count > 8192)
                    throw new ClientException("Слишком много пересекающихся условий портов. Объедините смежные правила.");
                var proof = (JsonObject)candidate.DeepClone();
                var (needs, network) = group.Key;
                additional |= needs != Evidence.None;
                if (network.Length != 0)
                    proof["network"] = network;
                string ports = string.Join(",", group.Select(s => s.Ports));
                if (ports.Length != 0)
                    proof["port"] = ports;
                if (needs.HasFlag(Evidence.Process))
                    proof["process"] = Node(Enumerable.Range('A', 26).Select(n => ((char)n) + ":/").ToArray());
                if (needs.HasFlag(Evidence.Address))
                    proof["ip"] = new JsonArray("0.0.0.0/0", "::/0");
                if (needs.HasFlag(Evidence.Domain))
                    proof["domain"] = new JsonArray("regexp:^.+$");
                rules.Add(proof);
            }
            if (additional && !last)
            {
                candidate["outboundTag"] = "block";
                rules.Add(candidate);
            }
        }
        foreach (var item in selected)
        {
            JsonObject Rule(string tag)
            {
                var obj = new JsonObject { ["type"] = "field", ["outboundTag"] = tag };
                if (item.Transport != "")
                    obj["network"] = item.Transport;
                if (item.PortRange != "")
                    obj["port"] = item.PortRange;
                switch (item.Kind)
                {
                    case RuleKind.Application:
                        obj["process"] = new JsonArray(item.Value.Replace('\\', '/'));
                        break;
                    case RuleKind.Domain:
                        obj["domain"] = new JsonArray("full:" + item.Value);
                        break;
                    case RuleKind.DomainTree:
                        obj["domain"] = new JsonArray("domain:" + item.Value);
                        break;
                    case RuleKind.Network:
                        obj["ip"] = new JsonArray(item.Value);
                        break;
                    default:
                        throw new ClientException("Неверное условие правила.");
                }
                return obj;
            }
            if (udpLimited && item.Action == PathChoice.Tunnel && item.Transport != "tcp")
            {
                var denied = Rule("block");
                denied["network"] = "udp";
                rules.Add(denied);
            }
            CheckedRule(Rule(item.Action switch
            {
                PathChoice.Tunnel => "vpn",
                PathChoice.Direct => "direct",
                _ => "block"
            }), item.Action, item);
            prior.Add(item);
        }
        if (settings.AllowLan)
            CheckedRule(Node(new
            {
                type = "field",
                ip = RoutePreview.LocalPrefixes,
                outboundTag = "direct"
            }).AsObject(), PathChoice.Direct);
        if (udpLimited && policy.Default == PathChoice.Tunnel)
            rules.Add(Node(new
            {
                type = "field",
                network = "udp",
                outboundTag = "block"
            }));
        if (guardedDefault)
            CheckedRule(Node(new
            {
                type = "field",
                network = "tcp,udp",
                outboundTag = policy.Default == PathChoice.Direct ? "direct" : "vpn"
            }).AsObject(), policy.Default, last: true);
        return new JsonObject
        {
            ["log"] = Node(new { loglevel = "none", access = "none", error = "none" }),
            ["inbounds"] = ins,
            ["outbounds"] = outs,
            ["dns"] = resolution,
            ["routing"] = new JsonObject { ["domainStrategy"] = p.DomainStrategy, ["rules"] = rules }
        }.ToJsonString();
    }

    private static JsonObject Outbound(Profile p, string[] dns, LocalBridge? bridge)
    {
        switch (p.Engine)
        {
            case Engine.Xray:
                var parsed = XrayImport.Parse(p.Payload);
                if (parsed.Profiles.Count != 1 || parsed.Warnings.Count > 0)
                    throw new ClientException("Нужен один проверенный исходящий узел.");
                if (p.SubscriptionId != null && !Subscriptions.IsExternalHost(parsed.Profiles[0].Host))
                    throw new ClientException("Узлы подписки должны использовать внешний адрес. Для внутренней сети добавьте отдельный профиль.");
                var node = JsonNode.Parse(parsed.Profiles[0].Payload)!.AsObject();
                if (parsed.Profiles[0].Protocol == "hysteria" && (p.Mux || p.TcpKeepAlive > 0))
                    throw new ClientException("Отключите TCP Keepalive и Mux для Hysteria 2.");
                if (p.FragmentTls)
                {
                    if (node["streamSettings"] is not JsonObject stream ||
                        stream["security"]?.ToString() is not ("tls" or "reality") ||
                        stream["network"]?.ToString() is not ("tcp" or "raw" or "ws" or "grpc" or "httpupgrade" or "xhttp") ||
                        stream["tlsSettings"]?["alpn"] is JsonArray protocols && protocols.Any(x => x?.ToString() == "h3"))
                        throw new ClientException("Фрагментация доступна для TLS и REALITY по TCP без HTTP/3.");
                    int length = Validate.Number(p.FragmentBytes.ToString(), "Размер фрагмента", 16, 4096);
                    int delay = Validate.Number(p.FragmentDelayMs.ToString(), "Пауза", 0, 50);
                    stream["finalmask"] = Node(new
                    {
                        tcp = new[] { new { type = "fragment", settings = new { packets = "tlshello", length, delay } } }
                    });
                }
                if (p.Mux)
                {
                    if (!string.IsNullOrEmpty(node["settings"]?["flow"]?.ToString()))
                        throw new ClientException("Отключите Mux для Vision.");
                    int streams = Validate.Number(p.MuxConcurrency.ToString(), "Потоки Mux", 1, 128);
                    node["mux"] = Node(new
                    {
                        enabled = true,
                        concurrency = streams,
                        xudpProxyUDP443 = p.BlockQuic ? "reject" : "allow"
                    });
                }
                if (p.TcpKeepAlive > 0)
                {
                    var value = Validate.Number(p.TcpKeepAlive.ToString(), "TCP Keepalive", 1, 3600);
                    node["streamSettings"]!["sockopt"] = Node(new
                    {
                        tcpKeepAliveIdle = value,
                        tcpKeepAliveInterval = value
                    });
                }
                return node;
            case Engine.OlcRtc:
                if (bridge == null || p.Rtc == null)
                    throw new ClientException("Не задан локальный канал olcRTC.");
                RtcConfig.Check(p.Rtc);
                return Node(new
                {
                    protocol = "socks",
                    settings = new
                    {
                        address = "127.0.0.1",
                        port = bridge.Port,
                        user = bridge.User,
                        pass = bridge.Password
                    }
                }).AsObject();
            case Engine.WireGuard or Engine.AmneziaWG:
                var cfg = WireConfig.Parse(p.Payload);
                if (cfg.Amnezia && p.Engine != Engine.AmneziaWG)
                    throw new ClientException("Параметры AmneziaWG нельзя запускать в WireGuard.");
                if (cfg.Interface.GetValueOrDefault("ListenPort", "0") != "0")
                    throw new ClientException("Для клиентского режима удалите фиксированный ListenPort или задайте 0.");
                if (cfg.Interface.GetValueOrDefault("Table") == "off" && p.Access == AccessMode.Adapter)
                    throw new ClientException("Table = off запрещает управление маршрутами. Выберите локальный прокси или измените конфигурацию.");
                var peers = new JsonArray();
                foreach (var src in cfg.Peers)
                {
                    if (!src.TryGetValue("Endpoint", out var endpoint))
                        throw new ClientException("Для каждого клиентского пира нужен Endpoint.");
                    var ep = Validate.ParseEndpoint(endpoint);
                    var peer = new JsonObject
                    {
                        ["publicKey"] = src["PublicKey"],
                        ["endpoint"] = Validate.Endpoint(ep.Host, ep.Port),
                        ["allowedIPs"] = Node(Validate.List(src["AllowedIPs"]).Select(x => Networks.Parse(x, true).ToString()).ToArray())
                    };
                    if (src.TryGetValue("PresharedKey", out var secret))
                        peer["preSharedKey"] = secret;
                    if (src.TryGetValue("PersistentKeepalive", out var value) && value != "off")
                    {
                        if (value.Contains('-'))
                            peer["keepAliveRange"] = value;
                        else
                            peer["keepAlive"] = Validate.Number(value, "Keepalive", 0, 65535);
                    }
                    peers.Add(peer);
                }
                var wg = new JsonObject
                {
                    ["secretKey"] = cfg.Interface["PrivateKey"],
                    ["address"] = Node(Validate.List(cfg.Interface["Address"])),
                    ["noKernelTun"] = true,
                    ["mtu"] = Validate.Number((p.Mtu ?? 1420).ToString(), "MTU", 576, 9000),
                    ["remoteDNS"] = Node(dns),
                    ["peers"] = peers
                };
                if (p.Engine == Engine.AmneziaWG)
                    wg["amnezia"] = Node(cfg.AmneziaOptions());
                return new JsonObject { ["protocol"] = "wireguard", ["settings"] = wg };
            default:
                throw new ClientException("Неподдерживаемое ядро.");
        }
    }
}
