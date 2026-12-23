using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

static partial class Checks
{
    sealed record MatrixCase(string Name, string Protocol, string Transport = "tcp", string Method = "",
        bool Tls = true, bool Mux = false, bool Fragment = false, bool Reality = false, bool Vision = false)
    {
        public static IEnumerable<MatrixCase> All()
        {
            yield return new("VLESS TCP TLS", "vless");
            yield return new("VLESS TCP TLS + Mux + Fragment", "vless", Mux: true, Fragment: true);
            yield return new("VLESS Vision TLS", "vless", Vision: true);
            yield return new("VLESS REALITY + Vision", "vless", Reality: true, Vision: true);
            yield return new("VLESS WS TLS", "vless", "ws");
            yield return new("VLESS HTTPUpgrade TLS", "vless", "httpupgrade");
            yield return new("VLESS gRPC TLS", "vless", "grpc");
            yield return new("VLESS XHTTP TLS", "vless", "xhttp");
            yield return new("VMess TCP", "vmess", Tls: false);
            yield return new("VMess KCP", "vmess", "kcp", Tls: false);
            yield return new("Trojan TLS", "trojan");
            yield return new("Shadowsocks SIP002", "shadowsocks", Method: "aes-256-gcm", Tls: false);
            yield return new("Shadowsocks 2022", "shadowsocks", Method: "2022-blake3-aes-256-gcm", Tls: false);
            yield return new("Hysteria 2 TLS", "hysteria", "hysteria");
            yield return new("Hysteria 2 Salamander", "hysteria", "hysteria", "salamander");
            yield return new("WireGuard", "wireguard");
            yield return new("AmneziaWG 3.1", "amnezia");
            yield return new("AmneziaWG 2.0 format", "amnezia", Method: "2.0");
        }

        public Pair Create(TransferLab lab, CoreKit kit)
        {
            if (Protocol is "wireguard" or "amnezia") return Wire(lab, kit);
            string id = Guid.NewGuid().ToString();
            string password = NewKey(), mask = NewKey();
            string endpoint = $"127.0.0.1:{lab.PeerPort}";
            var (secret, pub) = Reality ? ProvisionPlan.MakePair() : ("", "");
            static string UrlKey(string key) => key.Replace('+', '-').Replace('/', '_').TrimEnd('=');
            string options = $"type={Transport}&security={(Reality ? "reality" : Tls ? "tls" : "none")}&sni={TransferLab.ServerName}";
            if (Reality) options += $"&pbk={UrlKey(pub)}&sid=081a3e21&fp=chrome";
            string flow = Vision ? "xtls-rprx-vision" : "";
            if (Vision) options += "&flow=" + flow;
            options += Transport switch
            {
                "ws" or "httpupgrade" or "xhttp" => "&path=%2Flab&host=" + TransferLab.ServerName,
                "grpc" => "&serviceName=lab&authority=" + TransferLab.ServerName,
                _ => ""
            };
            var uri = Protocol switch
            {
                "trojan" => $"trojan://{Uri.EscapeDataString(password)}@{endpoint}?{options}",
                "shadowsocks" => $"ss://{Base64(Method + ":" + password)}@{endpoint}",
                "hysteria" => $"hy2://{Uri.EscapeDataString(password)}@{endpoint}?sni={TransferLab.ServerName}" +
                    (Method == "" ? "" : $"&obfs=salamander&obfs-password={Uri.EscapeDataString(mask)}"),
                "vmess" => "vmess://" + Base64(JsonSerializer.Serialize(new
                {
                    v = "2", ps = "lab", id, add = "127.0.0.1", port = lab.PeerPort, net = Transport, aid = 0
                })),
                _ => $"{Protocol}://{id}@{endpoint}?{options}"
            };
            var profile = XrayImport.Parse(uri).Profiles.Single();
            Expect(profile.Host == "127.0.0.1" && profile.Port == lab.PeerPort && profile.Protocol == Protocol);
            profile.Mux = Mux;
            profile.FragmentTls = Fragment;
            var client = lab.BuildClient(profile);
            var stream = client["outbounds"]![0]!["streamSettings"]!.DeepClone();
            Expect(stream["network"]!.GetValue<string>() == Transport);
            if (Protocol == "hysteria")
                return Hysteria(lab, client, password, mask);
            if (Reality)
            {
                stream["realitySettings"] = JsonSerializer.SerializeToNode(new
                {
                    target = $"127.0.0.1:{lab.OriginPort}", serverNames = new[] { TransferLab.ServerName },
                    shortIds = new[] { "081a3e21" }, privateKey = UrlKey(secret)
                });
            }
            else if (Tls)
            {
                stream["tlsSettings"] = JsonSerializer.SerializeToNode(new
                {
                    certificates = new[] { new { certificate = lab.CertPem.Split('\n'), key = lab.KeyPem.Split('\n') } }
                });
            }
            stream.AsObject().Remove("finalmask");
            object settings = Protocol switch
            {
                "vless" => new { decryption = "none", users = new[] { new { id, flow } } },
                "vmess" => new { users = new[] { new { id } } },
                "trojan" => new { users = new[] { new { password } } },
                "shadowsocks" => new { method = Method, password, network = "tcp" },
                _ => throw new InvalidOperationException()
            };
            var server = JsonSerializer.Serialize(new
            {
                log = new { loglevel = "none" },
                inbounds = new[] { new
                {
                    listen = "127.0.0.1", port = lab.PeerPort, protocol = Protocol, settings, streamSettings = stream
                } },
                outbounds = new[] { new
                {
                    protocol = "freedom", settings = new
                    {
                        redirect = $"127.0.0.1:{lab.OriginPort}",
                        finalRules = new object[]
                        {
                            new { action = "allow", network = "tcp", ip = new[] { "127.0.0.1/32" }, port = lab.OriginPort },
                            new { action = "block" }
                        }
                    }
                } }
            });
            return new(CoreKit.Xray, client.ToJsonString(), CoreKit.Xray, server, Transport == "kcp");
        }

        Pair Wire(TransferLab lab, CoreKit kit)
        {
            var engine = Protocol == "wireguard" ? Engine.WireGuard : Engine.AmneziaWG;
            var plan = ProvisionPlan.Prepare(new Server { Address = "127.0.0.1", Name = "lab" },
                new DeployChoice { Engine = engine, Port = lab.PeerPort, Name = "lab", Awg20 = Method == "2.0" });
            var client = lab.BuildClient(plan.Profile);
            var settings = client["outbounds"]![0]!["settings"]!;
            Expect(settings["noKernelTun"]!.GetValue<bool>());
            Expect(settings["peers"]![0]!["endpoint"]!.GetValue<string>() == $"127.0.0.1:{lab.PeerPort}");
            var bytes = plan.Package(kit, new HostReport());
            try
            {
                var server = ReadPeerConfig(bytes);
                if (engine == Engine.WireGuard) server = WireUapi(server);
                return new(CoreKit.EngineFile(engine), client.ToJsonString(), null, server, true);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }

        static string WireUapi(string server)
        {
            var result = new StringBuilder();
            foreach (var line in server.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
            {
                if (line is "[Interface]" or "[Peer]") continue;
                var pair = line.Split('=', 2, StringSplitOptions.TrimEntries);
                string key = pair[0] switch
                {
                    "PrivateKey" => "private_key",
                    "ListenPort" => "listen_port",
                    "PublicKey" => "public_key",
                    "PresharedKey" => "preshared_key",
                    "AllowedIPs" => "allowed_ip",
                    _ => throw new InvalidDataException()
                };
                string value = key.EndsWith("_key", StringComparison.Ordinal)
                    ? Convert.ToHexStringLower(Convert.FromBase64String(pair[1])) : pair[1];
                result.Append(key).Append('=').Append(value).Append('\n');
            }
            return result.ToString();
        }

        Pair Hysteria(TransferLab lab, JsonNode client, string password, string mask)
        {
            var server = JsonSerializer.Serialize(new
            {
                log = new { disabled = true },
                inbounds = new[] { new
                {
                    type = "hysteria2", tag = "lab", listen = "127.0.0.1", listen_port = lab.PeerPort,
                    tls = new { enabled = true, certificate = lab.CertPem, key = lab.KeyPem },
                    users = new[] { new { name = "lab", password } },
                    obfs = Method == "" ? null : new { type = "salamander", password = mask }
                } },
                outbounds = new[] { new { type = "direct", tag = "target" } },
                route = new { rules = new[] { new { action = "route", outbound = "target",
                    inbound = "lab", override_address = "127.0.0.1", override_port = lab.OriginPort }
                } }
            });
            return new(CoreKit.Xray, client.ToJsonString(), CoreKit.SingBox, server, true);
        }
    }
}
