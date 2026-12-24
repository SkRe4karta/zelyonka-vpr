using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

// A secondary TUN only owns packet capture. The selected VPN protocol, DNS
// routing and policy still run in the same pinned Xray / AmneziaWG engine.
public sealed class AlternateTun
{
    public LocalBridge Socks { get; }
    public string ProxyConfig { get; }
    public string? SingBoxConfig { get; }
    public string? NativeArgs { get; }
    public ushort Mtu { get; }
    public override string ToString() => "TUN";

    public static void Check(Profile p, Preferences pref, RoutingPolicy policy)
    {
        if (!p.SeparateTun) return;
        if (p.Engine == Engine.OlcRtc || p.Driver is not (TunDriver.SingBox or TunDriver.Tun2Proxy))
            throw new ClientException("Этот транспорт использует встроенный адаптер.");
        if (policy.OnFailure == FailPolicy.Off)
            throw new ClientException("Для дополнительного TUN включите защиту при обрыве или выберите Xray TUN.");
        if (policy.Default == PathChoice.Direct || pref.AllowLan || pref.UpstreamInterface != "auto" ||
            policy.Effective().Any(r => r.Kind == RuleKind.Application || r.Action == PathChoice.Direct))
            throw new ClientException("Для исключений, правил по приложениям и ручного выбора сетевой карты используйте Xray TUN.");
    }

    public AlternateTun(Profile p, Preferences pref, RoutingPolicy policy, string prepared, int port)
    {
        Check(p, pref, policy);
        if (!p.SeparateTun) throw new ClientException("Выберите отдельный TUN.");
        Socks = LocalBridge.Ephemeral(port);
        var root = JsonNode.Parse(prepared)!.AsObject();
        var input = root["inbounds"]!.AsArray().Single()!.AsObject();
        var tun = input["settings"]!;
        Mtu = checked((ushort)tun["mtu"]!.GetValue<int>());
        var dns = tun["dns"]!.AsArray().Select(n => IPAddress.Parse(n!.ToString()).ToString()).ToArray();
        var vpn = root["outbounds"]!.AsArray().Single(n => n!["tag"]!.ToString() == "vpn")!["settings"]!;
        var endpoints = new HashSet<string>();
        void Add(string address)
        {
            if (!IPAddress.TryParse(address, out var ip) || ip.IsIPv4MappedToIPv6 || ip.IsIPv6LinkLocal ||
                IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
                ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0 || dns.Contains(ip.ToString()))
                throw new ClientException("Не удалось отделить адрес VPN от DNS и локальных маршрутов. Выберите Xray TUN.");
            endpoints.Add(ip + (ip.AddressFamily == AddressFamily.InterNetworkV6 ? "/128" : "/32"));
        }
        if (p.Engine == Engine.Xray)
        {
            string target = vpn["address"]!.ToString();
            if (IPAddress.TryParse(target, out _)) Add(target);
            else if (root["dns"]?["hosts"]?["full:" + target] is JsonArray addresses)
                foreach (var ip in addresses) Add(ip!.ToString());
        }
        else
            foreach (var peer in vpn["peers"]!.AsArray())
                Add(Validate.ParseEndpoint(peer!["endpoint"]!.ToString()).Host);
        if (endpoints.Count is 0 or > 64)
            throw new ClientException("Не удалось определить адреса сервера до запуска TUN.");
        // Credentials never appear in a process command line, log or file.
        input["protocol"] = "socks";
        input["listen"] = "127.0.0.1";
        input["port"] = Socks.Port;
        input["settings"] = JsonSerializer.SerializeToNode(new
        {
            auth = "password", udp = true, ip = "127.0.0.1",
            accounts = new[] { new { user = Socks.User, pass = Socks.Password } }
        });
        ProxyConfig = root.ToJsonString();
        if (p.Driver == TunDriver.SingBox)
        {
            string[] addresses = pref.UseIPv6 ? ["198.18.96.1/30", "fd75:76:7072::1/126"] : ["198.18.96.1/30"];
            SingBoxConfig = JsonSerializer.Serialize(new
            {
                log = new { disabled = true },
                inbounds = new[] { new
                {
                    type = "tun", interface_name = p.TunnelName, address = addresses, mtu = Mtu, auto_route = true,
                    stack = "mixed", dns_mode = "native", dns_address = dns, route_exclude_address = endpoints
                } },
                outbounds = new[] { new
                {
                    type = "socks", tag = "vpn", server = "127.0.0.1", server_port = Socks.Port,
                    version = "5", username = Socks.User, password = Socks.Password
                } },
                route = new { final = "vpn" }
            });
        }
        else
        {
            NativeArgs = $"tun2proxy --tun {p.TunnelName} --setup --verbosity off --mtu {Mtu} " +
                $"--proxy socks5://{Socks.User}:{Socks.Password}@127.0.0.1:{Socks.Port} --dns direct --dns-addr {dns[0]}" +
                (pref.UseIPv6 ? " --ipv6-enabled" : "") + string.Concat(endpoints.Select(ip => " --bypass " + ip));
        }
    }
}
