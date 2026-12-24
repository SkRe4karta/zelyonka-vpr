using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Core;

/// <summary>Resolves just the tunnel endpoints before DNS starts going through the tunnel itself.</summary>
public static class SessionBootstrap
{
    // The delegate makes both the offline check mode and the synthetic tests independent of the OS resolver.
    public static async Task<string> PrepareAsync(string config, Engine engine,
        Func<string, CancellationToken, Task<IPAddress[]>> lookup, CancellationToken cancel,
        bool fromSubscription = false)
    {
        if (engine == Engine.OlcRtc)
            return config;
        var root = JsonNode.Parse(config)!.AsObject();
        var dns = root["dns"]!.AsObject();
        string family = dns["queryStrategy"]!.ToString();
        var outbound = root["outbounds"]!.AsArray().Single(n => n!["tag"]!.ToString() == "vpn")!;
        var settings = outbound["settings"]!;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        var addresses = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        async Task<string[]> Resolve(string hostname)
        {
            if (addresses.TryGetValue(hostname, out var saved))
                return saved;
            IPAddress[] found;
            try
            {
                found = await lookup(hostname, limit.Token);
            }
            catch (Exception ex) when (ex is SocketException || ex is OperationCanceledException && !cancel.IsCancellationRequested)
            {
                throw new ClientException("Windows не удалось определить адрес сервера до запуска туннеля. Проверьте сеть и имя узла.");
            }
            // Validate every answer before filtering by the configured address family.
            // Never send provider-selected connection data to a private DNS target.
            if (fromSubscription && !found.All(Networks.IsPublic))
                throw new ClientException("DNS вернул локальный или служебный адрес для узла подписки. Подключение отменено.");
            var ordered = found.Select(ip => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip)
                .Where(ip => !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
                    && !ip.IsIPv6Multicast && !ip.IsIPv6LinkLocal &&
                    (ip.AddressFamily == AddressFamily.InterNetwork ? family != "UseIPv6" && ip.GetAddressBytes()[0] < 224 :
                        family != "UseIPv4" && ip.ScopeId == 0))
                .Select(ip => ip.ToString()).Distinct().Take(8).ToArray();
            if (ordered.Length == 0)
                throw new ClientException("Для имени сервера нет подходящего IP. Проверьте DNS и настройки IPv6.");
            return addresses[hostname] = ordered;
        }
        if (engine == Engine.Xray)
        {
            var name = Validate.Host(settings["address"]!.ToString());
            if (fromSubscription && !Subscriptions.IsExternalHost(name))
                throw new ClientException("Узлы подписки должны использовать внешний адрес. Для внутренней сети добавьте отдельный профиль.");
            if (IPAddress.TryParse(name, out _))
                return config;
            // Keep the original domain for TLS verification, SNI and HTTP authority.
            var answers = await Resolve(name);
            dns["hosts"] = new JsonObject { ["full:" + name] = JsonSerializer.SerializeToNode(answers) };
            var stream = outbound["streamSettings"]!;
            stream["sockopt"] ??= new JsonObject();
            stream["sockopt"]!["domainStrategy"] = "ForceIP";
        }
        else
        {
            foreach (var peer in settings["peers"]!.AsArray())
            {
                var endpoint = Validate.ParseEndpoint(peer!["endpoint"]!.ToString());
                if (IPAddress.TryParse(endpoint.Host, out _))
                    continue;
                var answers = await Resolve(endpoint.Host);
                peer["endpoint"] = Validate.Endpoint(answers[0], endpoint.Port);
            }
            if (addresses.Count == 0)
                return config;
        }
        return root.ToJsonString();
    }
}
