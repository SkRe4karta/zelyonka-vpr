using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Zelyonka.Windows;

// Opt-in, noninteractive tests on a second Windows machine. Never open the
// user's normal vault. Return only numeric status, not engine output or URLs.
internal static class LabCheck
{
    internal static async Task<int> Run(string[] args)
    {
        int failure = 10;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(135));
        var ct = limit.Token;
        try
        {
            if (args is not [_, _, _] && args is not [_, _]) return failure;
            string address = args[1];
            var vault = ProfileVault.Lab(address);
            if (args is ["--lab-import", _])
            {
                failure = 11;
                byte[] buffer = await ReadInput(512 * 1024, ct);
                try
                {
                    var copy = JsonSerializer.Deserialize<ClientState>(buffer, new JsonSerializerOptions
                        { AllowDuplicateProperties = false, RespectNullableAnnotations = true })!;
                    StateValidation.Check(copy);
                    if (copy.Servers.Count != 1 || copy.Servers[0].Address != address ||
                        copy.Servers[0].Login != LoginKind.Password || copy.Servers[0].KeyPath != "" ||
                        copy.Subscriptions.Count != 0 || copy.Profiles.Count is < 1 or > 3 ||
                        copy.Profiles.Select(p => p.Engine).Distinct().Count() != copy.Profiles.Count ||
                        copy.Profiles.Any(p => !p.Managed || p.ServerId != copy.Servers[0].Id ||
                            p.PendingInstall || p.PendingMeeting != null || p.Engine == Engine.Xray ||
                            p.Engine != Engine.OlcRtc && p.Host != address)) return failure;
                    // Do not import global settings, routing overrides or credentials.
                    var clean = new ClientState { Servers = copy.Servers };
                    foreach (var p in copy.Profiles)
                    {
                        p.CustomRules = null;
                        clean.Settings.InitializeNew(p);
                        clean.Add(p);
                    }
                    failure = 12;
                    vault.CreateLab(clean);
                    return vault.Load().Profiles.Count == clean.Profiles.Count ? 0 : 13;
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
            }
            if (args is not ["--lab-check", _, _]) return failure;
            Profile profile;
            Server? server = null;
            if (args[2] == "xray")
            {
                failure = 14;
                byte[] input = await ReadInput(8192, ct);
                try
                {
                    var source = new Subscription { Name = "Lab", Url = Encoding.UTF8.GetString(input).Trim() };
                    var tmp = new ClientState();
                    Subscriptions.Merge(tmp, source, await Subscriptions.FetchAsync(source, 25, ct));
                    profile = tmp.Profiles.First(p => p.Engine == Engine.Xray);
                }
                finally { CryptographicOperations.ZeroMemory(input); }
            }
            else
            {
                failure = 15;
                var kind = args[2] switch
                {
                    "wg" => Engine.WireGuard, "awg" => Engine.AmneziaWG, "rtc" => Engine.OlcRtc,
                    _ => throw new ArgumentException()
                };
                var state = vault.Load();
                server = state.Servers.Single(s => s.Address == address);
                profile = state.Profiles.Single(p => p.Engine == kind && p.Managed && !p.PendingInstall &&
                    p.ServerId == server.Id);
            }
            failure = 16;
            var kit = new CoreKit(Path.Combine(AppContext.BaseDirectory, "cores"));
            var local = TransportHost.NewBridge(0);
            var bridge = profile.Engine == Engine.OlcRtc ? TransportHost.NewBridge(local.Port) : null;
            var settings = new Preferences
            {
                LocalPort = local.Port, ProxyAuthentication = true, ProxyUser = local.User,
                ProxyPassword = local.Password, ProxyUdp = false, AllowLan = false
            };
            profile.Access = AccessMode.LocalProxy;
            var json = XrayConfig.Build(profile, settings, new RoutingPolicy { Mode = TrafficMode.All },
                bridge, kit.Location(CoreKit.Rtc));
            json = await SessionBootstrap.PrepareAsync(json, profile.Engine, Dns.GetHostAddressesAsync, ct,
                fromSubscription: profile.SubscriptionId.HasValue);
            // Reject any unprotected listener or direct egress in the test path.
            var root = JsonNode.Parse(json)!.AsObject();
            var inbound = root["inbounds"]!.AsArray().Single()!;
            if (inbound["listen"]!.ToString() != "127.0.0.1" || inbound["protocol"]!.ToString() != "socks" ||
                inbound["settings"]!["auth"]!.ToString() != "password" || root["outbounds"]![0]!["tag"]!.ToString() != "vpn")
                return failure;
            var routes = root["routing"]!["rules"]!.AsArray();
            if (routes.Any(r => r!["outboundTag"]?.ToString() == "direct")) return failure;
            await kit.ValidateAsync(profile.Engine, json, ct);
            await using var worker = new TransportHost(kit);
            if (bridge != null)
            {
                failure = 17;
                await worker.StartRtc(profile.Rtc!, bridge, ct);
            }
            failure = 18;
            await worker.StartXray(profile, json, local.Port, ct);
            bool verifiedPath = false;
            if (server != null)
            {
                // Independent of public DNS or the availability of the trace site.
                // The SSH probe stops before authentication, even on a match.
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(12));
                try
                {
                    var key = await RemoteHost.ProbeAsync(server, 10, deadline.Token, local);
                    if (key != server.Fingerprint) return 28;
                    verifiedPath = true;
                }
                catch (Exception ex) when (ex is ClientException or IOException or OperationCanceledException or System.Net.Sockets.SocketException) { }
            }
            failure = 19;
            using var handler = new SocketsHttpHandler
            {
                UseCookies = false, AllowAutoRedirect = false,
                Proxy = new WebProxy($"socks5://127.0.0.1:{local.Port}")
                {
                    Credentials = new NetworkCredential(local.User, local.Password)
                },
                UseProxy = true, ConnectTimeout = TimeSpan.FromSeconds(18)
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(25), MaxResponseContentBufferSize = 8192 };
            string trace;
            try
            {
                trace = await client.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct);
            }
            catch (Exception e) when (verifiedPath && e is HttpRequestException or OperationCanceledException) { return 27; }
            catch (OperationCanceledException) { return 22; }
            catch (HttpRequestException e)
            {
                return e.HttpRequestError switch
                {
                    HttpRequestError.SecureConnectionError => 23,
                    HttpRequestError.ConnectionError => 24,
                    HttpRequestError.ProxyTunnelError => 25,
                    _ when e.StatusCode.HasValue => 26,
                    _ => 19
                };
            }
            var observed = trace.Split('\n', StringSplitOptions.TrimEntries).SingleOrDefault(s => s.StartsWith("ip=", StringComparison.Ordinal));
            if (observed == null || !IPAddress.TryParse(observed[3..], out var exit) || !Networks.IsPublic(exit))
                return 20;
            return profile.Engine == Engine.Xray || exit.Equals(IPAddress.Parse(address)) ? 0 : 21;
        }
        catch (Exception) { return failure; }
    }

    private static async Task<byte[]> ReadInput(int max, CancellationToken ct)
    {
        if (!Console.IsInputRedirected) throw new InvalidDataException();
        using var input = Console.OpenStandardInput();
        var data = new byte[max + 1];
        try
        {
            int length = await input.ReadAtLeastAsync(data, data.Length, false, ct);
            if (length == 0 || length > max) throw new InvalidDataException();
            return data[..length];
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }
}
