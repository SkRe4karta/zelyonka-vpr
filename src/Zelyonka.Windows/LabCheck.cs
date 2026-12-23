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
        LabSignals? signals = args is ["--lab-signals", _, "wg" or "awg" or "rtc" or "guest"] or
            ["--lab-bridge" or "--lab-204", _, "rtc" or "rtc-room" or "rtc-tile" or "rtc-qr" or "guest"] or
            ["--lab-channel", _, "direct-guest"] ? new() : null;
        int result = await Execute(args, signals);
        signals?.Summary(result);
        return result;
    }

    private static async Task<int> Execute(string[] args, LabSignals? signals)
    {
        int failure = 10;
        bool endurance = args is ["--lab-endurance", _, "direct-guest"];
        bool recovery = args is ["--lab-recover", _, "direct-guest"];
        bool channel = args is ["--lab-channel", _, "direct-guest"];
        bool continuity = args is ["--lab-continuity", _, "direct-guest" or "selected-guest"];
        bool selected = args is ["--lab-transfer" or "--lab-continuity", _, "selected-guest"];
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(continuity ? 625 : endurance ? 445 : channel ? 355 : recovery ? 290 : 135));
        var ct = limit.Token;
        try
        {
            if (args is not [_, _, _] && args is not [_, _]) return failure;
            string address = args[1];
            var vault = ProfileVault.Lab(address);
            if (args is ["--lab-guest-import", _])
            {
                failure = 70;
                byte[] buffer = await ReadInput(4096, ct);
                try
                {
                    var guest = JsonSerializer.Deserialize<LabGuestProfile>(buffer, new JsonSerializerOptions
                    {
                        AllowDuplicateProperties = false, RespectNullableAnnotations = true,
                        RespectRequiredConstructorParameters = true,
                        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
                    })!;
                    // The running GUI saves its own in-memory snapshot on exit.
                    // Hold its single-instance mutex only across the synchronous update.
                    using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                    string sid = identity.User!.Value;
                    using var guard = new Mutex(true, @"Local\zelyonka-vpr-" + sid, out bool owner);
                    if (!owner) return 41;
                    try
                    {
                        var state = vault.Load();
                        if (!guest.AddTo(state, address)) return 0;
                        StateValidation.Check(state);
                        vault.Save(state);
                        failure = 71;
                        return LabGuestProfile.From(vault.Load(), address) == guest ? 0 : failure;
                    }
                    finally { guard.ReleaseMutex(); }
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
            }
            if (args is ["--lab-rtc-sync", _])
            {
                failure = 39;
                var tuning = JsonSerializer.Deserialize<MeetingTuning>(await ReadInput(2048, ct),
                    new JsonSerializerOptions { AllowDuplicateProperties = false, RespectNullableAnnotations = true })!;
                var state = vault.Load();
                tuning.Apply(state, address);
                StateValidation.Check(state);
                vault.Save(state);
                return 0;
            }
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
                        copy.Subscriptions.Count != 0 || copy.Profiles.Count is < 1 or > 4 ||
                        copy.Profiles.Select(p => (p.Engine, p.Rtc?.Guest == true)).Distinct().Count() != copy.Profiles.Count ||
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
                    if (clean.Profiles.Any(p => p.Rtc?.Guest == true)) _ = LabGuestProfile.From(clean, address);
                    failure = 12;
                    vault.CreateLab(clean);
                    return vault.Load().Profiles.Count == clean.Profiles.Count ? 0 : 13;
                }
                finally { CryptographicOperations.ZeroMemory(buffer); }
            }
            bool transfer = args is ["--lab-transfer", _, "guest" or "selected-guest"];
            bool loss = args is ["--lab-loss", _, "guest"];
            bool web = args is ["--lab-web", _, "wg" or "awg"];
            bool adapter = web || transfer || loss || recovery || endurance || continuity ||
                args is ["--lab-adapter", _, "wg" or "awg" or "rtc" or "rtc-room" or "rtc-tile" or "rtc-qr" or "guest" or "xray"];
            if (args is not ["--lab-check", _, _] && signals == null && !adapter) return failure;
            Profile profile;
            Profile? guestWire = null;
            Server? server = null;
            if (selected)
            {
                failure = 63;
                var state = vault.Load();
                var request = SelectedGuest(state, address, continuity);
                request.ValidateConfiguration(new CoreKit(Path.Combine(AppContext.BaseDirectory, "cores")));
                failure = 16;
                return await LabAdapter.Test(request, address, ct, transfer, continuity: continuity, selected: true);
            }
            if (args[2] is "xray" or "hy2")
            {
                failure = 14;
                byte[] input = await ReadInput(8192, ct);
                try
                {
                    var source = new Subscription { Name = "Lab", Url = Encoding.UTF8.GetString(input).Trim() };
                    var tmp = new ClientState();
                    Subscriptions.Merge(tmp, source, await Subscriptions.FetchAsync(source, 25, ct));
                    profile = tmp.Profiles.First(p => p.Engine == Engine.Xray &&
                        (args[2] != "hy2" || p.Protocol == "hysteria"));
                }
                finally { CryptographicOperations.ZeroMemory(input); }
            }
            else
            {
                failure = 15;
                var kind = args[2] switch
                {
                    "wg" => Engine.WireGuard, "awg" => Engine.AmneziaWG,
                    "rtc" or "rtc-room" or "rtc-tile" or "rtc-qr" or "guest" or "direct-guest" => Engine.OlcRtc,
                    _ => throw new ArgumentException()
                };
                var state = vault.Load();
                server = state.Servers.Single(s => s.Address == address);
                var candidates = state.Profiles.Where(p => p.Engine == kind && p.Managed && !p.PendingInstall &&
                    p.ServerId == server.Id && p.PendingMeeting == null && !p.Archived);
                if (args[2] == "direct-guest")
                {
                    if (args[0] != "--lab-check" && !recovery && !endurance && !channel && !continuity) return failure;
                    profile = candidates.Single(p => p.Rtc?.Guest == true);
                    guestWire = GuestChannel.Resolve(state, profile);
                }
                else if (args[2] == "guest")
                {
                    // A short-lived stand may temporarily host the guest on the
                    // original meeting. Never save its settings over olcRTC.
                    profile = candidates.SingleOrDefault(p => p.Rtc?.Guest == true) ??
                        state.Copy(candidates.Single(p => p.Rtc?.Service == ServiceKind.Telemost));
                    if (profile.Rtc is not { Guest: true })
                    {
                        var peer = state.Profiles.Single(p => GuestChannel.Eligible(p) && p.ServerId == server.Id);
                        profile = GuestChannel.Trial(profile, peer);
                    }
                    guestWire = GuestChannel.Resolve(state, profile);
                }
                else if (args[2] is "rtc-room" or "rtc-tile" or "rtc-qr")
                {
                    // A one-off participant link, never a guest fallback or a vault update.
                    byte[] room = await ReadInput(1024, ct);
                    try
                    {
                        profile = TrialRoom(state, server, Encoding.UTF8.GetString(room).Trim());
                        if (args[2] != "rtc-room")
                        {
                            profile.Rtc!.Transport = args[2] == "rtc-tile" ? RtcTransport.VideoTile : RtcTransport.Video;
                            profile.Rtc.Frames = 30;
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(room); }
                }
                else profile = candidates.Single(p => p.Rtc?.Guest != true);
            }
            failure = 16;
            if (adapter)
            {
                profile.Access = AccessMode.Adapter;
                if (web)
                {
                    profile.Driver = TunDriver.Xray;
                    profile.WireWebCompatibility = true;
                }
                var lab = new SessionRequest(profile,
                    new Preferences { AllowLan = true, AutoReconnect = recovery || continuity, UseIPv6 = web },
                    new RoutingPolicy { Mode = TrafficMode.All, OnFailure = FailPolicy.Selective }, false, guestWire);
                return await LabAdapter.Test(lab, address, ct, transfer, loss, endurance, recovery, continuity, web: web);
            }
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
                bridge, kit.Location(CoreKit.MeetingFile(profile)));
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
            if (signals != null) json = LabSignals.DebugJson(json);
            await kit.ValidateAsync(profile.Engine, json, ct);
            await using var worker = new TransportHost(kit, signals);
            if (bridge != null)
            {
                failure = 17;
                await worker.StartRtc(profile, bridge, ct, guestWire, local.Port);
            }
            bool isolated = args[0] is "--lab-bridge" or "--lab-204" || channel;
            if (isolated && bridge != null)
            {
                // Isolate the authenticated loopback listener from the Xray hop.
                // Keep the same HTTPS target, exit check and short lifetime.
                local = bridge;
            }
            else
            {
                failure = 18;
                await worker.StartXray(profile, json, local.Port, ct);
            }
            bool verifiedPath = false;
            if (server != null && profile.Engine != Engine.OlcRtc)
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
            using var tls = signals == null ? null : new LabSignals.TlsEvents(signals);
            IPAddress exit;
            try
            {
                if (args[0] == "--lab-204" && signals != null && bridge != null)
                    return await ExitCheck.NoContentAsync(bridge, ct, signals) ? 0 : 26;
                exit = await ExitCheck.ReadAsync(local, ct, isolated, signals);
            }
            catch (InvalidDataException) { return 20; }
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
            if (channel)
            {
                if (!exit.Equals(IPAddress.Parse(address)) || !worker.MeetingReady || worker.Exited) return 21;
                failure = 61;
                using var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
                var elapsed = System.Diagnostics.Stopwatch.StartNew();
                output.WriteLine("channel_exit=1");
                for (int i = 1; i <= 8; ++i)
                {
                    while (elapsed.Elapsed < TimeSpan.FromSeconds(30 * i))
                    {
                        if (worker.Exited || !worker.MeetingReady) return 60;
                        await Task.Delay(500, ct);
                    }
                    if (worker.Exited || !worker.MeetingReady ||
                        !(await ExitCheck.ReadAsync(local, ct)).Equals(exit)) return 61;
                    output.WriteLine($"channel_exit={i + 1} elapsed_s={(int)elapsed.Elapsed.TotalSeconds}");
                }
            }
            return profile.Engine == Engine.Xray || exit.Equals(IPAddress.Parse(address)) ? 0 : 21;
        }
        catch (Exception) { return failure; }
    }

    internal static Profile TrialRoom(ClientState state, Server server, string link)
    {
        var source = state.Profiles.Single(p => p.ServerId == server.Id &&
            p is { Engine: Engine.OlcRtc, Managed: true, PendingInstall: false, Archived: false,
                PendingMeeting: null, Rtc: { Guest: false, Service: ServiceKind.Telemost } });
        var profile = state.Copy(source);
        var options = profile.Rtc!;
        options.Room = RtcConfig.NormalizeRoom(ServiceKind.Telemost, link);
        if (state.Profiles.Any(p => p.Rtc is { Guest: true } g && g.Room == options.Room))
            throw new ClientException("Эта комната уже используется тестовым профилем.");
        RtcConfig.Check(options);
        return profile;
    }

    // Refuse to silently substitute lab defaults or a different Telemost room.
    // Exercise only a protected full adapter belonging to this managed VPS.
    internal static SessionRequest SelectedGuest(ClientState state, string address, bool continuity)
    {
        var host = state.Servers.Single(s => s.Address == address);
        if (state.Pick(2) is not { Managed: true, PendingInstall: false, PendingMeeting: null,
            Archived: false, Engine: Engine.OlcRtc, Rtc.Guest: true, Access: AccessMode.Adapter } profile ||
            profile.ServerId != host.Id)
            throw new InvalidDataException();
        var request = SessionRequest.Capture(state, profile);
        if (request.GuestWire?.Host != address || request.Rules.Mode != TrafficMode.All ||
            request.Rules.OnFailure == FailPolicy.Off || continuity && !request.Settings.AutoReconnect)
            throw new InvalidDataException();
        return request;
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
