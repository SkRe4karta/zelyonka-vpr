using System.Net;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using Zelyonka.Windows;

namespace Zelyonka.Lab;

internal sealed record Outcome(string Text, string? Ticket = null, bool Ok = true);
internal sealed record Input(string Secret = "", string Ticket = "", string Room = "", string Engine = "",
    int Port = 0, string Subnet = "", bool Confirm = false);

internal sealed class Deployment(IPAddress address, string pin, CoreKit kit)
{
    private sealed record Plan(string Ticket, DateTime Deadline, Server Target, ProvisionPlan Draft, HostReport Report);
    private Plan? pending;
    private readonly ProfileVault vault = ProfileVault.Lab(address.ToString());
    private Server Target(ClientState state)
    {
        if (pin.Length == 0)
            throw new ClientException("Сначала сверьте отпечаток SSH и запустите стенд с параметром --pin.");
        if (state.Servers.Count == 0)
            state.Servers.Add(new Server { Address = address.ToString(), Name = "VPS Lab", Username = "root",
                Login = LoginKind.Password, Fingerprint = pin });
        var host = state.Servers.Single();
        if (host.Fingerprint != pin || host.Address != address.ToString() || host.Port != 22 ||
            host.Username != "root" || host.Login != LoginKind.Password)
            throw new ClientException("Адрес или ключ отличается от закреплённого. Запрос остановлен.");
        return host;
    }

    private static Engine Parse(string kind) => kind switch
    {
        "wg" => Engine.WireGuard, "awg" => Engine.AmneziaWG, "rtc" or "guest" => Engine.OlcRtc,
        _ => throw new ClientException("Выберите протокол.")
    };

    private static bool Matches(Profile p, string kind) =>
        p.Engine == Parse(kind) && (p.Rtc?.Guest == true) == (kind == "guest");

    private static void CheckNew(ClientState state, string kind, Profile profile)
    {
        if (!Matches(profile, kind) || state.Profiles.Any(p => Matches(p, kind)))
            throw new ClientException("Сначала проверьте статус сохранённого профиля этого протокола.");
        if (profile.Rtc is { Service: ServiceKind.Telemost } rtc &&
            state.Profiles.Any(p => p.Rtc is { Service: ServiceKind.Telemost } other && other.Room == rtc.Room))
            throw new ClientException("Укажите отдельную встречу. В этой уже работает другая служба.");
        if (kind == "guest") _ = GuestChannel.Resolve(state, profile);
    }

    internal async Task<Outcome> Review(Input input, CancellationToken ct)
    {
        pending = null;
        var state = vault.Load();
        var server = Target(state);
        var engine = Parse(input.Engine);
        var choice = new DeployChoice { Engine = engine, Port = input.Port, Subnet = input.Subnet, Name = $"Lab · {engine}",
            Mtu = engine == Engine.WireGuard ? 1420 : 1380 };
        if (engine == Engine.OlcRtc)
            choice.Meeting = new() { Room = RtcConfig.NormalizeRoom(ServiceKind.Telemost, input.Room), Key = RtcConfig.NewKey() };
        if (input.Engine == "guest")
        {
            var wire = state.Profiles.SingleOrDefault(p => GuestChannel.Eligible(p) && p.ServerId == server.Id);
            if (wire == null || !wire.ServiceRunning || wire.Host != server.Address)
                throw new ClientException("Проверьте статус установленного WireGuard на этом VPS.");
            choice.Name = LabGuestProfile.Name;
            choice.GuestWire = wire;
            choice.Meeting!.Transport = RtcTransport.TelemostWireGuard;
            choice.Meeting.WireProfileId = wire.Id;
            choice.Meeting.WirePort = wire.Port;
            choice.Meeting.BatchSize = 8;
            choice.Meeting.Udp = true;
        }
        var spec = ProvisionPlan.Prepare(server, choice);
        CheckNew(state, input.Engine, spec.Profile);
        state.Settings.InitializeNew(spec.Profile);
        var report = await RemoteHost.PreflightAsync(server, input.Secret, 20, spec, ct);
        server.VerifiedAt = DateTimeOffset.UtcNow;
        server.LastPlatform = report.Platform;
        vault.Save(state);
        var ticket = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
        pending = new(ticket, DateTime.UtcNow.AddMinutes(20), server, spec, report);
        return new(report.Summary(spec), ticket);
    }

    internal async Task<Outcome> Install(Input input, CancellationToken ct)
    {
        var current = pending;
        if (current == null || !input.Confirm || input.Ticket != current.Ticket || current.Deadline <= DateTime.UtcNow ||
            !Matches(current.Draft.Profile, input.Engine) || string.IsNullOrEmpty(input.Secret))
            throw new ClientException("Нужны действующая проверка, подтверждение и пароль.");
        pending = null;
        var state = vault.Load();
        var server = Target(state);
        var profile = current.Draft.Profile;
        if (server.Id != current.Target.Id)
            throw new ClientException("Состав профилей изменился. Повторите проверку.");
        CheckNew(state, input.Engine, profile);
        state.Add(profile);
        StateValidation.Check(state);
        vault.Save(state);
        var result = await RemoteHost.InstallAsync(server, input.Secret, 20, current.Draft, current.Report, kit, ct);
        return Save(state, profile, result);
    }

    internal async Task<Outcome> Status(Input input, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        var profile = state.Profiles.SingleOrDefault(p => Matches(p, input.Engine)) ??
            throw new ClientException("У этого протокола пока нет профиля на стенде.");
        var result = await RemoteHost.ManageAsync(server, input.Secret, 20, profile, HostAction.Status, ct);
        return Save(state, profile, result);
    }

    internal async Task<Outcome> Counters(Input input, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        var lines = new List<string>();
        foreach (var profile in state.Profiles)
        {
            var data = await RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct);
            lines.Add(profile.TypeLabel + " · " + string.Join("   ", data.Select(p => $"{p.Key}={p.Value}")));
        }
        return new(lines.Count > 0 ? string.Join("\n", lines) : "Нет служб стенда.");
    }

    internal async Task<Outcome> Ingress(Input input, string target, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        var profile = state.Profiles.Single(p => Matches(p, input.Engine));
        if (!input.Confirm || input.Ticket != target || profile.Tab != 1 || input.Port != profile.Port)
            throw new ClientException("Сверьте протокол, порт профиля и цепочку.");
        var parts = target.Split('/');
        if (!await RemoteHost.OpenIngressAsync(server, input.Secret, profile, parts[0], parts[1], ct))
            throw new ClientException("Сервер не подтвердил правило.");
        return new($"Подтверждено · inet {target} · UDP {profile.Port} · {profile.TunnelName}");
    }

    internal async Task<Outcome> GuestTrial(Input input, string task, CancellationToken ct)
    {
        var action = task switch
        {
            "rtc-guest" => GuestTrialAction.Start, "rtc-restore" => GuestTrialAction.Restore,
            "rtc-check" => GuestTrialAction.Check, _ => throw new ClientException("Нет такой операции.")
        };
        if (input.Engine != "rtc" || action != GuestTrialAction.Check && !input.Confirm)
            throw new ClientException("Подтвердите временную смену службы Телемоста.");
        var state = vault.Load();
        var server = Target(state);
        if (action == GuestTrialAction.Start && state.Profiles.Any(p => Matches(p, "guest")))
            throw new ClientException("Для проверки используйте отдельную службу Телемост + WireGuard.");
        var original = state.Profiles.Single(p => Matches(p, "rtc") && p.ServerId == server.Id);
        var wire = state.Profiles.Single(p => GuestChannel.Eligible(p) && p.ServerId == server.Id);
        bool guest = await RemoteHost.GuestTrialAsync(server, input.Secret, original, wire, action, kit, ct);
        return new(guest ? "Гость Телемоста активен. Таймер возврата работает. SHA-256 проверен." :
            "Штатное ядро olcRTC активно. SHA-256 проверен. Временная конфигурация отключена.",
            Ok: action == GuestTrialAction.Check || guest == (action == GuestTrialAction.Start));
    }

    internal async Task<Outcome> Conference(Input input, string task, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        if (input.Engine == "guest" && task == "rtc-restart" && input.Confirm)
        {
            var guest = state.Profiles.Single(p => Matches(p, "guest") && p.ServerId == server.Id);
            if (guest.PendingInstall || guest.PendingMeeting != null)
                throw new ClientException("Сначала сверьте статус службы Телемост + WireGuard.");
            _ = GuestChannel.Resolve(state, guest);
            return Save(state, guest, await RemoteHost.ManageAsync(server, input.Secret, 25, guest, HostAction.Restart, ct));
        }
        var profile = state.Profiles.Single(p => Matches(p, "rtc"));
        if (!input.Confirm || input.Engine != "rtc" || profile.PendingInstall || profile.PendingMeeting != null)
            throw new ClientException("Сначала сверьте статус службы olcRTC и подтвердите перезапуск.");
        var action = HostAction.Restart;
        if (task != "rtc-restart")
        {
            var edit = state.Copy(profile);
            var options = edit.Rtc!;
            if (options.Service != ServiceKind.Telemost) throw new ClientException("Нужна комната Телемоста.");
            if (task is "rtc-auto" or "rtc-ice")
                options.ServerIceAddress = task == "rtc-ice" ? address.ToString() : "";
            else
            {
                options.Transport = task switch
                {
                    "rtc-data" => RtcTransport.DataChannel, "rtc-sei" => RtcTransport.Sei,
                    "rtc-video" => RtcTransport.Video, _ => RtcTransport.Vp8
                };
                (options.Frames, options.BatchSize, options.MaxPayload) = task switch
                {
                    "rtc-light" => (20, 8, 960),
                    "rtc-single" => (25, 1, 0),
                    "rtc-small" => (30, 1, 384),
                    "rtc-60" => (60, 64, 0),
                    _ => (30, 64, 0)
                };
            }
            if (RtcConfig.Build(options) == RtcConfig.Build(profile.Rtc!))
                throw new ClientException("Этот режим уже выбран.");
            ManagedService.Stage(profile, edit);
            vault.Save(state);
            action = HostAction.ReplaceMeeting;
        }
        return Save(state, profile, await RemoteHost.ManageAsync(server, input.Secret, 25, profile, action, ct));
    }

    internal async Task<Outcome> FilterMap(Input input, CancellationToken ct)
    {
        var state = vault.Load();
        return new(await RemoteHost.FilterMapAsync(Target(state), input.Secret, state.Profiles.First(p=>p.Engine == Engine.WireGuard), ct));
    }

    internal async Task<Outcome> Peer(Input input, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        var profile = state.Profiles.Single(p => Matches(p, input.Engine));
        if (profile.Engine is not (Engine.WireGuard or Engine.AmneziaWG) || profile.Host != server.Address)
            throw new ClientException("Проверка доступна для управляемого профиля WireGuard или AmneziaWG.");
        var before = await RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct);
        int outside = await PeerProbe.Network(kit, profile, ct);
        var after = await RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct);
        var batch = await PeerProbe.Batch(kit, profile, ct);
        try
        {
            int inside = await RemoteHost.TestLocalPeerAsync(server, input.Secret, profile, batch, ct);
            return new($"Получено по сети, байт · {outside}\nОтвет на самом VPS, байт · {inside}\n" +
                $"Вход · {after["INPUT"] - before["INPUT"]} пакетов, {after["input_bytes"] - before["input_bytes"]} байт",
                Ok: outside > 0 && inside > 0);
        }
        finally { CryptographicOperations.ZeroMemory(batch); }
    }

    internal async Task<Outcome> GuestPath(Laptop laptop, Input input, CancellationToken ct)
    {
        if (input.Engine != "guest") throw new ClientException("Выберите отдельную службу Телемост + WireGuard.");
        var state = vault.Load();
        var server = Target(state);
        var details = LabGuestProfile.From(state, server.Address);
        var meeting = state.Profiles.Single(p => p.Id == details.ProfileId);
        var wire = state.Profiles.Single(p => p.Id == details.WireId);
        var before = await RemoteHost.CountersAsync(server, input.Secret, 20, wire, ct);
        // A fresh input ensures no part of the VPS credentials is sent to the laptop.
        var laptopResult = await laptop.Test("direct-guest", new Input(), ct);
        var path = await RemoteHost.CountersAsync(server, input.Secret, 20, meeting, ct);
        var after = await RemoteHost.CountersAsync(server, input.Secret, 20, wire, ct);
        var result = GuestEvidence.Compare(before, after, path);
        return new($"HTTPS с ноутбука · {laptopResult.Text}\n" +
            $"Сокет гостя на VPS · {(result.LocalSocket ? "совпадает" : "не подтверждён")}\n" +
            $"Счётчики WireGuard · принято {result.Received} Б · отправлено {result.Sent} Б\n" +
            $"Автозапуск обеих служб · {(result.AutoStart ? "включён" : "не подтверждён")}\n" +
            (result.Verified ? "Прямой путь через VPS подтверждён." : "Недостаточно данных для подтверждения прямого пути."),
            Ok: laptopResult.Ok && result.Verified);
    }

    internal async Task<Outcome> MeasureBridge(Laptop laptop, Input input, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        var profile = state.Profiles.Single(p => Matches(p, "rtc"));
        if (input.Engine != "rtc") throw new ClientException("Выберите Телемост.");
        _ = MeetingTuning.From(profile);
        // The VPS password stays on this PC. Use the existing lab vault on the laptop.
        var observe = RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct, observeTraffic: true);
        await Task.Delay(1500, ct);
        var test = laptop.Test("bridge", new Input(), ct);
        await Task.WhenAll(observe, test);
        var totals = await observe;
        var result = await test;
        string line = totals.TryGetValue("trace_samples", out var n) && n > 0
            ? $"VPS · замеров {n}, отправлено {totals["trace_tx"]}, получено {totals["trace_rx"]} байт"
            : "Соединение с сайтом за время наблюдения на VPS не зафиксировано.";
        return new($"Ноутбук · {result.Text}\n{line}", Ok: result.Ok);
    }

    internal async Task<Outcome> Measure(Input input, CancellationToken ct)
    {
        var state = vault.Load();
        var server = Target(state);
        var engine = Parse(input.Engine);
        var profile = state.Profiles.Single(p => Matches(p, input.Engine));
        var first = await RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct);
        var exe = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(kit.Location(CoreKit.Xray))!, "..", ClientProduct.Executable));
        if (!File.Exists(exe))
            throw new ClientException($"Рядом с папкой cores нет {ClientProduct.Executable}. Проверьте комплект стенда.");
        var start = new ProcessStartInfo(exe) {
            ArgumentList = { "--lab-signals", address.ToString(), input.Engine },
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        var observe = RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct, observeTraffic: true);
        await Task.Delay(2500, ct);
        using var process = Process.Start(start) ?? throw new ClientException("Сборка не запустилась.");
        string events;
        try
        {
            var stdout = process.StandardOutput.ReadToEndAsync(ct);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, ct);
            await process.WaitForExitAsync(ct);
            await stderr;
            events = (await stdout).Trim();
            if (events.Length > 2048 || !Regex.IsMatch(events, @"\Aresult=[0-9]+( [a-z0-9_]+=[0-9]+)*\z"))
                events = "Этап " + process.ExitCode;
        }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        var during = await observe;
        var last = await RemoteHost.CountersAsync(server, input.Secret, 20, profile, ct);
        var delta = new[] { "INPUT", "input_bytes", "checksum_errors", "FORWARD", "nat", "rx", "tx", "in_bytes", "out_bytes" }
            .Where(k => first.ContainsKey(k) && last.ContainsKey(k))
            .Select(k => k + "=" + (last[k] - first[k]));
        var line = during.TryGetValue("udp_in", out var incoming)
            ? $"UDP за 14 с · вход {incoming}, выход {during["udp_out"]}\n" : "";
        if (during.TryGetValue("trace_samples", out var seen))
            line += $"HTTPS на VPS · замеров {seen}, отправлено {during["trace_tx"]}, получено {during["trace_rx"]} байт\n";
        return new($"{engine} · {events}\n" + line + "Изменение · " + string.Join(" ", delta) +
            "\nИтог · " + string.Join(" ", last.Select(p => $"{p.Key}={p.Value}")), Ok: process.ExitCode == 0);
    }

    private Outcome Save(ClientState state, Profile profile, ServiceReport result)
    {
        ManagedService.Reconcile(profile, result);
        vault.Save(state);
        return new($"{profile.TypeLabel} · {profile.TunnelName}.service\n" +
            (result.Running ? "Служба активна" : "Служба остановлена") +
            " · Конфигурация совпадает.\nПрофиль сохранён отдельно под защитой Windows. Трафик не проверялся.",
            Ok: result.Running);
    }
}
