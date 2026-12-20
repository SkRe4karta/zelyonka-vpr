using System.Net;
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
        "wg" => Engine.WireGuard, "awg" => Engine.AmneziaWG, "rtc" => Engine.OlcRtc,
        _ => throw new ClientException("Выберите протокол.")
    };

    internal async Task<Outcome> Review(Input input, CancellationToken ct)
    {
        pending = null;
        var state = vault.Load();
        var server = Target(state);
        var engine = Parse(input.Engine);
        if (state.Profiles.Any(p => p.Engine == engine))
            throw new ClientException("Профиль уже сохранён. Проверьте его статус перед повторной установкой.");
        var choice = new DeployChoice { Engine = engine, Port = input.Port, Subnet = input.Subnet, Name = $"Lab · {engine}",
            Mtu = engine == Engine.WireGuard ? 1420 : 1380 };
        if (engine == Engine.OlcRtc)
            choice.Meeting = new() { Room = RtcConfig.NormalizeRoom(ServiceKind.Telemost, input.Room), Key = RtcConfig.NewKey() };
        var spec = ProvisionPlan.Prepare(server, choice);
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
            input.Engine != current.Draft.Kind || string.IsNullOrEmpty(input.Secret))
            throw new ClientException("Нужны действующая проверка, подтверждение и пароль.");
        pending = null;
        var state = vault.Load();
        var server = Target(state);
        var profile = current.Draft.Profile;
        if (server.Id != current.Target.Id || state.Profiles.Any(p => p.Engine == profile.Engine))
            throw new ClientException("Состав профилей изменился. Повторите проверку.");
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
        var engine = Parse(input.Engine);
        var profile = state.Profiles.SingleOrDefault(p => p.Engine == engine) ??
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
            lines.Add(profile.Engine + " · " + string.Join("   ", data.Select(p => $"{p.Key}={p.Value}")));
        }
        return new(lines.Count > 0 ? string.Join("\n", lines) : "Нет служб стенда.");
    }

    private Outcome Save(ClientState state, Profile profile, ServiceReport result)
    {
        ManagedService.Reconcile(profile, result);
        vault.Save(state);
        return new($"{profile.Engine} · {profile.TunnelName}.service\n" +
            (result.Running ? "Служба активна" : "Служба остановлена") +
            " · Конфигурация совпадает.\nПрофиль сохранён отдельно под защитой Windows. Трафик не проверялся.",
            Ok: result.Running);
    }
}
