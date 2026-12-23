using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Zelyonka.Windows;

internal enum ComponentState
{
    Verified, Missing, Unavailable, Rejected
}

internal sealed record ComponentInfo(string File, string Name, string Version)
{
    internal static readonly ComponentInfo[] All = [
        new(CoreKit.Xray,"Xray-core","26.11.9"),
        new(CoreKit.SingBox,"sing-box · TUN","1.14.10"),
        new(CoreKit.Tun2Proxy,"tun2proxy · TUN","0.8.10"),
        new(CoreKit.Awg,"AmneziaWG","3.1.20261116"),
        new(CoreKit.Rtc,"olcRTC","0.19.0"),
        new(CoreKit.Guest,"Телемост + WireGuard","1 · Windows x64"),
        new(CoreKit.Wintun,"Wintun","Windows x64"),
        new(CoreKit.RtcServer,"olcRTC · VPS","0.19.0 · Linux x64"),
        new(CoreKit.GuestServer,"Телемост + WireGuard · VPS","1 · Linux x64"),
        new(CoreKit.AwgServer,"amneziawg-go · VPS","3.1.20261116 · Linux x64")
    ];

    internal static IEnumerable<ComponentInfo> Visible(bool developerMode) =>
        developerMode ? All : All.Where(i => i.File is not (CoreKit.Guest or CoreKit.GuestServer or CoreKit.Rtc or CoreKit.RtcServer));

    internal static Dictionary<string, ComponentState> Inspect(CoreKit kit, CancellationToken cancel, bool developerMode = true)
    {
        var result = new Dictionary<string, ComponentState>();
        foreach (var item in Visible(developerMode))
        {
            cancel.ThrowIfCancellationRequested();
            try
            {
                if (!System.IO.File.Exists(kit.Location(item.File)))
                {
                    result.Add(item.File, ComponentState.Missing);
                    continue;
                }
                using var handle = kit.OpenVerified(item.File);
                result.Add(item.File, ComponentState.Verified);
            }
            catch (ClientException) { result.Add(item.File, ComponentState.Rejected); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                result.Add(item.File, ComponentState.Unavailable);
            }
        }
        return result;
    }

    // Only fixed labels, enum values, version numbers and counts. Never
    // include log text, exception messages or data supplied by a provider.
    internal static string Describe(ClientState state, SessionStatus session, bool demo, Dictionary<string, ComponentState> components,
        bool developerMode = false)
    {
        developerMode |= demo;
        var report = new StringBuilder();
        var assembly = typeof(App).Assembly;
        var ver = ClientProduct.Version;
        var revision = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+').LastOrDefault();
        report.AppendLine($"{ClientProduct.Title} {ver}" + (demo ? " · демо" : ""));
        if (revision is { Length: 40 } && revision.All(char.IsAsciiHexDigit))
            report.AppendLine("Git " + revision[..12]);
        report.AppendLine($"Windows {Environment.OSVersion.Version} · {RuntimeInformation.OSArchitecture}");
        report.AppendLine($".NET {Environment.Version} · {RuntimeInformation.ProcessArchitecture}");
        report.AppendLine();
        report.AppendLine("Проверка SHA-256");
        foreach (var item in Visible(developerMode))
        {
            string label = components.GetValueOrDefault(item.File, ComponentState.Unavailable) switch
            {
                ComponentState.Verified => "совпадает",
                ComponentState.Missing => "файл отсутствует",
                ComponentState.Rejected => "не совпадает",
                _ => "нет доступа"
            };
            report.AppendLine($"{item.Name} {item.Version} — {label}");
        }
        report.AppendLine();
        report.AppendLine("Состояние сеанса — " + session.Stage);
        if (session.FilterError is { } problem)
            report.AppendLine(problem.Summary());
        if (session.Busy)
            report.AppendLine("Режим — " + session.Access);
        report.AppendLine($"IPv6 — {state.Settings.UseIPv6} · LAN — {state.Settings.AllowLan}");
        report.AppendLine($"Общие правила — {state.Rules.Effective().Count()} · {state.Rules.Mode} · {state.Rules.OnFailure}");
        foreach (var kind in Enum.GetValues<Engine>())
        {
            if (!developerMode && kind == Engine.OlcRtc) continue;
            int count = state.Profiles.Count(p => p.Engine == kind && !p.Archived);
            report.AppendLine($"{kind} — {count}");
        }
        report.AppendLine("Незавершённые операции VPS — " + state.Profiles.Count(p =>
            (developerMode || p.Engine != Engine.OlcRtc) && (p.PendingInstall || p.PendingMeeting != null)));
        return report.ToString().TrimEnd();
    }
}

internal sealed partial class MainWindow
{
    private void Diagnostics()
    {
        bool showDeveloper = DeveloperMode;
        Work("Проверяю локальные компоненты…", ct => Task.FromResult(ComponentInfo.Inspect(kit, ct, showDeveloper)), OpenDiagnostics, true);
    }
    private void OpenDiagnostics(Dictionary<string, ComponentState> components)
    {
        string report = ComponentInfo.Describe(Data, session.Status, demo, components, DeveloperMode);
        bool success = ComponentInfo.Visible(DeveloperMode).All(item =>
            components.TryGetValue(item.File, out var status) && status == ComponentState.Verified);
        string title = success ? "Контрольные суммы совпали" : "Проверьте папку cores";
        string detail = success ? "Все компоненты проверены. Доступность серверов проверяется отдельно." :
            "Отсутствующие или изменённые компоненты восстановите из доверенной сборки.";
        Log(title + ".");
        Push(() =>
        {
            var fields = V(Note(title + ". " + detail, success ? "check" : "info", success ? "Accent" : "Warn", success ? "Tint" : "WarnTint"),
                Gap(12), Detail("Отчёт не содержит адресов серверов, имён профилей и ключей. Данные не отправляются автоматически."),
                Gap(10), Txt(report, 13.3, "Ink", false, true));
            var buttons = demo ? ActionButton("Готово", Back, "check") :
                ActionButton("Сохранить отчёт", () => Safe(() => WriteConfig("zelyonka-report.txt", "Текст|*.txt", report)), "file");
            return Editor("Локальная диагностика", fields, buttons);
        });
    }
}
