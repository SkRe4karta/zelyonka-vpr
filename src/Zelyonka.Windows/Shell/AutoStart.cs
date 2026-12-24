using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // One opt-in Run entry for the current Windows user. No credentials or host
    // addresses in the command. Do not copy this OS setting into a backup.
    private const string StartupRegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupName = "zelenoglasska";

    internal static string StartupCommand(string executable, bool stand)
    {
        if (!Path.IsPathFullyQualified(executable) || executable.Contains('"') ||
            !string.Equals(Path.GetFileName(executable), ClientProduct.Executable, StringComparison.OrdinalIgnoreCase))
            throw new ClientException("Для автозапуска откройте zelenoglasska.exe из папки приложения.");
        var line = "\"" + executable + "\" --startup" + (stand ? " --stand" : "");
        if (line.Length > 260)
            throw new ClientException("Для автозапуска переместите приложение в папку с более коротким путём.");
        return line;
    }

    private FrameworkElement StartupOptions()
    {
        string? command = null;
        string? current = null;
        string? warning = null;
        if (!Previewing)
        {
            try
            {
                command = StartupCommand(Environment.ProcessPath ?? "", vault!.IsLab);
                using var run = Registry.CurrentUser.OpenSubKey(StartupRegistryKey);
                current = run?.GetValue(StartupName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            }
            catch (Exception ex) when (ex is ClientException or IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                warning = Feedback.Explain(ex);
            }
        }
        bool registered = command != null && string.Equals(command, current, StringComparison.OrdinalIgnoreCase);
        var start = Switch("Запускать в трее с Windows", registered).MarginOf(2, 8);
        start.IsEnabled = !Previewing && warning == null && command != null;
        start.Click += (_, _) => Safe(() =>
        {
            start.IsChecked = registered;
            if (Previewing || command == null || warning != null) return;
            void Apply()
            {
                if (!registered && vault!.IsLab && ProfileVault.SingleStand().Location != vault.Location)
                    throw new ClientException("Выберите единственный стенд для автозапуска.");
                using var run = Registry.CurrentUser.CreateSubKey(StartupRegistryKey, writable: true);
                object? existing = run.GetValue(StartupName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (!Equals(current, existing))
                    throw new ClientException("Параметры автозапуска изменились. Откройте настройки заново.");
                if (registered) run.DeleteValue(StartupName);
                else run.SetValue(StartupName, command, RegistryValueKind.String);
                RenderBody();
            }
            if (!registered && current != null)
                Confirm("Сменить автозапуск?", "В Windows уже есть запись автозапуска. Заменить её этой копией клиента?", "Заменить", Apply);
            else Apply();
        });

        var connect = Switch("Подключаться при запуске", Pref.ConnectAtLaunch).MarginOf(2, 8);
        connect.IsEnabled = !Previewing;
        connect.Click += (_, _) => Safe(() =>
        {
            connect.IsChecked = Pref.ConnectAtLaunch;
            if (Previewing) return;
            if (Pref.ConnectAtLaunch)
            {
                Commit(state => state.Settings.ConnectAtLaunch = false);
                RenderBody();
                return;
            }
            var profile = CurrentProfile(trayLastTab);
            if (profile == null || !CanLaunch(profile))
                throw new ClientException("Сначала выберите готовый профиль на вкладке подключения.");
            Confirm("Включить автоподключение?",
                "Клиент будет запускать последний выбранный профиль без подтверждения. Сейчас выбран " +
                Friendly(profile) + ". Адаптер может запросить права Windows.",
                "Включить", () =>
                {
                    Commit(state =>
                    {
                        state.Settings.ConnectAtLaunch = true;
                        state.Settings.LastProtocolTab = profile.Tab;
                        state.Selected[profile.Tab] = profile.Id;
                    });
                    RenderBody();
                });
        });
        return V(Caption("Запуск"), start, warning == null ? null : Detail(warning, "Warn"), Line(), connect);
    }

    // Do not silently substitute a fallback profile if a feed was removed or
    // a developer-only profile was last selected.
    private static bool CanLaunch(Profile profile) =>
        profile is { Archived: false, PendingInstall: false, PendingMeeting: null } &&
        (profile.Engine != Engine.OlcRtc || profile.Rtc is { Guest: false });

    internal static Profile? StartupProfile(ClientState data)
    {
        int index = data.Settings.LastProtocolTab;
        if (!data.Settings.ConnectAtLaunch || index is < 0 or > 2 || !data.Selected.TryGetValue(index, out var selected))
            return null;
        return data.Profiles.FirstOrDefault(p => p.Id == selected && p.Tab == index && CanLaunch(p));
    }

    internal void PrepareLaunch(bool startup)
    {
        if (Previewing) return;
        if (startup)
        {
            ShowActivated = false;
            ShowInTaskbar = false;
            WindowState = WindowState.Minimized;
        }

        // ConfigureTray, recovery of the previous Windows proxy and the main
        // session change handler must all be installed before this callback.
        Loaded += Launch;
        void Launch(object sender, RoutedEventArgs args)
        {
            Loaded -= Launch;
            if (startup)
            {
                if (tray != null) Hide();
                ShowInTaskbar = true;
                ShowActivated = true;
                WindowState = WindowState.Normal;
            }
            if (!Pref.ConnectAtLaunch || session.Busy || lifetime.IsCancellationRequested) return;
            try
            {
                var selected = StartupProfile(Data) ??
                    throw new ClientException("Автоподключение пропущено. Выберите доступный профиль.");
                var request = SessionRequest.Capture(Data, selected);
                request.ValidateConfiguration(kit);
                session.Start(request);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                ReportConnectionProblem("Автоподключение пропущено", Feedback.Explain(ex));
            }
        }
    }
}
