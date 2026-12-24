using System.Diagnostics;
using System.Security.Principal;
using System.Windows.Automation;
using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private readonly ReleaseClient releases = new();
    private ReleaseClient.Release? availableRelease;
    private CancellationTokenSource? periodicCheck;
    private DateTimeOffset checkAfter = DateTimeOffset.UtcNow.AddSeconds(15);
    private string? checkResult;

    private FrameworkElement UpdateCard()
    {
        var release = availableRelease;
        var check = ActionButton("Проверить обновления", CheckRelease, "refresh", "soft");
        check.IsEnabled = !Previewing;
        var automatic = Option("Проверять раз в сутки", Pref.CheckAppUpdates, enabled =>
        {
            Pref.CheckAppUpdates = enabled;
            if (!enabled) periodicCheck?.Cancel();
            else checkAfter = DateTimeOffset.UtcNow;
        });
        automatic.IsEnabled = !Previewing;
        string status = checkResult ?? (Pref.LastAppCheck is { } time
            ? $"Последняя проверка {time.LocalDateTime:dd.MM.yyyy в HH:mm}" : "Стабильные выпуски с GitHub");
        if (release != null)
            status = $"Доступна версия {release.Version}  ·  {SizeText(release.Size)}";
        var text = Detail(status, release == null ? "Muted" : "Accent");
        AutomationProperties.SetLiveSetting(text, AutomationLiveSetting.Polite);
        return Card(V(Between(Caption("Обновления"), Badge(ClientProduct.Version)), Gap(6), text, Gap(11),
            release == null ? check : V(ActionButton("Скачать и установить", () => ConfirmRelease(release), "refresh"),
                Gap(6), check), automatic), "Raised", 14, 14, "Line");
    }

    private void CheckRelease()
    {
        if (Previewing) return;
        periodicCheck?.Cancel();
        Work("Проверяем обновления…", releases.CheckAsync, release => ShowRelease(release, true),
            failed: _ =>
            {
                checkResult = "Не удалось получить данные с GitHub.";
                RenderBody();
            });
    }

    internal static bool CheckDue(DateTimeOffset? previous, DateTimeOffset now) =>
        previous == null || previous > now || now - previous >= TimeSpan.FromDays(1);

    // Independent of subscription refresh. Never replace a modal editor or a user's input.
    private async void MaybeCheckRelease()
    {
        var now = DateTimeOffset.UtcNow;
        if (Previewing || !Pref.CheckAppUpdates || periodicCheck != null || operation != null ||
            exiting || lifetime.IsCancellationRequested || now < checkAfter || !CheckDue(Pref.LastAppCheck, now)) return;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        periodicCheck = cts;
        checkAfter = now.AddHours(1);
        try
        {
            var release = await releases.CheckAsync(cts.Token);
            if (!cts.IsCancellationRequested && Pref.CheckAppUpdates) ShowRelease(release, false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!cts.IsCancellationRequested) checkResult = "GitHub недоступен. Повторим проверку позже.";
        }
        finally { periodicCheck = null; }
    }

    private void ShowRelease(ReleaseClient.Release? release, bool manual)
    {
        bool notify = release != null && release.Version != availableRelease?.Version;
        availableRelease = release;
        var now = DateTimeOffset.UtcNow;
        checkAfter = now.AddDays(1);
        // Recheck pending releases after a restart instead of persisting an executable URL.
        Pref.LastAppCheck = release == null ? now : null;
        checkResult = release == null ? $"Обновлений нет  ·  {now.LocalDateTime:HH:mm}" : null;
        if (pages.Count == 0 && operation == null && modal.Visibility != Visibility.Visible)
        {
            RenderChrome();
            if (tab == 3 && settingsIndex == 9 && (manual || !body.IsKeyboardFocusWithin)) RenderBody();
        }
        if (manual || !notify || !Pref.ShowNotifications) return;
        string message = $"Доступна версия {release!.Version}. Откройте «Настройки → Приложение».";
        if (!IsVisible || WindowState == WindowState.Minimized)
            tray?.ShowBalloonTip(4500, ClientProduct.Title, message, System.Windows.Forms.ToolTipIcon.Info);
        else if (operation == null && modal.Visibility != Visibility.Visible) Toast(message);
    }

    private void ConfirmRelease(ReleaseClient.Release release)
    {
        if (Previewing) return;
        if (session.Busy)
        {
            Toast("Отключите VPN перед установкой обновления.");
            return;
        }
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Toast("Для обновления запустите клиент без прав администратора.", true);
            return;
        }
        Confirm($"Обновить до {release.Version}?",
            $"С GitHub загрузится установщик ({SizeText(release.Size)}). Клиент проверит SHA-256, установит новую версию в папку программ Windows и перезапустится. Профили и настройки сохранятся. Подпись издателя отсутствует.",
            "Обновить", () => InstallRelease(release));
    }

    private void InstallRelease(ReleaseClient.Release release)
    {
        if (Previewing || session.Busy || operation != null || release != availableRelease) return;
        Save();
        var status = Txt("Получаем контрольные суммы…", 16, "Ink", true, true);
        var progress = new Progress<long>(count =>
            status.Text = count == release.Size ? "Проверяем установщик…" :
                $"Скачано {SizeText(count)} из {SizeText(release.Size)}  ·  {count * 100 / release.Size}%");
        var target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs", ClientProduct.Title, release.Version.ToString(), ClientProduct.Executable);
        Work("Обновляем приложение", async cancel =>
        {
            await releases.StageAsync(release, Path.Combine(ProfileVault.Root, "updates"), progress, async (file, token) =>
            {
                ValidateProgram(file, release.Version);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (cancelWork != null) cancelWork.IsEnabled = false;
                    status.Text = "Устанавливаем обновление…";
                });
                token.ThrowIfCancellationRequested();
                var start = new ProcessStartInfo(file) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(file)! };
                start.ArgumentList.Add("--stage-update");
                using var setup = Process.Start(start) ?? throw new ClientException("Не удалось запустить установщик.");
                await setup.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(5));
                if (setup.ExitCode != 0)
                    throw new ClientException("Установка не завершена. Проверьте свободное место и доступ к папке программ.");
                ValidateProgram(target, release.Version);
            }, cancel);
            cancel.ThrowIfCancellationRequested();
            return target;
        }, RestartUpdated, progressText: status);
    }

    private static void ValidateProgram(string path, Version version)
    {
        var info = FileVersionInfo.GetVersionInfo(path);
        if (info.ProductName != ClientProduct.Title || info.ProductVersion?.Split('+')[0] != version.ToString() ||
            info.FileVersion != version + ".0")
            throw new ClientException("Версия или имя файла обновления не совпадает с выпуском.");
    }

    private void RestartUpdated(string target)
    {
        if (session.Busy) throw new ClientException("Обновление установлено. Отключите VPN и откройте новую версию из меню «Пуск».");
        Save();
        var next = new ProcessStartInfo(target) { WorkingDirectory = Path.GetDirectoryName(target)!, UseShellExecute = false };
        next.ArgumentList.Add("--updated");
        if (vault!.IsLab)
        {
            next.ArgumentList.Add("--lab");
            next.ArgumentList.Add(new DirectoryInfo(Path.GetDirectoryName(vault.Location)!).Name);
        }
        // The new client waits for our single-instance mutex before reading the vault.
        using var child = Process.Start(next) ?? throw new ClientException("Откройте новую версию из меню «Пуск».");
        if (Environment.ProcessPath is string previous) UpdateLaunchers(previous, target);
        exiting = true;
        Close();
    }

    internal static string? MigratedCommand(string? existing, string previous, string target)
    {
        foreach (bool stand in new[] { false, true })
            if (string.Equals(existing, StartupCommand(previous, stand), StringComparison.OrdinalIgnoreCase))
                return StartupCommand(target, stand);
        return null;
    }

    private static void UpdateLaunchers(string previous, string target)
    {
        // Only retarget launchers that point at this exact copy. Preserve arguments
        // and leave independent installations and custom startup commands alone.
        try
        {
            using var run = Registry.CurrentUser.OpenSubKey(StartupRegistryKey, writable: true);
            var current = run?.GetValue(StartupName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            if (MigratedCommand(current, previous, target) is string command) run!.SetValue(StartupName, command);
        }
        catch (Exception e) when (e is not OutOfMemoryException) { }
        foreach (var folder in new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.Programs })
        foreach (var suffix in new[] { "", " Local" })
        {
            try
            {
                string directory = Environment.GetFolderPath(folder);
                if (string.IsNullOrEmpty(directory)) continue;
                string file = Path.Combine(directory, ClientProduct.Title + suffix + ".lnk");
                if (!File.Exists(file) || (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) continue;
                dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
                dynamic shortcut = shell.CreateShortcut(file);
                if (!string.Equals((string)shortcut.TargetPath, previous, StringComparison.OrdinalIgnoreCase)) continue;
                shortcut.TargetPath = target;
                shortcut.WorkingDirectory = Path.GetDirectoryName(target);
                if (string.Equals(((string)shortcut.IconLocation).Split(',')[0], previous, StringComparison.OrdinalIgnoreCase))
                    shortcut.IconLocation = target + ",0";
                shortcut.Save();
            }
            catch (Exception e) when (e is not OutOfMemoryException) { }
        }
    }
}
