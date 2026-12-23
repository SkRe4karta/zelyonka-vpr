using System.Windows.Automation;
using System.Windows.Controls.Primitives;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // --audit only. Never show this window or attach it to a presentation source:
    // Loaded would start tray integration, proxy recovery and background work.
    internal static void AuditVpsAccess(string work)
    {
        static IEnumerable<T> Controls<T>(DependencyObject root) where T : UIElement
        {
            if (root is UIElement { Visibility: not Visibility.Visible }) yield break;
            if (root is T matched) yield return matched;
            foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
                foreach (var item in Controls<T>(child)) yield return item;
        }
        static void Expect(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException("VPS UI: " + message);
        }
        static void Click(DependencyObject root, string caption)
        {
            var button = Controls<Button>(root).FirstOrDefault(b => AutomationProperties.GetName(b) == caption);
            if (button == null || !button.IsEnabled) throw new InvalidOperationException("Missing VPS button: " + caption);
            button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, button));
        }

        var host = new Server
        {
            Name = "Audit VPS", Address = "203.0.113.1", Login = LoginKind.Password,
            Fingerprint = "SHA256:" + new string('A', 43)
        };
        var profile = ProvisionPlan.Prepare(host, new DeployChoice { Engine = Engine.WireGuard, Name = "Audit" }).Profile;
        ManagedService.Reconcile(profile, new(true, profile.ServiceDigest));
        var store = new ProfileVault(Path.Combine(work, Guid.NewGuid().ToString("N")));
        var ssh = new SshVault(store);
        var saved = ssh.Capture(host, "test-ssh-fixture");
        ssh.Update(host, saved, () => { });
        var app = new MainWindow(new ClientState { Servers = [host], Profiles = [profile] }, store);
        void NoPrompt(string action) => Expect(app.body.IsEnabled && app.modal.Visibility != Visibility.Visible &&
            !Controls<PasswordBox>(app.body).Any(), action + " must not ask for a password");
        PasswordBox SingleLogin()
        {
            Expect(app.body.IsEnabled && app.modal.Visibility != Visibility.Visible &&
                !Controls<CheckBox>(app.body).Any(c => AutomationProperties.GetName(c).Contains("Запомнить вход")),
                "expected inline SSH setup without an optional remember switch");
            var box = Controls<PasswordBox>(app.body).Single();
            Expect(box.IsEnabled && box.Password.Length == 0 && AutomationProperties.GetName(box) == "Пароль SSH",
                "exactly one empty SSH password field required");
            return box;
        }
        try
        {
            app.ShowCabinet(host.Id);
            NoPrompt("cabinet");
            int calls = 0;
            for (int i = 0; i < 2; i++)
                app.UseHost(host, resume: (verified, _) =>
                {
                    if (verified.Id == host.Id) calls++;
                });
            Expect(calls == 2, "repeat operations should reuse the verified profile immediately");
            NoPrompt("repeated SSH actions");
            Click(app.body, "Добавить");
            NoPrompt("add member");
            Expect(Controls<TextBox>(app.body).Any(t => AutomationProperties.GetName(t) == "Имя пользователя"),
                "member editor must open directly");
            app.Back();
            app.Keep(() => app.HostForm(host));
            NoPrompt("edit saved VPS");
            Click(app.body, "Заменить");
            SingleLogin().Password = "discarded-fixture";
            Click(app.body, "Отмена");
            NoPrompt("cancel replacement");
            Expect(File.ReadAllBytes(ssh.Location(host)).AsSpan().SequenceEqual(saved), "cancel overwrote saved login");
            Click(app.body, "Забыть");
            Click(app.modal, "Забыть");
            Expect(!ssh.Has(host), "forgotten login is still on disk");
            SingleLogin();
            app.Back();
            Click(app.body, "Сохранить вход SSH");
            SingleLogin();
            app.Back();

            // Deliberately test only the missing-login path. Never submit the form.
            app.MemberRequest(host, [profile], null);
            SingleLogin();
            Expect(Controls<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "Продолжить"),
                "missing login must offer one-time setup");
            app.Back();
            app.Keep(() => app.HostForm(null));
            SingleLogin();
            Expect(!app.started && app.tray == null && !app.pulse.IsEnabled && app.operation == null &&
                app.Data.Users.Count == 0 && !ssh.Has(host), "audit started background work or saved changes");
        }
        finally
        {
            app.CleanUp();
            if (ssh.Has(host)) ssh.Forget(host);
            File.Delete(store.Location);
            File.Delete(store.Backup);
            Directory.Delete(Path.GetDirectoryName(store.Location)!);
        }
    }
}
