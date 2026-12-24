using System.Security.Principal;
using System.Windows.Threading;

namespace Zelyonka.Windows;

public partial class App : Application
{
    private Mutex? mutex;
    private EventWaitHandle? activate;
    private RegisteredWaitHandle? registration;
    private bool ownsMutex;
    internal static bool ValidLaunch(string[] args) => args is [] or ["--startup"] or ["--stand"]
        or ["--updated"] or ["--updated", "--stand"] or ["--updated", "--lab", _]
        or ["--startup", "--stand"] or ["--lab", _] or ["--demo"] or ["--demo-vps"];
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        CultureInfoSetup();
        bool diagnostic = e.Args is ["--snapshots", _] or ["--audit", _] or ["--loopback-check", _];
        bool interactive = ValidLaunch(e.Args);
        try
        {
            if (e.Args.Length > 0 && e.Args[0].StartsWith("--lab-", StringComparison.Ordinal))
            {
                Shutdown(Task.Run(() => LabCheck.Run(e.Args)).GetAwaiter().GetResult());
                return;
            }
            if (e.Args is ["--broker", string pipe])
            {
                Shutdown(Broker.Run(pipe));
                return;
            }
            if (diagnostic)
            {
                try
                {
                    if (e.Args[0] == "--loopback-check")
                    {
                        Directory.CreateDirectory(e.Args[1]);
                        Task.Run(() => LoopbackCheck.Run(e.Args[1])).GetAwaiter().GetResult();
                    }
                    else
                        Preview.Run(e.Args[1], e.Args[0] == "--audit");
                    Shutdown(0);
                }
                catch (Exception err)
                {
                    if (Directory.Exists(e.Args[1]))
                        File.WriteAllText(Path.Combine(e.Args[1], "failure.log"), err.GetType().Name + "\n" + err.StackTrace);
                    Shutdown(1);
                }
                return;
            }
            // A malformed diagnostic, broker or lab argument must never open
            // the interactive vault or restore an existing window.
            if (!interactive) { Shutdown(64); return; }
            if (e.Args is ["--demo"] or ["--demo-vps"])
            {
                var demo = Preview.Demo();
                MainWindow = demo;
                DispatcherUnhandledException += HandleError;
                demo.Show();
                if (e.Args[0] == "--demo-vps") demo.OpenDemoCabinet();
                return;
            }
            bool updated = e.Args is ["--updated", ..];
            var args = updated ? e.Args[1..] : e.Args;
            bool startup = args is ["--startup"] or ["--startup", "--stand"];
            bool stand = args is ["--stand"] or ["--startup", "--stand"];
            bool lab = stand || args is ["--lab", _];
            using var identity = WindowsIdentity.GetCurrent();
            var suffix = identity.User!.Value;
            mutex = new Mutex(true, @"Local\zelyonka-vpr-" + suffix, out ownsMutex);
            if (updated && !ownsMutex)
            {
                try { ownsMutex = mutex.WaitOne(TimeSpan.FromSeconds(30)); }
                catch (AbandonedMutexException) { ownsMutex = true; }
            }
            activate = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\zelyonka-open-" + suffix);
            if (!ownsMutex)
            {
                if (startup) { Shutdown(0); return; }
                if (lab)
                {
                    MessageBox.Show("Перед открытием стенда закройте запущенный клиент через Ctrl+Q.", ClientProduct.Title);
                    Shutdown(1);
                    return;
                }
                activate.Set();
                Shutdown(0);
                return;
            }
            var store = stand ? ProfileVault.SingleStand() :
                lab ? ProfileVault.Lab(args[1]) : new ProfileVault(ProfileVault.Root);
            ClientState state;
            try
            {
                state = store.Load();
            }
            catch (Exception err)
            {
                if (!File.Exists(store.Backup) || MessageBox.Show(Feedback.Explain(err) + "\n\nВосстановить предыдущую зашифрованную копию?",
                    ClientProduct.Title, MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
                {
                    if (!File.Exists(store.Backup))
                        MessageBox.Show(Feedback.Explain(err), ClientProduct.Title);
                    Shutdown(2);
                    return;
                }
                state = ProfileVault.Read(store.Backup);
                state.Settings.ConnectAtLaunch = false;
                if (File.Exists(store.Location))
                    File.Copy(store.Location, store.Location + ".bad-" + Guid.NewGuid().ToString("N"));
                ProfileVault.Atomic(store.Location, ProfileVault.Protect(state));
                state = store.Load();
            }
            var window = new MainWindow(state, store);
            if (!updated) window.PrepareLaunch(startup);
            MainWindow = window;
            DispatcherUnhandledException += HandleError;
            registration = ThreadPool.RegisterWaitForSingleObject(activate, (_, _) => Dispatcher.BeginInvoke(window.Reveal), null, Timeout.Infinite, false);
            window.Show();
            if (updated) window.Toast("Установлена версия " + ClientProduct.Version + ".");
        }
        catch (Exception ex)
        {
            if (interactive && e.Args.FirstOrDefault() != "--startup")
                MessageBox.Show(Feedback.Explain(ex), ClientProduct.Title, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    static void CultureInfoSetup()
    {
        var culture = System.Globalization.CultureInfo.GetCultureInfo("ru-RU");
        System.Globalization.CultureInfo.CurrentCulture = culture;
        System.Globalization.CultureInfo.CurrentUICulture = culture;
    }
    private void HandleError(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        if (MainWindow is MainWindow shell && e.Exception is not (OutOfMemoryException or StackOverflowException))
        {
            e.Handled = true;
            shell.Toast(Feedback.Explain(e.Exception), true);
        }
    }
    protected override void OnExit(ExitEventArgs e)
    {
        registration?.Unregister(null);
        activate?.Dispose();
        if (ownsMutex)
            mutex?.ReleaseMutex();
        mutex?.Dispose();
        base.OnExit(e);
    }
}
