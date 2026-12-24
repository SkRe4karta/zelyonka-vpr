using System.IO;
using System.Globalization;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Zelyonka.Core;
using Zelyonka.Windows;

namespace Zelyonka.UiChecks;

// Use the actual WPF resources, but never start the app, acquire a vault or present a window.
internal static partial class Program
{
    private sealed record Scene(string Name, int Width, int Height, int Tab, Theme Theme,
        Action<MainWindow>? Show = null, bool Empty = false, bool Demo = true, Action<ClientState>? Prepare = null);

    private static void Subscriptions(ClientState state)
    {
        var profile = state.Profiles.First(p => p.Engine == Engine.Xray);
        state.Selected[0] = profile.Id;
        for (int i = 0; i < 10; i++)
        {
            var source = new Subscription
            {
                Name = "Подписка с длинным названием " + (i + 1), Url = $"https://feed{i}.example.org/",
                Favorite = i == 0, UsedBytes = 20_000_000_000, TotalBytes = 10_000_000_000,
                Expires = DateTimeOffset.UtcNow.AddDays(-1)
            };
            if (i == 0) profile.SubscriptionId = source.Id;
            state.Subscriptions.Add(source);
        }
    }

    // The connection presenter consumes immutable broker snapshots. No session is started.
    private static Scene Connection(string name, ConnectionStage stage, string caption,
        AccessMode access = AccessMode.Adapter, bool table = false, bool pending = false) =>
        new(name, 408, table ? 170 : 266, 0, table ? Theme.Light : Theme.Dark, w =>
        {
            var engine = pending ? Engine.WireGuard : stage == ConnectionStage.Repair ? Engine.OlcRtc : Engine.Xray;
            var profile = w.Data.Profiles.First(p => p.Engine == engine);
            profile.Access = access;
            profile.PendingInstall = pending;
            w.Data.Settings.TableLayout = table;
            w.Data.Settings.LocalPort = 8000;
            var state = new SessionStatus(stage, caption, ProfileId: pending ? null : profile.Id, Access: access, Port: 9000,
                Since: stage == ConnectionStage.Running ? DateTimeOffset.UtcNow.AddMinutes(-42) : null);
            w.Content = w.ConnectionDisplay(profile.Tab, profile, state);
        }, Demo: false);

    private static IEnumerable<Scene> Scenes()
    {
        foreach (var scene in LabelCases()) yield return scene;
        yield return new("first", 408, 536, 0, Theme.Dark, Empty: true, Demo: false);
        yield return new("first-wide", 1120, 810, 0, Theme.Light, Empty: true, Demo: false);
        yield return new("wire", 700, 536, 1, Theme.Light);
        yield return new("amnezia", 700, 536, 1, Theme.Dark, Prepare: state =>
        {
            var profile = state.Profiles.First(p => p.Engine == Engine.AmneziaWG);
            state.Selected[1] = profile.Id;
            profile.Favorite = true;
        });
        yield return new("many-feeds", 700, 536, 0, Theme.Dark, Prepare: Subscriptions);
        yield return new("many-feeds-narrow", 408, 536, 0, Theme.Light, Prepare: state =>
        {
            state.Settings.TableLayout = true;
            Subscriptions(state);
        });
        yield return new("rtc", 520, 720, 2, Theme.Dark);
        yield return new("settings", 408, 536, 3, Theme.Light);
        yield return new("settings-wide", 1000, 710, 3, Theme.Dark);
        yield return new("startup-failure", 408, 536, 0, Theme.Dark,
            w => w.ReportConnectionProblem("Автоподключение пропущено", "Подробности проверки"), Demo: false);
        yield return new("failure-details", 408, 536, 0, Theme.Light, w =>
        {
            w.ReportConnectionProblem("Ошибка подключения", "Сервер не ответил. Проверьте адрес и повторите попытку.");
            w.ShowSessionProblem();
        }, Demo: false);
        yield return new("toast", 520, 720, 1, Theme.Dark, w => w.Toast("Настройки сохранены."));
        yield return new("toast-error", 408, 536, 2, Theme.Light, w => w.Toast("Не удалось обновить профиль. " +
            "Проверьте ссылку и подключение к интернету, затем повторите попытку.", true));
        yield return new("narrow", 408, 536, 0, Theme.Dark, w => w.PreviewServers("FI"));
        yield return new("medium", 700, 536, 0, Theme.Light, w => w.PreviewServers("DE"));
        yield return new("panorama", 1120, 810, 0, Theme.Dark, w => w.PreviewServers("FI"));
        yield return new("table", 408, 536, 0, Theme.Light, w => w.PreviewServers("DE", true));
        yield return new("active", 408, 536, 0, Theme.Dark, w => w.PreviewActiveTable());
        yield return new("active-mid", 700, 536, 0, Theme.Light, w => w.PreviewActiveTable());
        yield return Connection("starting", ConnectionStage.Starting, "Настройка защиты Windows");
        yield return Connection("running-short", ConnectionStage.Running, "Адаптер активен");
        yield return Connection("proxy-system", ConnectionStage.Running, "Прокси Windows включён", AccessMode.SystemProxy, true);
        yield return Connection("proxy-local", ConnectionStage.Running, "SOCKS5 + HTTP · 9000", AccessMode.LocalProxy);
        yield return Connection("repair", ConnectionStage.Repair, Broker.MediaRepair, table: true);
        yield return Connection("stopping", ConnectionStage.Stopping, "Отключение");
        yield return Connection("setup", ConnectionStage.Idle, "Отключено", pending: true);
        foreach (var scene in MainWindow.Scenes())
            if (scene.Name is "compact-feed" or "xray-source" or "split-lists" or "domain-set" or "new-wire" or "routes" or "member"
                or "dns" or "telemost" or "meeting" or "xhttp" or "peers" or "profile" or "proxy" or "long-rules" or "import"
                || scene.Name.StartsWith("section-", StringComparison.Ordinal) || scene.Name.StartsWith("compact-", StringComparison.Ordinal))
                yield return new(scene.Name, scene.Wide ? 700 : 408, 536, scene.Tab,
                    scene.Dark ? Theme.Dark : Theme.Light, scene.Show);
        foreach (var scene in MainWindow.Scenes())
        {
            if (scene.Name is not ("member-wide" or "member-edit" or "add-vps" or "tunnel-wide" or "server" or "cabinet" or "tunnel"))
                continue;
            var theme = scene.Dark ? Theme.Dark : Theme.Light;
            yield return new(scene.Name, scene.Wide ? 1120 : 408, scene.Wide ? 810 : 536, scene.Tab, theme, scene.Show);
            if (scene.Name is "add-vps" or "member-edit" or "tunnel-wide")
                yield return new(scene.Name + "-small", 408, 536, scene.Tab, theme, scene.Show);
        }
    }

    [STAThread]
    private static int Main(string[] args)
    {
        string? output = args switch
        {
            [] => null,
            ["--render", var path] => Directory.CreateDirectory(path).FullName,
            _ => throw new ArgumentException("Expected [--render path]")
        };
        RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
        CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("ru-RU");
        var app = new App();
        app.InitializeComponent();
        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        try { ControlChecks.VerifyStyle(); }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL visual styles: {ex}");
            return 1;
        }
        int count = 0, failures = 0;
        foreach (var scene in Scenes())
            foreach (int percent in new[] { 100, 125, 150, 200 })
            {
                try { Verify(scene, percent, output); }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"FAIL {scene.Name} at {percent}%: {ex.Message}");
                    failures++;
                    break;
                }
                count++;
            }
        if (failures != 0) return 1;
        Console.WriteLine($"PASS {count} offscreen WPF renders at 100%, 125%, 150% and 200%.");
        return 0;
    }

    private static void Verify(Scene scene, int percent, string? output)
    {
        var state = Preview.Sample(!scene.Empty);
        state.Settings = new Preferences
        {
            Expanded = scene.Width >= 700, Theme = scene.Theme, LastTab = scene.Tab, Advanced = true
        };
        scene.Prepare?.Invoke(state);
        var window = new MainWindow(state, null, scene.Demo) { Width = scene.Width, Height = scene.Height };
        try
        {
            scene.Show?.Invoke(window);
            var root = (FrameworkElement)window.Content;
            double scale = percent / 100d;
            VisualTreeHelper.SetRootDpi(root, new DpiScale(scale, scale));
            var bounds = new Rect(0, 0, scene.Width, scene.Height);
            root.Measure(bounds.Size);
            root.Arrange(bounds);
            root.UpdateLayout();
            VerifyLabelCase(root, scene.Name);
            ControlChecks.VerifyControls(root, scene.Name);
            // Layout rounding can move each edge by half a physical pixel.
            if (VisualTreeHelper.GetDpi(root).DpiScaleX != scale ||
                Math.Abs(bounds.Width - root.RenderSize.Width) * scale > .501 ||
                Math.Abs(bounds.Height - root.RenderSize.Height) * scale > .501)
                throw new InvalidOperationException($"{scene.Name} at {percent}% has unexpected size or DPI.");
            var surface = new DrawingVisual();
            using (var context = surface.RenderOpen())
                context.DrawRectangle(window.Background, null, bounds);
            var image = new RenderTargetBitmap((int)Math.Ceiling(bounds.Width * scale),
                (int)Math.Ceiling(bounds.Height * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
            image.Render(surface);
            image.Render(root);
            RenderChecks.VerifyPixels(image);
            if (window.IsVisible || new WindowInteropHelper(window).Handle != IntPtr.Zero)
                throw new InvalidOperationException("The view must be rendered without a window handle.");
            if (output != null)
            {
                var file = new PngBitmapEncoder();
                file.Frames.Add(BitmapFrame.Create(image));
                using var stream = File.Create(Path.Combine(output, $"{scene.Name}-{percent}.png"));
                file.Save(stream);
            }
        }
        finally { window.Close(); }
    }
}
