using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Zelyonka.Windows;

namespace Zelyonka.Perf;

public partial class HeadlessApp : Application { }

// This companion never calls App.Run, Window.Show or production startup hooks.
// Use a private, fresh fake state, with no updater, user vault, tray or adapter.
internal static class Program
{
    internal const BindingFlags Instance = BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public;
    internal static Type Desktop(string name) =>
        typeof(App).Assembly.GetType("Zelyonka.Windows." + name, throwOnError: true)!;

    internal static object Construct(Type type, params object?[] args) =>
        Activator.CreateInstance(type, Instance, null, args, null)!;

    internal static T Method<T>(object source, string member) where T : Delegate =>
        source.GetType().GetMethod(member, Instance)!.CreateDelegate<T>(source);

    internal static double Rounded(double n) => Math.Round(n, 3);

    internal static void Require(bool ok, string step)
    {
        if (!ok) throw new InvalidOperationException(step);
    }

    private static string Feed(int count) => string.Join('\n', Enumerable.Range(0, count)
        .Select(i => $"trojan://synthetic@node{i}.invalid:443?security=tls#Node{i}"));

    private static ClientState Fixture(int count)
    {
        var state = new ClientState { Settings = new Preferences { Expanded = true, Theme = Theme.Dark } };
        var sub = new Subscription { Name = "Example", AutoUpdate = false, Url = "https://example.org/sub" };
        var result = XrayImport.Parse(Feed(count));
        Require(result.Profiles.Count == count, "fixture");
        Subscriptions.Merge(state, sub, result);
        StateValidation.Check(state);
        return state;
    }

    // One static render to an in-process bitmap. No visual or local address is exported.
    private static void Render(Window window)
    {
        var view = (FrameworkElement)window.Content;
        var size = new Size(960, 680);
        view.Measure(size);
        view.Arrange(new Rect(size));
        view.UpdateLayout();
        var image = new RenderTargetBitmap(960, 680, 96, 96, PixelFormats.Pbgra32);
        image.Render(view);
        Require(!window.IsVisible && new WindowInteropHelper(window).Handle == 0, "Offscreen invariant");
    }

    private static void Dispatch(TimeSpan duration)
    {
        var frame = new DispatcherFrame();
        var end = new DispatcherTimer { Interval = duration };
        end.Tick += (_, _) => { end.Stop(); frame.Continue = false; };
        end.Start();
        Dispatcher.PushFrame(frame);
    }

    private sealed class SyntheticResponse(string body, bool knownSize) : HttpMessageHandler
    {
        private readonly byte[] payload = System.Text.Encoding.UTF8.GetBytes(body);
        internal int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Calls++;
            HttpContent data = knownSize ? new ByteArrayContent(payload) :
                new StreamContent(new ChunkedReadStream(payload));
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = data });
        }
    }

    private sealed class ChunkedReadStream(byte[] content) : MemoryStream(content, false)
    {
        public override bool CanSeek => false;
    }

    internal static object Measure(Action operation, int count)
    {
        for (int i = 0; i < 3; i++) operation();
        long bytes = GC.GetAllocatedBytesForCurrentThread();
        var timer = Stopwatch.StartNew();
        for (int i = 0; i < count; i++) operation();
        timer.Stop();
        return new { count, meanMs = Rounded(timer.Elapsed.TotalMilliseconds / count),
            bytesPerCall = (GC.GetAllocatedBytesForCurrentThread() - bytes) / count };
    }

    private static object MeasureFeed(bool knownSize)
    {
        var download = typeof(Subscriptions).GetMethod("DownloadAsync", BindingFlags.Static | BindingFlags.NonPublic)!
            .CreateDelegate<Func<Subscription, HttpClient, CancellationToken, Task<ImportResult>>>();
        var fake = new SyntheticResponse("trojan://synthetic@example.org:443?security=tls#Test", knownSize);
        var sub = new Subscription { Name = "Test", Url = "https://example.org/sub" };
        using var http = new HttpClient(fake);
        var result = Measure(() =>
        {
            http.DefaultRequestHeaders.Clear();
            var response = download(sub, http, CancellationToken.None);
            // Synchronous fake handler and stream keep thread allocation measurements meaningful.
            Require(response.IsCompleted && response.GetAwaiter().GetResult().Profiles.Count == 1, "feed");
        }, 80);
        Require(fake.Calls == 83, "duplicate fetch");
        return result;
    }

    // Keep UI, parsing and matching measurements independent of network timings.
    private static object MeasureProfiles()
    {
        const int count = 2048;
        var text = Feed(count);
        var data = Fixture(count);
        var sub = data.Subscriptions.Single();
        var incoming = XrayImport.Parse(text);
        incoming.Profiles.Reverse();
        var parse = Measure(() => Require(XrayImport.Parse(text).Profiles.Count == count, "parse"), 10);
        var merge = Measure(() => Require(Subscriptions.Merge(data, sub, incoming) is
            { Added: 0, Archived: 0, Updated: 0 }, "merge"), 50);
        var window = (Window)Construct(Desktop("MainWindow"), data, null, false);
        var capture = Method<Func<object>>(window, "CaptureTray");
        var tray = Measure(() => GC.KeepAlive(capture()), 100);
        Require(!window.IsVisible && new WindowInteropHelper(window).Handle == 0, "offscreen");
        return new { count, parse, merge, tray };
    }

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length != 5 || !int.TryParse(args[2], out var idleSeconds) || idleSeconds is < 1 or > 300 ||
            !int.TryParse(args[3], out var loadSeconds) || loadSeconds is < 1 or > 3600 ||
            !int.TryParse(args[4], out var rounds) || rounds is < 1 or > 100)
            return 2;
        string folder = Path.GetFullPath(args[0]);
        if (!Directory.Exists(folder) || Directory.EnumerateFileSystemEntries(folder).Any())
            return 2;

        string stage = "init";
        try
        {
            using var self = Process.GetCurrentProcess();
            var app = new HeadlessApp();
            app.InitializeComponent();
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var state = Fixture(96);
            var watch = Stopwatch.StartNew();
            var window = (Window)Construct(Desktop("MainWindow"), state, null, false);
            Render(window);
            var firstRenderMs = Rounded(watch.Elapsed.TotalMilliseconds);
            var coldMs = Rounded((DateTime.UtcNow - self.StartTime.ToUniversalTime()).TotalMilliseconds);
            stage = "idle";
            var pulse = (DispatcherTimer)window.GetType().GetField("pulse", Instance)!.GetValue(window)!;
            int ticks = 0;
            var tick = Method<Action>(window, "Tick");
            pulse.Tick += (_, _) => { ticks++; tick(); };
            pulse.Start();
            Dispatch(TimeSpan.FromMilliseconds(200));
            var previousCpu = self.TotalProcessorTime;
            watch.Restart();
            Dispatch(TimeSpan.FromSeconds(idleSeconds));
            pulse.Stop();
            self.Refresh();
            var idle = new
            {
                duration = Rounded(watch.Elapsed.TotalSeconds),
                oneCpuPercent = Rounded((self.TotalProcessorTime - previousCpu).TotalSeconds * 100 / watch.Elapsed.TotalSeconds),
                workingMiB = Rounded(self.WorkingSet64 / 1048576d),
                privateMiB = Rounded(self.PrivateMemorySize64 / 1048576d),
                handles = self.HandleCount,
                ticks,
                processes = 1
            };
            // Process only our synthetic Xray job on the thread pool. No UI work there.
            stage = "loopback";
            SynchronizationContext.SetSynchronizationContext(null);
            var transfer = Task.Run(() => Loopback.Run(new CoreKit(args[1]), loadSeconds, rounds)).GetAwaiter().GetResult();

            stage = "allocations";
            var known = MeasureFeed(true);
            var chunked = MeasureFeed(false);
            var bulk = Fixture(1024);
            var clone = Measure(() => _ = bulk.Copy(bulk), 15);
            var validate = Measure(() => StateValidation.Check(bulk), 12);
            var refresh = Measure(Method<Action>(window, "RenderBody"), 12);
            Render(window);
            Require(!state.Subscriptions.Any(s => s.AutoUpdate), "automatic updates must stay disabled");
            pulse.Stop();
            stage = "regression";
            var tests = Regression.Check(window);
            if (idleSeconds >= 3)
                Require(ticks is > 0 && ticks <= 1 + idleSeconds / 60, "excess idle ticks");
            stage = "profiles";
            var profiles = MeasureProfiles();
            app.Shutdown();
            var summary = new
            {
                source = typeof(App).Assembly.GetName().Version!.ToString(), coldMs, firstRenderMs,
                idle, transfer, known, chunked, clone, validate, refresh, tests, profiles
            };
            File.WriteAllText(Path.Combine(folder, "results.json"),
                JsonSerializer.Serialize(summary, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }
        catch (Exception ex)
        {
            // Diagnostics must not persist addresses, headers, keys or exception messages.
            var cause = ex.GetBaseException();
            File.WriteAllText(Path.Combine(folder, "error.log"),
                $"{stage} {cause.GetType().Name} " +
                string.Join(' ', new StackTrace(cause).GetFrames().Take(8).Select(f => f.GetMethod()?.Name)));
            return 1;
        }
    }
}
