using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Windows.Automation;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    internal sealed record TraySample(string AdapterId, long At, long Received, long Sent)
    {
        internal (long Down, long Up)? Rate(TraySample? previous)
        {
            if (previous == null || AdapterId != previous.AdapterId ||
                Received < previous.Received || Sent < previous.Sent) return null;
            long ms = At - previous.At;
            if (ms is < 250 or > 5000) return null;
            return ((long)Math.Round((Received - previous.Received) * 1000d / ms),
                (long)Math.Round((Sent - previous.Sent) * 1000d / ms));
        }
    }

    private void OpenTrayWindow(System.Drawing.Point cursor)
    {
        trayWindow?.Close();
        var model = CaptureTray();
        var popup = new Window
        {
            WindowStyle = WindowStyle.None,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.Manual,
            SizeToContent = SizeToContent.Height,
            Title = "zelenoglasska",
            Width = 328,
            ShowInTaskbar = false,
            Topmost = !Previewing,
            ShowActivated = !Previewing,
            Opacity = Previewing ? 0 : 1,
            UseLayoutRounding = true,
            SnapsToDevicePixels = true,
            Background = Ink("Surface"),
            FontFamily = FontFamily
        };
        trayWindow = popup;
        TextOptions.SetTextFormattingMode(popup, TextFormattingMode.Display);
        KeyboardNavigation.SetTabNavigation(popup, KeyboardNavigationMode.Cycle);
        KeyboardNavigation.SetDirectionalNavigation(popup, KeyboardNavigationMode.Cycle);
        var screen = Forms.Screen.FromPoint(cursor).WorkingArea;
        var path = new Stack<TrayAction>();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        var closed = new CancellationTokenSource();
        bool closing = false;
        var view = new Border();
        popup.Content = Card(Scroll(view), "Surface", 12, 9, "Line");

        // Use the physical HWND rectangle throughout. Loaded can fire before
        // SizeToContent has committed the final height, especially from the tray.
        IntPtr handle = IntPtr.Zero;
        bool queued = false;
        void Constrain()
        {
            var dpi = VisualTreeHelper.GetDpi(popup);
            popup.MaxHeight = Math.Max(1, (screen.Height - 12) / dpi.DpiScaleY);
            popup.MaxWidth = Math.Max(1, (screen.Width - 12) / dpi.DpiScaleX);
        }
        void Position()
        {
            if (closing || handle == IntPtr.Zero || !GetTrayBounds(handle, out var bounds)) return;
            var point = TrayAnchor(cursor, screen, bounds.Right - bounds.Left, bounds.Bottom - bounds.Top);
            if (bounds.Left != point.X || bounds.Top != point.Y)
                MoveTrayHandle(handle, point.X, point.Y);
        }
        void AfterLayout()
        {
            if (queued || closing) return;
            queued = true;
            popup.Dispatcher.InvokeAsync(() =>
            {
                queued = false;
                if (closing) return;
                Constrain();
                Position();
            }, DispatcherPriority.Loaded);
        }
        popup.SourceInitialized += (_, _) =>
        {
            handle = new WindowInteropHelper(popup).Handle;
            Position();
            Constrain();
            if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
            {
                int rounded = 2;
                DwmSetWindowAttribute(handle, 33, ref rounded, 4);
            }
        };
        popup.SizeChanged += (_, _) => AfterLayout();
        popup.DpiChanged += (_, _) => AfterLayout();
        popup.ContentRendered += (_, _) => Position();
        popup.Closing += (_, _) => closing = true;
        popup.Deactivated += (_, _) => { if (!closing) popup.Close(); };
        popup.Closed += (_, _) =>
        {
            timer.Stop();
            closed.Cancel();
            closed.Dispose();
            if (trayWindow == popup) trayWindow = null;
        };
        bool Current() => !closing && !lifetime.IsCancellationRequested && ReferenceEquals(Data, model.Data) &&
            ReferenceEquals(model.Session, session.Status) && DeveloperMode == model.Developer &&
            TrayEditing == model.Editing;

        void Select(TrayAction command)
        {
            if (!Current()) { if (!closing) popup.Close(); return; }
            if (!command.Enabled) return;
            if (command.Children == null)
            {
                popup.Close();
                if (command.Execute != null && !lifetime.IsCancellationRequested) Safe(command.Execute);
                return;
            }
            path.Push(command);
            Draw();
        }
        void BackPage()
        {
            if (path.Count == 0) { popup.Close(); return; }
            path.Pop();
            Draw();
        }

        FrameworkElement? panel = null;
        panel = TrayOverview(model, Select, closed.Token, Current, out var tick);
        void Draw()
        {
            if (!path.TryPeek(out var page)) view.Child = panel;
            else
            {
                var caption = Btn(Between(Txt(page.Title, 13.5, "Ink", true), Gap(1),
                    Icon("back", 17, "Accent").MarginOf(0, 0, 10, 0)), BackPage, "bare", "Назад");
                caption.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                var list = V(caption, Gap(4), Line().MarginOf(6), Gap(4));
                foreach (var command in page.Children!()) list.Children.Add(TrayRow(command, Select));
                view.Child = list;
            }
            if (popup.IsVisible)
            {
                ((ScrollViewer)((Border)popup.Content).Child).ScrollToTop();
                view.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
            }
        }
        popup.PreviewKeyDown += (_, e) =>
        {
            if (e.Key is Key.Escape or Key.Left or Key.Back)
            {
                e.Handled = true;
                BackPage();
            }
            else if (e.Key == Key.Right && Keyboard.FocusedElement is Button { Tag: TrayAction { Children: not null } row })
            {
                e.Handled = true;
                Select(row);
            }
        };
        timer.Tick += (_, _) =>
        {
            if (!Current()) { if (!closing) popup.Close(); return; }
            tick();
        };
        Draw();
        tick();
        popup.Show();
        if (closing) return;
        Position();
        AfterLayout();
        if (!Previewing) popup.Activate();
        timer.Start();
    }

    private static System.Drawing.Point TrayAnchor(System.Drawing.Point cursor,
        System.Drawing.Rectangle area, int width, int height)
    {
        const int edge = 4;
        int x = cursor.X > area.Left + area.Width / 2 ? cursor.X - width : cursor.X;
        int y = cursor.Y > area.Top + area.Height / 2 ? cursor.Y - height - 6 : cursor.Y + 6;
        return new(Math.Clamp(x, area.Left + edge, Math.Max(area.Left + edge, area.Right - width - edge)),
            Math.Clamp(y, area.Top + edge, Math.Max(area.Top + edge, area.Bottom - height - edge)));
    }

    private static void MoveTrayHandle(IntPtr handle, int x, int y)
    {
        const uint noSizeZOrderActivation = 0x0001 | 0x0004 | 0x0010;
        SetWindowPos(handle, IntPtr.Zero, x, y, 0, 0, noSizeZOrderActivation);
    }

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr window, IntPtr insertAfter, int x, int y, int width, int height, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    private struct TrayRect
    {
        internal int Left, Top, Right, Bottom;
    }

    [DllImport("user32.dll", EntryPoint = "GetWindowRect")]
    private static extern bool GetTrayBounds(IntPtr handle, out TrayRect bounds);

    private static Button TrayRow(TrayAction row, Action<TrayAction> choose)
    {
        var tone = row.Chosen ? "Accent" : "Ink";
        var icon = Icon(row.Glyph, 16, row.Chosen ? "Accent" : "Muted").MarginOf(0, 0, 10, 0);
        var end = H(row.Chosen ? Icon("check", 15, "Accent").MarginOf(4) : null,
            row.Children == null ? null : Icon("next", 14, "Muted"));
        var content = Between(Txt(row.Title, 13, tone, row.Chosen), end, icon);
        var button = Btn(content, () => choose(row), row.Chosen ? "selected" : "bare");
        button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        button.Padding = new Thickness(10, 6, 8, 6);
        button.IsEnabled = row.Enabled;
        button.Tag = row;
        AutomationProperties.SetName(button, row.Title);
        return button;
    }

    private FrameworkElement TrayOverview(TraySnapshot model, Action<TrayAction> choose,
        CancellationToken closed, Func<bool> current, out Action tick)
    {
        var state = model.Session;
        var profile = model.Profile;
        bool running = state.Stage == ConnectionStage.Running && profile != null;
        bool adapter = running && state.Access == AccessMode.Adapter;
        var clock = Txt("", 12, "Muted", true);
        var status = Txt(model.Status, 12, running ? "Accent" : "Muted", true);
        status.MaxWidth = 141;
        var top = Between(H(Icon("logo", 17, "Accent"), Gap(7), Txt("zelenoglasska", 14, "Ink", true)),
            status).MarginOf(9, 6, 9, 11);
        var body = V(top);
        var downRate = Txt("—", 15, "Accent", true);
        var upRate = Txt("—", 15, "Ink", true);
        var received = Txt("", 11.5, "Muted");
        var sent = Txt("", 11.5, "Muted");
        var latency = Txt("", 12, "Accent", true);
        bool testing = false;
        TraySample? previous = null;

        void RefreshLatency()
        {
            if (testing || profile == null) return;
            latency.Text = "Измерить";
            if (measurements.TryGetValue((profile.Id, true), out var value) &&
                value.Revision == ProbeRevision(profile) && Environment.TickCount64 - value.At < 300_000 &&
                !value.Result.Skipped)
                latency.Text = value.Result.Label;
        }
        async void Probe()
        {
            if (testing || !current() || profile == null || Previewing || model.Editing) return;
            if (!running)
            {
                // Inactive checks keep the dashboard's visible-list scope and
                // its confirmation for external requests or joining a meeting.
                choose(new("Пинг", "speed", () =>
                {
                    Reveal();
                    if (session.Busy || TrayEditing) return;
                    Go(model.Tab);
                    ProbeBatch(model.Tab, ping: true, compactHome: true);
                }));
                return;
            }
            testing = true;
            latency.Text = "Измеряем…";
            try
            {
                var result = await MeasureProfile(model.Data, state, profile, true, false, closed);
                if (!current() || closed.IsCancellationRequested) return;
                measurements[(profile.Id, true)] = (ProbeRevision(profile), Environment.TickCount64, result);
                if (pages.Count == 0 && tab < 3) RenderBody();
                latency.ToolTip = result.Message;
            }
            catch (OperationCanceledException) when (closed.IsCancellationRequested) { }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (current()) latency.ToolTip = Feedback.Explain(ex);
            }
            finally
            {
                testing = false;
                if (current()) RefreshLatency();
            }
        }

        if (profile != null)
        {
            var lead = Between(V(Txt(TrayLabel(Friendly(profile), profile.TypeLabel), 14, "Ink", true),
                Gap(2), Txt(profile.TypeLabel + "  ·  " + ConnectionLabel(running ? session.RunningRequest?.Profile ?? profile : profile), 11.5, "Muted")), clock);
            var details = V(lead);
            if (adapter)
            {
                var rates = Even(
                    V(H(Icon("down", 14, "Accent"), Gap(4), Txt("Входящий", 11.5, "Muted")), Gap(3), downRate, Gap(2), received),
                    V(H(Icon("up", 14, "Muted"), Gap(4), Txt("Исходящий", 11.5, "Muted")), Gap(3), upRate, Gap(2), sent));
                details.AddViews(Gap(10), Line(), Gap(9), rates);
            }
            body.AddViews(Card(details, "Soft", 10, 11).MarginOf(2));
            string label = running ? "Последняя задержка" : "Пинг по списку";
            var probe = Btn(Between(H(Icon("speed", 15, "Muted"), Gap(6), Txt(label, 12, "Muted")),
                H(latency, Gap(6), Icon("refresh", 14, "Accent"))), Probe, "bare");
            probe.Padding = new Thickness(9, 5, 9, 5);
            probe.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            probe.IsEnabled = !Previewing && !model.Editing && (!state.Busy || running) &&
                ProbeUnavailable(profile, state) == null;
            probe.Tip(running ? "Измерить задержку через подключение до Cloudflare" : "Проверить пинг на вкладке");
            body.AddViews(Gap(3), probe);
        }
        var toggle = ActionButton(model.Power.Title, () => choose(model.Power), model.Power.Glyph,
            state.Busy ? "danger" : "primary");
        toggle.IsEnabled = model.Power.Enabled;
        toggle.MinHeight = 36;
        body.AddViews(Gap(3), toggle.MarginOf(2), Gap(7));
        foreach (var action in model.Actions) body.Children.Add(TrayRow(action, choose));
        body.AddViews(Gap(5), Line().MarginOf(7), Gap(5),
            Even(ActionButton(model.Show.Title, () => choose(model.Show), style: "text"),
                ActionButton(model.Exit.Title, () => choose(model.Exit), style: "ghost")));

        tick = () =>
        {
            RefreshLatency();
            if (!running || profile == null) return;
            if (state.Since is { } start)
            {
                var elapsed = DateTimeOffset.UtcNow - start;
                if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
                clock.Text = $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
            }
            if (!adapter) return;
            // Do not fall back to machine-wide counters or a physical uplink.
            // A proxy does not own a dedicated Windows network interface.
            TraySample? sample = null;
            try
            {
                var network = TransportHost.FindAdapter(profile.TunnelName);
                if (network?.OperationalStatus == OperationalStatus.Up)
                {
                    var bytes = network.GetIPStatistics();
                    sample = new(network.Id, Environment.TickCount64, bytes.BytesReceived, bytes.BytesSent);
                }
            }
            catch (Exception ex) when (ex is NetworkInformationException or UnauthorizedAccessException or InvalidOperationException) { }
            var speed = sample?.Rate(previous);
            previous = sample;
            downRate.Text = speed == null ? "—" : SizeText(speed.Value.Down) + "/с";
            upRate.Text = speed == null ? "—" : SizeText(speed.Value.Up) + "/с";
            received.Text = sample == null ? "Нет данных" : SizeText(sample.Received);
            sent.Text = sample == null ? "Нет данных" : SizeText(sample.Sent);
        };
        return body;
    }
}
