using System.ComponentModel;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media.Animation;
using System.Windows.Shell;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow : Window
{
    internal ClientState Data
    {
        get; private set;
    }
    private Preferences Pref => Data.Settings;
    private readonly ProfileVault? vault;
    private readonly CoreKit kit = new(Path.Combine(AppContext.BaseDirectory, "cores"));
    private readonly Grid layer = new();
    private readonly Border header = new(), body = new(), footer = new(), modal = new(), snack = new();
    private readonly Stack<Func<FrameworkElement>> pages = new();
    private readonly DispatcherTimer toastTimer = new() { Interval = TimeSpan.FromSeconds(4.5) };
    private readonly DispatcherTimer pulse = new() { Interval = TimeSpan.FromSeconds(1) };
    private CancellationTokenSource? operation;
    private readonly CancellationTokenSource lifetime = new();
    private bool exiting, started;
    private int tab, settingsIndex = 0;
    private bool Wide => Width >= 700 || WindowState == WindowState.Maximized && SystemParameters.WorkArea.Width >= 700;
    private bool Previewing => vault == null;
    private Forms.NotifyIcon? tray;
    private readonly SessionController session = new();
    private static readonly string[] TabNames = ["Xray", "WireGuard", "olcRTC / WebRTC", "Настройки"];
    private static readonly string[] TabIcons = ["xray", "wg", "rtc", "settings"];
    private static readonly string[] AddNames = ["Добавить подписку", "Добавить туннель", "Настроить WebRTC"];
    private readonly List<string> events = [];
    private CancellationTokenSource? backgroundSync;
    private bool layoutWide;

    private readonly bool demo;
    internal MainWindow(ClientState state, ProfileVault? store, bool demoMode = false)
    {
        if (demoMode && store != null)
            throw new InvalidOperationException("Demo cannot use a real vault.");
        Data = state;
        vault = store;
        demo = demoMode;
        tab = Pref.LastTab;
        ApplyTheme(Pref.Theme);
        Title = demo ? "zelyonka vpr · Демо" : store?.IsLab == true ? "zelyonka vpr · Стенд" : "zelyonka vpr";
        FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI");
        FontSize = 14;
        Foreground = Ink();
        Background = Ink("Surface");
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
        TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);
        WindowStyle = WindowStyle.None;
        ResizeMode = ResizeMode.CanResize;
        WindowChrome.SetWindowChrome(this, new WindowChrome
        {
            CaptionHeight = 0,
            ResizeBorderThickness = new Thickness(5),
            GlassFrameThickness = new Thickness(0),
            CornerRadius = new CornerRadius(14),
            UseAeroCaptionButtons = false
        });
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        MinHeight = Math.Min(536, SystemParameters.WorkArea.Height);
        MinWidth = Math.Min(408, SystemParameters.WorkArea.Width);
        ResizeFor(Pref.Expanded, false);
        layoutWide = Wide;
        var content = Frame(body, header, footer);
        header.Height = 50;
        footer.Height = 65;
        header.LayoutTransform = new ScaleTransform(.92, .92);
        footer.LayoutTransform = new ScaleTransform(.92, .92);
        modal.Visibility = snack.Visibility = Visibility.Collapsed;
        snack.HorizontalAlignment = HorizontalAlignment.Center;
        snack.VerticalAlignment = VerticalAlignment.Bottom;
        snack.Margin = new Thickness(18, 10, 18, 86);
        snack.CornerRadius = new CornerRadius(12);
        snack.Padding = new Thickness(14, 11, 14, 11);
        snack.MaxWidth = 550;
        snack.MouseDown += (_, _) => HideToast();
        toastTimer.Tick += (_, _) => HideToast();
        Content = layer.AddViews(content, modal, snack);
        SourceInitialized += (_, _) => SetFrame();
        SizeChanged += (_, _) =>
        {
            if (!started || layoutWide == Wide)
                return;
            layoutWide = Wide;
            Pref.Expanded = layoutWide;
            RenderChrome();
            if (pages.Count == 0)
                RenderBody();
        };
        StateChanged += (_, _) => { if (started) RenderChrome(); };
        PreviewKeyDown += OnShortcut;
        Closing += ClosingWindow;
        Closed += (_, _) => CleanUp();
        Loaded += (_, _) =>
        {
            if (started)
                return;
            if (demo)
            {
                started = true;
                Toast("Демо · вымышленные профили. Изменения останутся в этом окне.");
                return;
            }
            if (Previewing)
                return;
            started = true;
            ConfigureTray();
            pulse.Tick += (_, _) => Tick();
            pulse.Start();
            if (session.RecoverProxy())
                Toast("Восстановлены прежние настройки прокси Windows.");
        };
        session.Changed += () => Dispatcher.BeginInvoke(SessionChanged);
        Render();
    }
    private void SetFrame()
    {
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
        {
            int value = 2;
            DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, 33, ref value, 4);
        }
    }
    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    private void ConfigureTray()
    {
        tray = new Forms.NotifyIcon
        {
            Text = "zelyonka vpr",
            Visible = true,
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? System.Drawing.SystemIcons.Application
        };
        tray.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) Dispatcher.BeginInvoke(Reveal); };
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Открыть zelyonka vpr", null, (_, _) => Dispatcher.BeginInvoke(Reveal));
        menu.Items.Add("Отключить", null, (_, _) => Dispatcher.BeginInvoke(Disconnect));
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Выход", null, (_, _) => Dispatcher.BeginInvoke(() =>
        {
            if (operation != null || session.Busy)
                Reveal();
            ClosingViaShortcut();
        }));
        tray.ContextMenuStrip = menu;
    }
    internal void Reveal()
    {
        if (!IsVisible)
            Show();
        if (WindowState == WindowState.Minimized)
            WindowState = WindowState.Normal;
        Activate();
        Focus();
    }
    private void ExitApp()
    {
        exiting = true;
        Close();
    }
    private void ClosingWindow(object? sender, CancelEventArgs e)
    {
        if (Previewing)
            return;
        if (!exiting && Pref.TrayOnClose && tray != null)
        {
            e.Cancel = true;
            Hide();
            if (Pref.ShowNotifications && !trayTipShown)
            {
                trayTipShown = true;
                tray.ShowBalloonTip(2000, "zelyonka vpr", "Клиент остался в трее. Для завершения выберите «Выход».", Forms.ToolTipIcon.Info);
            }
            return;
        }
        if (operation != null && !exiting)
        {
            e.Cancel = true;
            Toast("Дождитесь окончания операции или отмените её.", true);
            return;
        }
        if (!exiting && session.Busy)
        {
            e.Cancel = true;
            Confirm("Завершить работу?", "Текущее подключение будет закрыто.", "Отключить и выйти", ExitApp, true);
        }
    }
    private bool trayTipShown;
    private void CleanUp()
    {
        pulse.Stop();
        toastTimer.Stop();
        lifetime.Cancel();
        operation?.Cancel();
        session.Dispose();
        if (tray != null)
        {
            tray.Visible = false;
            tray.ContextMenuStrip?.Dispose();
            tray.Icon?.Dispose();
            tray.Dispose();
        }
        if (!Previewing)
        {
            try
            {
                Save();
            }
            catch { }
        }
    }
    private void OnShortcut(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            if (operation != null)
                operation.Cancel();
            else if (modal.IsVisible)
                Dismiss();
            else
                Back();
            e.Handled = true;
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && !modal.IsVisible)
        {
            switch (e.Key)
            {
                case Key.D1:
                case Key.D2:
                case Key.D3:
                case Key.D4:
                    Go(e.Key - Key.D1);
                    break;
                case Key.N when tab < 3:
                    AddProfile(tab);
                    break;
                case Key.O when tab < 2:
                    ImportFile(tab);
                    break;
                case Key.M:
                    ToggleWindow();
                    break;
                case Key.Q:
                    ClosingViaShortcut();
                    break;
                default:
                    return;
            }
            e.Handled = true;
        }
    }
    private void ClosingViaShortcut()
    {
        if (operation != null)
        {
            Toast("Дождитесь окончания операции или отмените её.", true);
            return;
        }
        if (session.Busy)
            Confirm("Завершить работу?", "Подключение будет остановлено.", "Выйти", ExitApp, true);
        else
            ExitApp();
    }
    private void ResizeFor(bool wide, bool adjust)
    {
        var work = SystemParameters.WorkArea;
        double w = Math.Min(work.Width, wide ? 1060 : 434);
        double h = Math.Min(work.Height, wide ? 770 : 600);
        if (adjust && WindowState != WindowState.Minimized)
        {
            if (WindowState != WindowState.Normal)
                WindowState = WindowState.Normal;
            var center = Left + Width / 2;
            Left = Math.Clamp(center - w / 2, work.Left, Math.Max(work.Left, work.Right - w));
            Top = Math.Clamp(Top + (Height - h) / 2, work.Top, Math.Max(work.Top, work.Bottom - h));
        }
        Width = w;
        Height = h;
    }
    private void ToggleWindow()
    {
        Pref.Expanded = !Wide;
        ResizeFor(Pref.Expanded, true);
        layoutWide = Wide;
        Save();
        RenderChrome();
        if (pages.Count == 0)
            RenderBody();
    }
    private void Go(int index)
    {
        if (operation != null)
            return;
        if (index == 3 && !Wide)
            settingsSelected = false;
        tab = Pref.LastTab = index;
        pages.Clear();
        HideToast();
        Dismiss();
        Render();
        Save();
    }
    private void Push(Func<FrameworkElement> screen)
    {
        backgroundSync?.Cancel();
        pages.Push(screen);
        RenderBody();
    }
    private void Keep(Func<FrameworkElement> build)
    {
        FrameworkElement? screen = null;
        Push(() => screen ??= build());
    }
    private void Back()
    {
        if (pages.Count == 0)
        {
            if (tab == 3 && !Wide && settingsSelected)
            {
                settingsSelected = false;
                RenderBody();
            }
            return;
        }
        pages.Pop();
        RenderBody();
    }
    private void Render()
    {
        Background = Ink("Surface");
        Foreground = Ink();
        RenderChrome();
        RenderBody();
    }
    private void RenderChrome()
    {
        var title = H(Icon("logo", 23, "Accent"), Gap(11), Txt(vault?.IsLab == true ? "zelyonka vpr · Стенд" : "zelyonka vpr",
            vault?.IsLab == true && !Wide ? 15 : 19.5).MarginOf(0, 0, 0, 2));
        if (demo || Data.Profiles.Count == 0)
        {
            var demoButton = Btn(Txt("Демо", 11.6, "Accent", true), DemoInfo, "selected",
                demo ? "О деморежиме" : "Открыть демо без подключения");
            demoButton.Padding = new Thickness(7, 3, 7, 3);
            demoButton.MinHeight = 24;
            title.Children.Add(demoButton.MarginOf(7));
        }
        title.Margin = new Thickness(Wide ? 21 : 15, 0, 0, 0);
        var cabinet = Btn(Wide ? H(Icon("node", 15, "Accent"), Gap(7), Txt("Кабинет VPS", 12, "Accent", true)) :
            Icon("node", 16, "Accent"), OpenCabinet, "ghost", "Кабинет VPS");
        cabinet.MinHeight = 31;
        cabinet.Padding = new Thickness(7, 4, 7, 4);
        var expand = Btn(H(Icon("panel", 14, "Accent"), Gap(6), Txt(Wide ? "Компактно" : "Развернуть", 11.8, "Accent", true)),
            ToggleWindow, "selected", "Размер окна · Ctrl+M");
        expand.MinHeight = 31;
        expand.Padding = new Thickness(8, 5, 8, 5);
        var controls = H(cabinet, Gap(4), expand, Gap(7), IconButton("min", "Свернуть", () => WindowState = WindowState.Minimized, size: 15),
            IconButton(WindowState == WindowState.Maximized ? "restore" : "max", "Изменить размер", Maximize, size: 14),
            IconButton("cross", !demo && Pref.TrayOnClose ? "Скрыть в трей" : "Закрыть", Close, size: 15)).MarginOf(0, 0, 9, 0);
        var brand = new Viewbox
        {
            Child = title,
            Stretch = Stretch.Uniform,
            StretchDirection = StretchDirection.DownOnly,
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 0, 9, 0)
        };
        var bar = Between(brand, controls);
        bar.Background = Ink("Clear");
        bar.MouseLeftButtonDown += (_, e) =>
        {
            if (e.ClickCount == 2)
                Maximize();
            else if (e.LeftButton == MouseButtonState.Pressed)
                DragMove();
        };
        header.Child = Frame(bar, bottom: Line());
        var nav = new System.Windows.Controls.Primitives.UniformGrid { Rows = 1, Margin = new Thickness(8, 7, 8, 8) };
        for (int i = 0; i < 4; i++)
        {
            int index = i;
            bool active = i == tab;
            string fg = active ? "Accent" : "Muted";
            var shape = Icon(TabIcons[i], Wide ? 21 : 20, fg);
            var text = Txt(TabNames[i], Wide ? 13.5 : 12, fg, active);
            var label = Wide ? (FrameworkElement)H(shape, Gap(8), text) : V(shape.Centered(), Gap(4), text.Centered());
            var button = Btn(label, () => Go(index), active ? "selected" : "ghost", TabNames[i] + " · Ctrl+" + (i + 1));
            button.Padding = new Thickness(0);
            button.Margin = new Thickness(1, 1, 1, 1);
            nav.Children.Add(button);
        }
        footer.Child = Frame(nav, Line());
        void Maximize() => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }
    private void DemoInfo()
    {
        if (demo)
        {
            PopUp(V(Txt("Деморежим", 19, "Ink", true), Gap(10),
                Detail("В этом окне можно менять вымышленные профили, проверять настройки и разбирать маршруты. Подключения к сети, управление VPS, чтение буфера кнопкой импорта и обмен файлами отключены."),
                Gap(9), Detail("Изменения исчезнут при закрытии окна. Используйте только тестовые данные."),
                Gap(17), ActionButton("Понятно", Dismiss)));
            return;
        }
        if (Previewing)
            return;
        Safe(() =>
        {
            var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "Zelyonka.exe")) { UseShellExecute = false };
            start.ArgumentList.Add("--demo");
            using var child = System.Diagnostics.Process.Start(start);
        });
    }
    private void RenderBody()
    {
        HideToast();
        body.Child = pages.Count > 0 ? pages.Peek()() : tab == 3 ? SettingsView() : Dashboard(tab);
        body.LayoutTransform = tab is 0 or 1 ? new ScaleTransform(.92, .92) : Transform.Identity;
        if (!Previewing && SystemParameters.ClientAreaAnimation)
            body.BeginAnimation(OpacityProperty, new DoubleAnimation(.55, 1, TimeSpan.FromMilliseconds(125)));
    }
    private FrameworkElement Editor(string title, UIElement fields, UIElement? buttons = null, string? subtitle = null)
    {
        var top = V(Between(Txt(title, 20, "Ink", true, true), Gap(2), IconButton("back", "Назад · Esc", Back, "Ink", 19).MarginOf(0, 0, 9, 0)),
            subtitle == null ? null : Detail(subtitle).MarginOf(2, 7, 2, 0)).MarginOf(19, 15, 19, 12);
        var page = Frame(Scroll(new Border { Child = fields, Padding = new Thickness(22, 4, 22, 17) }), top,
            buttons == null ? null : V(Line(), new Border { Child = buttons, Padding = new Thickness(21, 12, 21, 12) }));
        page.MaxWidth = 700;
        return page;
    }
    private static Grid Pair(UIElement a, UIElement b) => Columns(new Border { Child = a, Margin = new Thickness(0, 0, 5, 0) }, new Border { Child = b, Margin = new Thickness(5, 0, 0, 0) });
    private void Save()
    {
        vault?.Save(Data);
    }
    private void Commit(Action<ClientState> edit)
    {
        var updated = Data.Copy(Data);
        edit(updated);
        if (updated.Users.Any(u => !updated.Profiles.Any(p => p.Id == u.Parent && p.Managed)))
            throw new ClientException("Нельзя удалить профиль с ключами пользователей VPS.");
        vault?.Save(updated);
        Data = updated;
    }
    private void PopUp(UIElement content, double max = 436)
    {
        backgroundSync?.Cancel();
        var panel = Card(content, "Surface", 17, 21, "Line");
        panel.MaxWidth = max;
        panel.VerticalAlignment = VerticalAlignment.Center;
        panel.Margin = new Thickness(20, 25, 20, 25);
        modal.Background = Ink("Overlay");
        modal.Child = Scroll(panel);
        modal.Visibility = Visibility.Visible;
        if (modal.Child is ScrollViewer viewer)
            viewer.VerticalContentAlignment = VerticalAlignment.Center;
        header.IsEnabled = body.IsEnabled = footer.IsEnabled = false;
        Keyboard.ClearFocus();
        HideToast();
    }
    private void Dismiss()
    {
        if (operation != null)
            return;
        modal.Visibility = Visibility.Collapsed;
        modal.Child = null;
        header.IsEnabled = body.IsEnabled = footer.IsEnabled = true;
    }
    private void Confirm(string title, string text, string label, Action yes, bool danger = false)
    {
        var approve = ActionButton(label, () => { Dismiss(); Safe(yes); }, style: danger ? "danger" : "primary");
        PopUp(V(Txt(title, 19, "Ink", true, true), Gap(10), Detail(text), Gap(19),
            Pair(ActionButton("Отмена", Dismiss, style: "soft"), approve)));
    }
    private void Safe(Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex) { Toast(Feedback.Explain(ex), true); }
    }
    internal void Toast(string message, bool error = false)
    {
        snack.Background = Ink(error ? "DangerTint" : "Tint");
        snack.BorderThickness = new Thickness(1);
        snack.BorderBrush = Ink(error ? "Danger" : "Ring");
        snack.Child = Detail(message, error ? "Danger" : "Accent");
        snack.Visibility = Visibility.Visible;
        toastTimer.Stop();
        toastTimer.Start();
    }
    private void HideToast()
    {
        snack.Visibility = Visibility.Collapsed;
        toastTimer.Stop();
    }
    private async void Work<T>(string message, Func<CancellationToken, Task<T>> job, Action<T> success, bool local = false,
        Action<Exception>? failed = null, Action? cancelled = null)
    {
        if (operation != null)
            return;
        if (Previewing && !local)
        {
            Toast("Для демо сеть и системные изменения отключены.");
            return;
        }
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        operation = cts;
        var cancel = ActionButton("Отменить", () => cts.Cancel(), style: "soft");
        PopUp(V(Txt(message, 16, "Ink", true, true), Gap(16), new ProgressBar
        {
            IsIndeterminate = true,
            Height = 4,
            BorderThickness = new Thickness(0),
            Foreground = Ink("Solid"),
            Background = Ink("Soft")
        }, Gap(17), cancel));
        try
        {
            var result = await Task.Run(() => job(cts.Token), cts.Token);
            operation = null;
            Dismiss();
            if (!lifetime.IsCancellationRequested)
                success(result);
        }
        catch (Exception e)
        {
            operation = null;
            Dismiss();
            if (!lifetime.IsCancellationRequested)
            {
                if (cts.IsCancellationRequested)
                    cancelled?.Invoke();
                else
                    failed?.Invoke(e);
                Toast(Feedback.Explain(e), true);
            }
        }
    }
    private void Log(string message)
    {
        events.Insert(0, $"{DateTime.Now:HH:mm:ss}   {message}");
        if (events.Count > 120)
            events.RemoveRange(120, events.Count - 120);
    }
}
