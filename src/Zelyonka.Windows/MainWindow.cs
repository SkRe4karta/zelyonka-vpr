using System.ComponentModel;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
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
    private Button? cancelWork;
    private WeakReference<UIElement>? modalOrigin;
    private readonly CancellationTokenSource lifetime = new();
    private bool exiting, started, stoppingForExit;
    private int tab, settingsIndex = 1;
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
        tab = VisibleTab(Pref.LastTab) ? Pref.LastTab : 0;
        trayLastTab = Pref.LastProtocolTab >= 0 && Pref.LastProtocolTab < ProtocolCount ? Pref.LastProtocolTab : 0;
        ApplyTheme(Pref.Theme);
        Title = demo ? ClientProduct.Title + " · Демо" : store?.IsLab == true ? ClientProduct.Title + " · Стенд" : ClientProduct.Title;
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
        modal.Visibility = snack.Visibility = Visibility.Collapsed;
        KeyboardNavigation.SetTabNavigation(modal, KeyboardNavigationMode.Cycle);
        KeyboardNavigation.SetControlTabNavigation(modal, KeyboardNavigationMode.Cycle);
        snack.HorizontalAlignment = HorizontalAlignment.Center;
        snack.VerticalAlignment = VerticalAlignment.Bottom;
        snack.Margin = new Thickness(18, 60, 18, 76);
        snack.CornerRadius = new CornerRadius(12);
        snack.Padding = new Thickness(14, 9, 8, 9);
        snack.MaxWidth = 550;
        snack.MouseDown += (_, _) => HideToast();
        snack.MouseEnter += (_, _) => toastTimer.Stop();
        snack.MouseLeave += (_, _) => ArmToast();
        snack.IsKeyboardFocusWithinChanged += (_, _) => ArmToast();
        snack.IsVisibleChanged += (_, _) => ArmToast();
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
            IsVisibleChanged += (_, _) => SchedulePulse();
            StateChanged += (_, _) => SchedulePulse();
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
            Text = ClientProduct.Title,
            Visible = true,
            Icon = System.Drawing.Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? System.Drawing.SystemIcons.Application
        };
        tray.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) Dispatcher.BeginInvoke(Reveal); };
        AttachTrayMenu(tray);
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
    private async void ExitApp()
    {
        if (exiting || stoppingForExit) return;
        if (session.Busy)
        {
            stoppingForExit = true;
            try { await session.StopAsync(); }
            catch (Exception ex) { Toast(Feedback.Explain(ex), true); return; }
            finally { stoppingForExit = false; }
        }
        exiting = true;
        Close();
    }
    private void ClosingWindow(object? sender, CancelEventArgs e)
    {
        if (stoppingForExit) { e.Cancel = true; return; }
        if (Previewing)
            return;
        if (!exiting && Pref.TrayOnClose && tray != null)
        {
            e.Cancel = true;
            Hide();
            if (Pref.ShowNotifications && !trayTipShown)
            {
                trayTipShown = true;
                tray.ShowBalloonTip(2000, ClientProduct.Title, "Клиент остался в трее. Для завершения выберите «Выход».", Forms.ToolTipIcon.Info);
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
        ClearSharedLink();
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
            if (e.OriginalSource is ComboBox { IsDropDownOpen: true } or ComboBoxItem) return;
            if (snack.Visibility == Visibility.Visible)
                HideToast();
            else if (operation != null)
                CancelWork();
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
                    Go(ShortcutTab(e.Key - Key.D1));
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
        double w = Math.Min(work.Width, wide ? 1120 : 520);
        double h = Math.Min(work.Height, wide ? 810 : 720);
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
        if (operation != null || !VisibleTab(index))
            return;
        if (tab < 3) trayLastTab = tab;
        if (index != 3) settingsQuery = "";
        if (index == 3 && !Wide)
            settingsSelected = false;
        tab = Pref.LastTab = index;
        if (index < 3) Pref.LastProtocolTab = index;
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
    private Button? quickTheme;
    private void ToggleTheme()
    {
        if (pages.Count != 0) return;
        Pref.Theme = Dark ? Theme.Light : Theme.Dark;
        Save();
        ApplyTheme(Pref.Theme);
        Render();
    }
    private void RenderChrome()
    {
        var title = H(Icon("logo", 23, "Accent"), Gap(11), Txt(vault?.IsLab == true ? ClientProduct.Title + " · Стенд" : ClientProduct.Title,
            vault?.IsLab == true && !Wide ? 14 : 16.5, "Ink", true));
        if (DeveloperMode)
        {
            var demoButton = Btn(Txt(demo ? "Демо" : "skre4karta", 11.6, "Accent", true), DeveloperPanel, "selected",
                demo ? "О деморежиме" : "Режим разработчика skre4karta");
            demoButton.Padding = new Thickness(7, 3, 7, 3);
            demoButton.MinHeight = 24;
            title.Children.Add(demoButton.MarginOf(7));
        }
        title.Margin = new Thickness(Wide ? 21 : 15, 0, 0, 0);
        var cabinet = Btn(Wide ? H(Icon("node", 16, "Muted"), Gap(8), Txt("Кабинет VPS", 13, "Muted", true)) :
            Icon("node", 16, "Accent"), OpenCabinet, "ghost", "Кабинет VPS");
        cabinet.MinHeight = 31;
        cabinet.Padding = new Thickness(7, 4, 7, 4);
        quickTheme = IconButton(Dark ? "sun" : "moon", Dark ? "Светлая тема" : "Тёмная тема", ToggleTheme);
        quickTheme.ShowIf(pages.Count == 0);
        var expand = IconButton("panel", (Wide ? "Компактный вид" : "Развернуть") + " · Ctrl+M", ToggleWindow);
        sessionNotice = IconButton("alert", "Ошибка подключения", ShowSessionProblem, "Danger", 19);
        UpdateSessionNotice();
        var update = availableRelease != null && pages.Count == 0
            ? IconButton("refresh", $"Доступна версия {availableRelease.Version}", () => OpenSettings(9), "Accent") : null;
        var controls = H(sessionNotice, update, cabinet, Gap(3), quickTheme, expand, Line(true).Size(1, 17).MarginOf(8), IconButton("min", "Свернуть", () => WindowState = WindowState.Minimized, size: 15),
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
        header.Background = footer.Background = Ink("Panel");
        header.Child = Frame(bar, bottom: Line());
        var nav = new System.Windows.Controls.Primitives.UniformGrid { Rows = 1, Margin = new Thickness(8, 7, 8, 8) };
        for (int i = 0; i < 4; i++)
        {
            if (!VisibleTab(i)) continue;
            int index = i;
            bool active = i == tab;
            string fg = active ? "Accent" : "Muted";
            var shape = Icon(TabIcons[i], Wide ? 21 : 20, fg);
            var text = Txt(!Wide && i == 2 ? "olcRTC" : TabNames[i], Wide ? 14 : 12, fg, active);
            var label = Wide ? (FrameworkElement)H(shape, Gap(8), text) : V(shape.Centered(), Gap(4), text.Centered());
            var shortcut = $"Ctrl+{nav.Children.Count + 1}";
            var button = Btn(label, () => Go(index), active ? "selected" : "ghost", TabNames[i] + " · " + shortcut);
            AutomationProperties.SetAcceleratorKey(button, shortcut);
            if (active) AutomationProperties.SetItemStatus(button, "Текущий раздел");
            button.Padding = new Thickness(0);
            button.Margin = new Thickness(1, 1, 1, 1);
            var holder = new Grid().AddViews(button);
            if (active) holder.AddViews(new Border
            {
                Background = Ink("Solid"), Height = 3, Width = 32, CornerRadius = new CornerRadius(0, 0, 3, 3),
                VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, -8, 0, 0), IsHitTestVisible = false
            });
            nav.Children.Add(holder);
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
        if (Previewing || !developer)
            return;
        Safe(() =>
        {
            var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, ClientProduct.Executable)) { UseShellExecute = false };
            start.ArgumentList.Add("--demo");
            using var child = System.Diagnostics.Process.Start(start);
        });
    }
    private void RenderBody()
    {
        HideToast();
        quickTheme?.ShowIf(pages.Count == 0);
        counters = null;
        receiveRate = sendRate = null;
        var draft = firstImport;
        firstImport = null;
        body.Child = pages.Count > 0 ? pages.Peek()() : tab == 3 ? SettingsView() : Dashboard(tab);
        // Navigating away from the active dashboard removes its live counters.
        // Restore the fast interval immediately when returning to the session.
        if (pulse.IsEnabled) SchedulePulse();
        // Theme and layout rebuilds keep an unsaved import only in the same editor.
        if (draft is { } before && firstImport is { } after && before.Engine == after.Engine)
            after.Input.Text = before.Input.Text;
        if (!Previewing && IsVisible && SystemParameters.ClientAreaAnimation && !SystemParameters.HighContrast)
            body.BeginAnimation(OpacityProperty, new DoubleAnimation(.82, 1, TimeSpan.FromMilliseconds(110))
                { FillBehavior = FillBehavior.Stop });
    }
    private FrameworkElement Editor(string title, UIElement fields, UIElement? buttons = null, string? subtitle = null, string region = "")
    {
        var top = V(Between(Txt(title, 21, "Ink", true, true), Gap(2),
            IconButton("back", "Назад · Esc", Back, "Ink", 19).MarginOf(0, 0, 10, 0)),
            subtitle == null ? null : Detail(subtitle).MarginOf(2, 7, 2, 0)).MarginOf(19, 14, 19, 14);
        var heading = new Grid { ClipToBounds = true }.AddViews(new WaveField(region, ribbon: true) { IsHitTestVisible = false }, top);
        FrameworkElement? actions = null;
        if (buttons != null)
        {
            var group = new Border { Child = buttons, HorizontalAlignment = HorizontalAlignment.Right };
            var bar = new Grid { Background = Ink("Raised") }.AddViews(group.MarginOf(22, 12));
            bar.SizeChanged += (_, e) =>
            {
                double width = Math.Max(0, e.NewSize.Width - 44);
                group.Width = width < 600 ? width : buttons is Button ? 260 : 480;
            };
            actions = V(Line(), bar);
        }
        var content = new Border { Child = fields, Padding = new Thickness(22, 16, 22, 17) };
        var page = Frame(Scroll(content), V(heading, Line()), actions);
        page.Background = Ink("Surface");
        return page;
    }
    private static Grid Pair(UIElement a, UIElement b) => Columns(new Border { Child = a, Margin = new Thickness(0, 0, 5, 0) }, new Border { Child = b, Margin = new Thickness(5, 0, 0, 0) });
    private void Save()
    {
        // A layout save after restoring a hidden tab must not make a different
        // server eligible for auto-connect. Go records explicit protocol changes.
        if (tab < 3)
        {
            trayLastTab = tab;
            if (VisibleTab(Pref.LastProtocolTab)) Pref.LastProtocolTab = tab;
        }
        vault?.Save(Data);
    }
    private void Commit(Action<ClientState> edit)
    {
        var updated = Data.Copy(Data);
        edit(updated);
        if (session.RunningRequest is { } active &&
            (!updated.Profiles.Any(p => p.Id == active.Profile.Id && !p.Archived) ||
             active.GuestWire is { } wire && !updated.Profiles.Any(p => p.Id == wire.Id && !p.Archived)))
            throw new ClientException("Перед удалением или архивацией используемого профиля отключите VPN.");
        if (updated.Users.Any(u => !updated.Profiles.Any(p => p.Id == u.Parent && p.Managed)))
            throw new ClientException("Нельзя удалить профиль с ключами пользователей VPS.");
        vault?.Save(updated);
        Data = updated;
    }
    private void PopUp(UIElement content, double max = 436)
    {
        backgroundSync?.Cancel();
        if (IsActive && !modal.IsVisible && Keyboard.FocusedElement is UIElement previous && layer.IsAncestorOf(previous))
            modalOrigin = new(previous);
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
        HideToast();
        if (IsActive)
            Dispatcher.InvokeAsync(() =>
            {
                if (IsActive && panel.IsVisible && !modal.IsKeyboardFocusWithin)
                    panel.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
            }, DispatcherPriority.Loaded);
    }
    private void Dismiss()
    {
        if (operation != null)
            return;
        modal.Visibility = Visibility.Collapsed;
        modal.Child = null;
        header.IsEnabled = body.IsEnabled = footer.IsEnabled = true;
        if (IsActive && modalOrigin != null && modalOrigin.TryGetTarget(out var previous) &&
            previous.IsEnabled && previous.IsVisible && layer.IsAncestorOf(previous))
            previous.Focus();
        modalOrigin = null;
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
        string tone = error ? "Danger" : "Accent";
        var text = Detail(message, tone);
        AutomationProperties.SetLiveSetting(text, error ? AutomationLiveSetting.Assertive : AutomationLiveSetting.Polite);
        var close = IconButton("cross", "Закрыть уведомление", HideToast, tone, 15).MarginOf(10, 0, 0, 0);
        AutomationProperties.SetAcceleratorKey(close, "Esc");
        bool above = IsActive && Keyboard.FocusedElement is UIElement focused && layer.IsAncestorOf(focused) &&
            focused.TranslatePoint(new Point(0, focused.RenderSize.Height / 2), layer).Y > layer.ActualHeight / 2;
        snack.VerticalAlignment = above ? VerticalAlignment.Top : VerticalAlignment.Bottom;
        snack.MaxHeight = Math.Max(110, (ActualHeight > 0 ? ActualHeight : Height) * .34);
        snack.Background = Ink(error ? "DangerTint" : "Tint");
        snack.BorderThickness = new Thickness(1);
        snack.BorderBrush = Ink(error ? "Danger" : "Ring");
        var messageArea = Scroll(text);
        messageArea.VerticalContentAlignment = VerticalAlignment.Center;
        snack.Child = Between(messageArea, close, Icon(error ? "alert" : "info", 18, tone).MarginOf(0, 0, 9, 0));
        snack.Visibility = Visibility.Visible;
        toastTimer.Stop();
        toastTimer.Interval = TimeSpan.FromSeconds(Math.Clamp(message.Length / 15d, error ? 8 : 4.5, 24));
        ArmToast();
        if (IsVisible && AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged))
            Dispatcher.InvokeAsync(() =>
            {
                if (text.IsVisible)
                    UIElementAutomationPeer.CreatePeerForElement(text)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
            }, DispatcherPriority.Loaded);
    }
    private void ArmToast()
    {
        if (snack.IsVisible && !snack.IsMouseOver && !snack.IsKeyboardFocusWithin) toastTimer.Start();
        else toastTimer.Stop();
    }
    private void HideToast()
    {
        snack.Visibility = Visibility.Collapsed;
        snack.Child = null;
        toastTimer.Stop();
    }
    private void CancelWork()
    {
        if (operation is not { IsCancellationRequested: false } running || cancelWork is { IsEnabled: false }) return;
        if (cancelWork != null)
        {
            cancelWork.IsEnabled = false;
            cancelWork.Content = "Отмена…";
            AutomationProperties.SetName(cancelWork, "Отмена операции");
        }
        running.Cancel();
    }
    private async void Work<T>(string message, Func<CancellationToken, Task<T>> job, Action<T> success, bool local = false,
        Action<Exception>? failed = null, Action? cancelled = null, TextBlock? progressText = null)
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
        cancelWork = ActionButton("Отменить", CancelWork, style: "soft");
        var status = progressText ?? Txt(message, 16, "Ink", true, true);
        AutomationProperties.SetLiveSetting(status, AutomationLiveSetting.Polite);
        var progress = new ProgressBar
        {
            IsIndeterminate = true,
            Height = 4,
            BorderThickness = new Thickness(0),
            Foreground = Ink("Solid"),
            Background = Ink("Soft")
        };
        AutomationProperties.SetName(progress, message);
        PopUp(V(status, Gap(16), SystemParameters.ClientAreaAnimation ? progress : Line(), Gap(17), cancelWork));
        try
        {
            var result = await Task.Run(() => job(cts.Token), cts.Token);
            operation = null;
            cancelWork = null;
            Dismiss();
            if (!lifetime.IsCancellationRequested)
                success(result);
        }
        catch (Exception e)
        {
            operation = null;
            cancelWork = null;
            Dismiss();
            if (!lifetime.IsCancellationRequested)
            {
                if (cts.IsCancellationRequested)
                    cancelled?.Invoke();
                else
                    failed?.Invoke(e);
                if (cts.IsCancellationRequested && e is OperationCanceledException)
                {
                    if (cancelled == null) Toast("Операция отменена.");
                }
                else Toast(Feedback.Explain(e), true);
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
