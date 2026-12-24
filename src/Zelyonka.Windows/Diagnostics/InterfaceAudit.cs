using System.Windows.Automation;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    // Executed exclusively in --audit with no real vault, notification icon or network access.
    internal static IReadOnlyList<string> AuditInterface(ClientState restored)
    {
        var passed = new List<string>();
        var app = new MainWindow(new ClientState(), null) { ShowActivated = false, ShowInTaskbar = false };
        var view = (FrameworkElement)app.Content;
        new WindowInteropHelper(app).EnsureHandle();
        void Arrange()
        {
            var size = new Size(app.Width, app.Height);
            view.Measure(size);
            view.Arrange(new Rect(size));
            view.UpdateLayout();
        }
        static IEnumerable<T> Walk<T>(DependencyObject root) where T : DependencyObject
        {
            if (root is UIElement { Visibility: not Visibility.Visible })
                yield break;
            if (root is T control)
                yield return control;
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
                foreach (var e in Walk<T>(VisualTreeHelper.GetChild(root, i)))
                    yield return e;
        }
        T Find<T>(Func<T, bool> match) where T : DependencyObject
        {
            Arrange();
            var scope = app.modal.Visibility == Visibility.Visible ? app.modal : app.body;
            return Walk<T>(scope).FirstOrDefault(match) ?? throw new InvalidOperationException("Missing UI control " + typeof(T).Name + " after " + string.Join(", ", passed));
        }
        void Click(string name)
        {
            var b = Find<Button>(v => AutomationProperties.GetName(v) == name || (v.Content is string title && title == name));
            if (!b.IsEnabled)
                throw new InvalidOperationException("Button disabled: " + name);
            b.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, b));
            Arrange();
        }
        void Expect(string title, bool condition)
        {
            if (!condition)
                throw new InvalidOperationException("UI: " + title);
            passed.Add(title);
        }
        app.Go(0);
        Arrange();
        Expect("first run offers four connection types including normal olcRTC", Walk<Button>(app.body)
            .Count(v => AutomationProperties.GetName(v).StartsWith("Тип · ", StringComparison.Ordinal)) == 4 &&
            Walk<TextBlock>(app.body).Any(v => v.Text.Contains("olcRTC")));
        Expect("ordinary footer, keyboard and tray offer meetings",
            Walk<Button>(app.footer).Count() == 4 && ShortcutTab(2) == 2 &&
            app.CaptureTray().Actions[0].Children!().Count() == 3);
        app.Go(2);
        app.NewRtc();
        Arrange();
        Expect("normal meetings need no developer tools or WireGuard", app.tab == 2 &&
            Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "Создать встречу в браузере") &&
            !Walk<CheckBox>(app.body).Any(b => AutomationProperties.GetName(b).Contains("Телемост + WireGuard")) &&
            !Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b).Contains("Яндекс ID")));
        app.Back();
        app.OpenSettings(0);
        Expect("regular settings include meetings", app.settingsIndex == 0);
        app.Go(2);
        app.Keep(() => app.ImportMeeting());
        Arrange();
        Expect("ordinary olcRTC invitation import opens without OAuth",
            Walk<TextBlock>(app.body).Any(v => v.Text == "Импорт olcRTC") &&
            !Walk<TextBlock>(app.body).Any(v => v.Text.Contains("OAuth")));
        app.Back();
        app.OpenSettings(9);
        for (int i = 0; i < 5; i++) Click("Версия приложения");
        Click("Продолжить");
        app.Go(0);
        Arrange();
        Expect("developer first run also offers meetings", Walk<Button>(app.body)
            .Count(v => AutomationProperties.GetName(v).StartsWith("Тип · ", StringComparison.Ordinal)) == 4);
        Expect("developer navigation exposes RTC in the tray, keyboard and footer",
            ShortcutTab(2) == 2 && Walk<Button>(app.footer).Count() == 4 &&
            app.CaptureTray().Actions[0].Children!().Count() == 3);
        app.firstImport!.Value.Input.Text = Preview.ExampleUri;
        app.ToggleTheme();
        Arrange();
        Expect("theme change preserves a masked first import in the same editor",
            app.firstImport.Value.Input.Text == Preview.ExampleUri && app.firstImport.Value.Input.Visibility == Visibility.Hidden);
        Click("Тип · WireGuard");
        Expect("switching protocols discards the previous input", app.firstImport.Value.Input.Text.Length == 0);
        Click("Тип · AmneziaWG");
        app.Pref.MaskImports = false;
        Click("Тип · olcRTC / WebRTC");
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Данные первого подключения").Text = "https://telemost.yandex.ru/j/12345678901234";
        Click("Продолжить");
        Expect("meeting links go to the server setup form", Walk<TextBox>(app.body).Any(x => x.Text.Contains("12345678901234")));
        app.Pref.MaskImports = true;
        app.Go(0);
        Click("Добавить подписку");
        var secretInput = Find<TextBox>(box => box.MaxLength == XrayImport.Limit);
        secretInput.Text =
            "vless://12345678-9abc-4def-b123-123456789abc@xray.example.org:443?security=tls&type=ws#Local%20sample";
        Expect("hide unfocused import without undo history", secretInput.Visibility == Visibility.Hidden && !secretInput.IsUndoEnabled);
        Click("Продолжить");
        Click("Добавить выбранные");
        var first = app.Data.Pick(0)!;
        Expect("Xray import and selection", first.Title == "Local sample" && app.Data.Profiles.Count == 1);
        var staged = app.Data.Copy(app.Data);
        var captured = SessionRequest.Capture(staged, staged.Profiles[0]);
        staged.Settings.Theme = Theme.Light;
        staged.Settings.TableLayout = true;
        staged.Profiles[0].Alias = "Renamed";
        Expect("cosmetic edits do not prompt for a restart", !captured.PendingChanges(staged));
        staged.Settings.GlobalDns = "dns.adguard.com";
        staged.Profiles[0].Access = AccessMode.LocalProxy;
        Expect("active session keeps DNS and adapter until reconnect", captured.PendingChanges(staged) &&
            captured.Settings.GlobalDns == "" && captured.Profile.Access == AccessMode.Adapter);
        var reconnect = SessionRequest.Capture(staged, staged.Profiles[0]);
        Expect("next connection applies profile and DNS changes", !reconnect.PendingChanges(staged) &&
            reconnect.Profile.Access == AccessMode.LocalProxy && reconnect.Settings.GlobalDns == "dns.adguard.com");
        app.ToggleWindow();
        Arrange();
        Expect("same selection in wide view", app.Wide && app.Data.Pick(0)?.Id == first.Id);
        app.EditProfile(first);
        Click("Профиль");
        var alias = Find<TextBox>(v => v.Text == first.Title);
        alias.Text = "Edited sample";
        var fav = Find<CheckBox>(v => AutomationProperties.GetName(v) == "Избранное");
        fav.IsChecked = true;
        Click("Сохранить");
        Expect("edit and favorite", app.Data.Pick(0) is { Title: "Edited sample", Favorite: true });
        app.Go(0);
        app.EditProfile(app.Data.Pick(0)!);
        Find<ComboBox>(v => v.Items.Count == 3).SelectedIndex = 2;
        Click("DNS и параметры сети");
        Click("DNS over HTTPS и раздельный DNS");
        Find<TextBox>(v => v.MaxLength == 1024).Text = "https://resolver.example.org/dns-query";
        Find<TextBox>(v => v.MaxLength == 20000).Text = "org.example = 10.77.0.1";
        Click("Сохранить");
        Expect("save split DNS", app.Data.Pick(0) is { DnsHttps: "https://resolver.example.org/dns-query", SplitDns: "org.example = 10.77.0.1" });
        Click("Сохранить");
        Expect("nested editor preserves pending access choice and DNS", app.Data.Pick(0) is { Access: AccessMode.LocalProxy, SplitDns: "org.example = 10.77.0.1" });
        app.Go(3);
        app.OpenSettings(5);
        Click("Приложения и домены");
        ComboBox DomainPicker() => Find<ComboBox>(v => AutomationProperties.GetName(v) == "Набор доменов");
        TextBox DomainInput(string action) => Find<TextBox>(v => AutomationProperties.GetName(v) == "Домены " + action);
        Expect("independent app and domain lists are off for older policies",
            Find<ComboBox>(v => AutomationProperties.GetName(v) == "Приложения · режим").SelectedIndex == 0 &&
            DomainPicker().SelectedIndex == 0);
        Click("Создать набор");
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Название набора").Text = "Мой набор";
        DomainInput("Proxy").Text = "sample.example.org";
        Click("Direct");
        DomainInput("Direct").Text = "direct.example.net";
        Click("Block");
        DomainInput("Block").Text = "DIRECT.EXAMPLE.NET";
        Click("Готово");
        Expect("a cross-section duplicate leaves the editor and draft intact",
            Find<TextBlock>(v => v.Text.Contains("Direct и Block")).Text.Contains("direct.example.net"));
        DomainInput("Block").Text = "ads.example.net";
        Click("Proxy");
        Expect("switching tabs preserves all entries", DomainInput("Proxy").Text == "sample.example.org");
        Click("Готово");
        Expect("domain set is staged", app.Data.DomainLists.Count == 0 && DomainPicker().SelectedIndex == 1);
        Click("Открыть Block");
        Expect("summary reopens the requested domain section", DomainInput("Block").Text == "ads.example.net");
        Expect("delete confirmation stays hidden until requested",
            !Walk<TextBlock>(app.modal).Any(v => v.Text.StartsWith("Удалить набор при", StringComparison.Ordinal)));
        DomainInput("Block").Text = "discard.example.org";
        Click("Отмена");
        DomainPicker().SelectedIndex = 0;
        DomainPicker().SelectedIndex = 1;
        Click("Изменить набор");
        Expect("named domain set reopens", Find<TextBox>(v => AutomationProperties.GetName(v) == "Название набора").Text == "Мой набор");
        Click("Создать копию набора");
        Click("Готово");
        Expect("copy is selected independently", DomainPicker().SelectedIndex == 2);
        Click("Изменить набор");
        Click("Удалить набор");
        Click("Удалить");
        Expect("deleted copy unbinds without losing original", DomainPicker().SelectedIndex == 0 && DomainPicker().Items.Count == 2);
        DomainPicker().SelectedIndex = 1;
        Click("Добавить правило");
        Find<TextBox>(v => v.AcceptsReturn).Text = "*.example.org\napi.example.net";
        Click("Готово");
        Click("Понизить приоритет");
        Click("Сохранить правила");
        Click("Применить");
        Expect("multiple routes, priority and approval", app.Data.Rules.Mode == TrafficMode.Except &&
            app.Data.Rules.Items.Count == 2 && app.Data.Rules.Items[0].Value == "api.example.net");
        Expect("persistent domain set and cancel preserve every group", app.Data.DomainLists.Single().Name == "Мой набор" &&
            app.Data.Rules.DomainListId == app.Data.DomainLists.Single().Id &&
            app.Data.Rules.Groups is { Direct: ["direct.example.net"], Block: ["ads.example.net"], Proxy: ["sample.example.org"] });
        app.Go(1);
        app.AddProfile(1);
        Click("Вставить текст");
        static string Key() => Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        Find<TextBox>(v => v.AcceptsReturn).Text = $"[Interface]\nPrivateKey = {Key()}\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = {Key()}\nAllowedIPs=0.0.0.0/0\nEndpoint=203.0.113.1:51820";
        Click("Проверить");
        Click("Добавить выбранные");
        Expect("WireGuard import", app.Data.Pick(1)?.Engine == Engine.WireGuard);
        var wireId = app.Data.Pick(1)!.Id;
        app.Push(() => app.WirePage(wireId));
        Click("Добавить пира");
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Endpoint · адрес и порт").Text = "203.0.113.2:51821";
        Find<PasswordBox>(v => AutomationProperties.GetName(v) == "Публичный ключ сервера").Password = Key();
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Разрешённые сети · AllowedIPs").Text = "192.0.2.0/24\n198.51.100.0/24";
        Find<ComboBox>(v => AutomationProperties.GetName(v) == "Выбор пира").SelectedIndex = 0;
        Click("Проверить и сохранить");
        var peers = WireConfig.Parse(app.Data.Pick(1)!.Payload).Peers;
        Expect("WireGuard peer changes survive navigation and save", peers.Count == 2 && peers[1]["AllowedIPs"] == "192.0.2.0/24, 198.51.100.0/24");
        app.Push(() => app.WirePage(wireId));
        Find<ComboBox>(v => AutomationProperties.GetName(v) == "Выбор пира").SelectedIndex = 1;
        Click("Удалить пира");
        Click("Убрать");
        Click("Проверить и сохранить");
        Expect("WireGuard peer removal leaves the original peer", WireConfig.Parse(app.Data.Pick(1)!.Payload).Peers.Single()["Endpoint"] == "203.0.113.1:51820");
        app.Go(2);
        app.NewRtc();
        var provider = Find<ComboBox>(v => v.Items.Count == 3);
        Expect("Telemost is first", provider.SelectedIndex == 0 && provider.Items[0]?.ToString() == "Яндекс Телемост");
        Expect("developer Telemost offers meeting creation, guest tools and OAuth",
            Find<Button>(b => AutomationProperties.GetName(b) == "Создать встречу в браузере").IsEnabled &&
            Walk<CheckBox>(app.body).Any(b => AutomationProperties.GetName(b).StartsWith("Телемост + WireGuard", StringComparison.Ordinal)) &&
            Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b).Contains("Яндекс ID")));
        Click("Сеть");
        var channel = Find<ComboBox>(v => AutomationProperties.GetName(v) == "Канал WebRTC");
        Expect("Telemost starts on VP8 and offers SEI", channel.SelectedIndex == 0 && channel.IsEnabled &&
            channel.Items.Cast<string>().SequenceEqual(["VP8", "SEI"]));
        channel.SelectedIndex = 1;
        Click("Применить параметры olcbox");
        Click("Встреча");
        var room = Find<TextBox>(v => v.MaxLength == 1024);
        room.Text = "https://telemost.yandex.ru/j/12345678901234";
        Find<ComboBox>(v => AutomationProperties.GetName(v) == "Сервер olcRTC").SelectedIndex = 1;
        Find<PasswordBox>(_ => true).Password = RtcConfig.NewKey();
        Click("Сохранить профиль");
        Expect("existing meeting, no login", app.Data.Pick(2)?.Rtc is { Room: "12345678901234",
            Transport: RtcTransport.Sei, Frames: 60, BatchSize: 64, Timeout: 5, Failures: 3, SessionMinutes: 360 } && !app.session.Busy);
        app.Power(2, app.Data.Pick(2));
        Expect("Telemost connection discloses the preflight before starting any network operation",
            !app.session.Busy && app.operation == null &&
            Find<TextBlock>(v => v.Text.Contains("1.1.1.1 (Cloudflare)")).Text.Contains("До включения защиты"));
        Click("Отмена");
        app.EditProfile(app.Data.Pick(2)!);
        Click("Действия");
        Click("Проверить канал HTTPS");
        Expect("meeting test discloses the HTTPS destination before connecting", app.operation == null &&
            Find<TextBlock>(v => v.Text.Contains("Cloudflare")).Text.Contains("1.1.1.1"));
        Click("Отмена");
        app.Back();
        app.OpenSettings(9);
        Click("Версия приложения");
        Click("Выйти из режима разработчика");
        Expect("ordinary meetings stay available on leaving developer mode",
            app.Data.Pick(2) != null && app.CurrentProfile(2) == app.Data.Pick(2));
        Click("Тёмная");
        Expect("theme change", Dark);
        app.ToggleWindow();
        Arrange();
        app.Go(3);
        var search = Find<TextBox>(b => AutomationProperties.GetName(b) == "Поиск настроек");
        search.Text = "xray xmux";
        Click("Транспорт Xray");
        Expect("multiword settings search opens the transport pane", app.settingsIndex == 1 && app.settingsSegment == 1 &&
            Walk<ComboBox>(app.body).Any(b => AutomationProperties.GetName(b) == "Стратегия доменов"));
        app.Go(3);
        search = Find<TextBox>(b => AutomationProperties.GetName(b) == "Поиск настроек");
        search.Text = "DNS";
        Click("DNS и сеть");
        Expect("compact settings search", app.settingsSelected && app.settingsIndex == 6);
        Click("Локальный SOCKS5 + HTTP");
        var auth = Find<CheckBox>(v => AutomationProperties.GetName(v) == "Требовать логин и пароль");
        auth.IsChecked = true;
        auth.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, auth));
        Find<PasswordBox>(v => v.MaxLength == 128).Password = "Local_synthetic_123";
        Click("Сохранить");
        Expect("enable credentials in local proxy settings", app.Pref.ProxyAuthentication && app.Pref.ProxyPassword.Length > 0);
        Click("Локальный SOCKS5 + HTTP");
        auth = Find<CheckBox>(v => AutomationProperties.GetName(v) == "Требовать логин и пароль");
        auth.IsChecked = false;
        auth.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, auth));
        Click("Сохранить");
        Expect("forget disabled local proxy password", !app.Pref.ProxyAuthentication && app.Pref.ProxyPassword.Length == 0);
        app.Go(2);
        app.NewRtc(true);
        Arrange();
        Expect("regular direct entry keeps OAuth in developer mode",
            app.tab == 2 && app.pages.Count > 0 && !Walk<TextBlock>(app.body).Any(v => v.Text.Contains("OAuth")));
        app.Back();
        app.Go(3);
        search = Find<TextBox>(b => AutomationProperties.GetName(b) == "Поиск настроек");
        search.Text = "телемост";
        Expect("regular search finds meetings without OAuth", Walk<Button>(app.body)
            .Any(v => AutomationProperties.GetName(v).Contains("Вставить ссылку встречи")) &&
            !Walk<Button>(app.body).Any(v => AutomationProperties.GetName(v).Contains("Яндекс ID")));
        search.Text = "";
        Expect("cancelled creation leaves data intact", app.Data.Profiles.Count == 3 && !app.session.Busy);
        app.Go(0);
        var pending = app.PreviewSubscription();
        app.Push(() => app.ReviewPolicy(pending.Id));
        var bypass = Find<CheckBox>(v => AutomationProperties.GetName(v) == "Разрешить предложенные прямые маршруты");
        Expect("subscription direct access requires explicit consent", bypass.IsChecked == false);
        Find<CheckBox>(v => AutomationProperties.GetName(v) == "Добавить правила VPN и блокировки").IsChecked = true;
        Click("Применить");
        var checkedProfile = app.Data.Profiles.Single(p => p.SubscriptionId == pending.Id);
        Expect("approve protected rules only", app.Data.Policy(checkedProfile).Items.Last().Action == PathChoice.Block &&
            app.Data.Policy(checkedProfile).Items.All(x => x.Value != "office.example.net") && app.Data.Rules.Items.Count == 2);
        for (int i = 1; i <= 2048; i++)
            app.Data.Profiles.Add(new Profile { Engine = Engine.Xray, Protocol = "vless", Name = $"Node {i:0000}" });
        app.ToggleWindow();
        app.Go(0);
        var sources = Find<ScrollViewer>(v => AutomationProperties.GetName(v) == "Источники Xray");
        Click("Источник · " + ProviderName(pending));
        Arrange();
        Expect("filter Xray by chip without changing the selection", sources.Content is StackPanel { Children.Count: 2 } &&
            app.Data.Pick(0)?.Favorite == true && Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == checkedProfile.Title));
        List<Profile> Batch(int index) => app.FilteredProfiles(index, app.ProfilesOnTab(index));
        Expect("both probe actions use the displayed subscription instead of the selected server",
            Batch(0).Single().Id == checkedProfile.Id && app.Data.Pick(0)?.Id != checkedProfile.Id);
        Click("Пинг");
        Click("Проверить");
        Expect("no batch can start in a preview window", app.operation == null && !app.session.Busy &&
            app.measurements.Count == 0 && app.modal.Visibility != Visibility.Visible);
        Expect("configs follow unpinned subscriptions", Walk<Button>(app.body)
            .Select(AutomationProperties.GetName).Where(x => x.StartsWith("Источник · ", StringComparison.Ordinal))
            .Last() == "Источник · Конфигурации");
        Click("Закрепить подписку");
        using (var menu = app.BuildTrayMenu())
        {
            app.PopulateTrayMenu(menu);
            var labels = menu.Items.OfType<System.Windows.Forms.ToolStripMenuItem>().Select(item => item.Text).ToArray();
            Expect("tray exposes sources and routes without clipboard imports", labels.Contains("Подписка Xray") &&
                labels.Contains("Маршрутизация") && !labels.Any(s => s?.Contains("буфер") == true));
        }
        var traySnapshot = app.CaptureTray();
        var traySources = traySnapshot.Actions.Single(a => a.Glyph == "link").Children!().ToList();
        var trayPages = traySnapshot.Actions.Single(a => a.Glyph == "node").Children!().ToList();
        Expect("tray materializes the chosen Xray source and keeps all 2049 standalone profiles in order",
            traySources.Count == 2 && traySources[0].Children!().Single().Title == app.Friendly(checkedProfile) &&
            traySources[1].Chosen && trayPages.Count == 103 && trayPages[0].Chosen &&
            trayPages[0].Children!().First().Chosen && trayPages[1].Children!().First().Title == "Node 0020" &&
            trayPages[^1].Children!().Count() == 9 && trayPages[^1].Children!().Last().Title == "Node 2048");
        Profile[] priorities = [new(), new() { Favorite = true }, new() { Managed = true },
            new() { Favorite = true, Managed = true }, new() { Favorite = true }];
        Expect("managed and favorite ordering is stable with either preference disabled",
            OrderedProfiles(priorities, true, true).SequenceEqual([priorities[3], priorities[2], priorities[1], priorities[4], priorities[0]]) &&
            OrderedProfiles(priorities, true, false).SequenceEqual([priorities[2], priorities[3], priorities[0], priorities[1], priorities[4]]) &&
            OrderedProfiles(priorities, false, false).SequenceEqual(priorities));
        var trayPanel = app.TrayOverview(traySnapshot, _ => { }, CancellationToken.None, () => true, out var tick);
        tick();
        Expect("tray overview with separate adapter rates",
            trayPanel != null && new TraySample("tun", 2000, 5096, 3048).Rate(new TraySample("tun", 1000, 1000, 1000)) == (4096L, 2048L) &&
            new TraySample("tun", 2000, 5096, 3048).Rate(new TraySample("other", 1000, 1000, 1000)) == null);
        var launch = new ClientState();
        var launchProfile = new Profile { Engine = Engine.Xray };
        launch.Profiles.Add(launchProfile);
        launch.Selected[0] = launchProfile.Id;
        Expect("startup is opt in", StartupProfile(launch) == null);
        var clock = DateTimeOffset.UtcNow;
        Expect("daily app checks handle a fresh install and clock rollback", CheckDue(null, clock) &&
            !CheckDue(clock.AddHours(-23), clock) && CheckDue(clock.AddDays(-1), clock) && CheckDue(clock.AddHours(2), clock));
        const string oldExe = @"C:\Tools\1.0.4\zelenoglasska.exe", newExe = @"C:\Tools\1.0.5\zelenoglasska.exe";
        Expect("updates preserve startup mode without hijacking other installations",
            MigratedCommand(StartupCommand(oldExe, true), oldExe, newExe) == StartupCommand(newExe, true) &&
            MigratedCommand(StartupCommand(oldExe, false), oldExe, newExe) == StartupCommand(newExe, false) &&
            MigratedCommand(null, oldExe, newExe) == null && MigratedCommand(StartupCommand(newExe, true), oldExe, newExe) == null);
        Expect("update restarts accept just the supported vault selectors",
            App.ValidLaunch(["--updated"]) && App.ValidLaunch(["--updated", "--lab", "192.0.2.1"]) &&
            !App.ValidLaunch(["--updated", "--broker", "test"]) && !App.ValidLaunch(["--updated", "other"]));
        Expect("invalid switches cannot open the normal vault",
            App.ValidLaunch([]) && App.ValidLaunch(["--startup", "--stand"]) && App.ValidLaunch(["--demo-vps"]) &&
            !App.ValidLaunch(["--broker"]) && !App.ValidLaunch(["--audit"]) && !App.ValidLaunch(["--startup", "unknown"]));
        using (var closed = new SessionController())
        {
            closed.Dispose();
            try
            {
                closed.Start(new SessionRequest(launchProfile, launch.Settings, launch.Rules, true));
                throw new InvalidOperationException("Disposed controller accepted a new session");
            }
            catch (ObjectDisposedException) { Expect("disposed session cannot restart", !closed.Busy); }
        }
        launch.Settings.ConnectAtLaunch = true;
        Expect("permanent brand, executable and product metadata agree",
            ClientProduct.Title == "zelenoglasska" && ClientProduct.Executable == "zelenoglasska.exe" &&
            typeof(MainWindow).Assembly.GetName().Name == ClientProduct.Title &&
            System.Diagnostics.FileVersionInfo.GetVersionInfo(Environment.ProcessPath!).ProductName == ClientProduct.Title);
        Expect("startup uses quoted path and the exact selected profile",
            StartupProfile(launch) == launchProfile &&
            StartupCommand(@"C:\Program Files\zelenoglasska\zelenoglasska.exe", true) ==
                "\"C:\\Program Files\\zelenoglasska\\zelenoglasska.exe\" --startup --stand");
        launchProfile.Archived = true;
        Expect("no auto substitution for an archived profile", StartupProfile(launch) == null);
        launchProfile.Archived = false;
        var savedMeeting = app.Data.Pick(2)!;
        launch.Add(savedMeeting);
        launch.Settings.LastTab = launch.Settings.LastProtocolTab = 2;
        var reopened = new MainWindow(launch, null);
        try
        {
            reopened.Save();
            Expect("startup can retain the selected regular meeting",
                reopened.tab == 2 && reopened.CaptureTray().Tab == 2 && StartupProfile(launch) == savedMeeting &&
                launch.Selected[2] == savedMeeting.Id && launch.Settings.LastProtocolTab == 2);
            launch.Profiles.Remove(launchProfile);
            reopened.RenderBody();
            Expect("a vault with just meetings shows the existing meeting", reopened.firstImport == null && reopened.CurrentProfile(2) == savedMeeting);
        }
        finally { reopened.CleanUp(); }
        Expect("source actions and network probes on dashboard",
            new[] { "Обновить подписку", "Скопировать ссылку HTTPS", "Пинг", "Проверить" }.All(label =>
                Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == label)));
        Expect("subscription star is separate from profile favorites", app.Data.Subscriptions.Single().Favorite &&
            app.Data.Pick(0)?.Favorite == true && !Walk<TextBox>(app.body).Any(b => AutomationProperties.GetName(b) == "Поиск по профилям"));
        Click("Источник · Конфигурации");
        Click("Следующая страница");
        Expect("batch scope spans every page of the selected source and no subscription rows",
            Batch(0).Count == 2049 && Batch(0).All(p => p.SubscriptionId == null));
        Expect("paging keeps rendered servers bounded", Walk<Button>(app.body).Count() < 100);
        var pages = Find<ComboBox>(v => AutomationProperties.GetName(v) == "Страница профилей");
        pages.SelectedIndex = pages.Items.Count - 1;
        Click("Node 2048");
        Expect("page picker reaches the last of 2048 imported servers", app.Data.Pick(0)?.Title == "Node 2048");
        Find<ComboBox>(v => AutomationProperties.GetName(v) == "Страница профилей").SelectedIndex = 0;
        Click("Edited sample");
        Expect("favorites selection", app.Data.Pick(0)?.Favorite == true);
        app.PickTunnel(app.Data.Pick(0)!);
        Click("Локальный SOCKS5 + HTTP");
        Click("Применить");
        Expect("quick mode selector persists without a live connection", app.Data.Pick(0)?.Access == AccessMode.LocalProxy && !app.session.Busy);
        var host = new Server { Name = "Local test", Address = "203.0.113.1", Login = LoginKind.Password };
        app.Data.Servers.Add(host);
        var managed = ProvisionPlan.Prepare(host, new DeployChoice
        {
            Engine = Engine.OlcRtc,
            Name = "Synthetic",
            Meeting = new RtcOptions { Room = "12345678901234", Key = RtcConfig.NewKey() }
        }).Profile;
        app.Data.Add(managed);
        app.EditProfile(managed);
        Expect("a regular meeting opens in the editor without starting a session",
            app.pages.Count > 0 && !app.session.Busy && app.modal.Visibility != Visibility.Visible);
        app.Back();
        app.ShowCabinet(host.Id);
        Arrange();
        Expect("regular VPS cabinet offers all three deployment types",
            Walk<Button>(app.body).Count(b => AutomationProperties.GetName(b) == "Установить ещё одну службу") == 3 &&
            Walk<TextBlock>(app.body).Any(v => v.Text.Contains("olcRTC") || v.Text.Contains("Телемост")));
        app.OpenSettings(9);
        for (int i = 0; i < 5; i++) Click("Версия приложения");
        Click("Продолжить");
        app.Go(2);
        app.EditProfile(managed);
        Click("Действия");
        Click("Проверить канал HTTPS");
        Expect("pending deployment cannot start an external HTTPS test", app.operation == null && !app.session.Busy);
        Click("Подключение");
        Click("Статус");
        Click("Продолжить");
        Expect("service controls require credentials before SSH", managed.PendingInstall && app.operation == null);
        app.Back();
        Click("Остановить");
        Expect("stop targets only the selected installation", Find<TextBlock>(v => v.Text.Contains(managed.TunnelName)).Text.Contains(".service"));
        app.Back();
        app.Back();
        Click("Открыть настройки профиля");
        Expect("pending deployment opens its editor without starting a session",
            app.pages.Count > 0 && !app.session.Busy && app.modal.Visibility != Visibility.Visible);
        app.Back();
        app.Power(2, managed);
        Expect("a direct request cannot launch a pending deployment", !app.session.Busy && app.modal.Visibility != Visibility.Visible);
        app.DeveloperPanel();
        Click("Выйти из режима разработчика");
        {
            var peer = ProvisionPlan.Prepare(host, new DeployChoice
                { Engine = Engine.WireGuard, Name = "Synthetic peer", Port = 51922 }).Profile;
            ManagedService.Reconcile(peer, new ServiceReport(true, peer.ServiceDigest));
            var meeting = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc, Name = "Synthetic guest", GuestWire = peer,
                Meeting = new RtcOptions
                {
                    Transport = RtcTransport.TelemostWireGuard, WireProfileId = peer.Id, WirePort = peer.Port,
                    Room = "12345678901234", Key = RtcConfig.NewKey(), Frames = 30, BatchSize = 8, Udp = true
                }
            }).Profile;
            ManagedService.Reconcile(meeting, new ServiceReport(true, meeting.ServiceDigest));
            var saved = new ClientState { Servers = [host], Profiles = [peer] };
            saved.Settings.ProxyAuthentication = true;
            saved.Settings.ProxyPassword = "synthetic-only";
            saved.Rules.Mode = TrafficMode.Only;
            meeting.CustomRules = new RoutingPolicy { OnFailure = FailPolicy.Strict };
            saved.Add(meeting);
            app.Data.Selected.Remove(2);
            var regular = app.Data.Pick(2);
            app.Data.Add(meeting);
            Expect("hiding the paired guest preserves the saved selection and displays ordinary meetings",
                regular != null && app.CurrentProfile(2)?.Rtc is { Guest: false } && app.ProfilesOnTab(2).Any() &&
                app.ProfilesOnTab(2).All(p => p.Rtc?.Guest != true) &&
                app.Data.Pick(2)?.Id == meeting.Id);
            app.OpenSettings(9);
            for (int i = 0; i < 4; i++) Click("Версия приложения");
            Expect("four taps leave developer tools hidden", !app.DeveloperMode && app.modal.Visibility != Visibility.Visible);
            Click("Версия приложения");
            Expect("fifth tap unlocks the experiment in this window",
                app.DeveloperMode && !app.demo && app.CurrentProfile(2)?.Id == meeting.Id &&
                Walk<TextBlock>(app.modal).Any(v => v.Text == "skre4karta"));
            Click("Продолжить");
            app.NewRtc(true);
            Click("Создать через Яндекс ID");
            Expect("preview blocks real OAuth even after unlocking", app.operation == null && app.modal.Visibility != Visibility.Visible);
            app.Back();
            Click("Версия приложения");
            Click("Выйти из режима разработчика");
            Expect("leaving developer tools keeps standalone meetings available",
                !app.DeveloperMode && app.CurrentProfile(2)?.Rtc is { Guest: false } && app.Data.Pick(2)?.Id == meeting.Id &&
                app.Data.Profiles.Any(p => p.Id == regular!.Id));
            var snapshot = LabCheck.SelectedGuest(saved, host.Address, true);
            var plain = ProvisionPlan.Prepare(host, new DeployChoice
            {
                Engine = Engine.OlcRtc, Name = "Synthetic stock",
                Meeting = new RtcOptions { Room = "22222222222222", Key = RtcConfig.NewKey() }
            }).Profile;
            ManagedService.Reconcile(plain, new ServiceReport(true, plain.ServiceDigest));
            saved.Profiles.Add(plain);
            var trial = LabCheck.TrialRoom(saved, host, "https://telemost.yandex.ru/j/33333333333333");
            Expect("trial uses stock olcRTC without mutating the saved room or guest selection",
                trial.Rtc is { Guest: false, WireProfileId: null, Room: "33333333333333" } &&
                plain.Rtc!.Room == "22222222222222" && trial.Rtc.Key == plain.Rtc.Key && saved.Pick(2)?.Id == meeting.Id);
            bool rejected = false;
            try { LabCheck.TrialRoom(saved, host, meeting.Rtc!.Room); }
            catch (ClientException) { rejected = true; }
            Expect("ordinary RTC trial rejects a WireGuard room", rejected);
            Expect("selected guest preserves the saved network options, profile policy and linked peer",
                snapshot.Settings is { UseIPv6: true, AllowLan: false, AutoReconnect: true, ProxyPassword: "" } &&
                snapshot.Rules is { Mode: TrafficMode.All, OnFailure: FailPolicy.Strict } &&
                snapshot.Profile.Id == meeting.Id && snapshot.GuestWire?.Id == peer.Id && !snapshot.Audit);
            snapshot.Settings.UseIPv6 = false;
            snapshot.Rules.Mode = TrafficMode.Except;
            snapshot.GuestWire!.Host = "changed";
            Expect("a launch cannot overwrite the saved rules, network, proxy password or endpoint",
                saved.Settings.UseIPv6 && saved.Settings.ProxyPassword == "synthetic-only" &&
                saved.Policy(meeting).Mode == TrafficMode.All && peer.Host == host.Address);
            bool Refuses(Action<ClientState> change)
            {
                var invalid = saved.Copy(saved);
                change(invalid);
                try { LabCheck.SelectedGuest(invalid, host.Address, true); return false; }
                catch (InvalidDataException) { return true; }
            }
            Expect("selected guest refuses an unrelated room, wrong VPS, proxy, missing guard or partial mode",
                Refuses(s => s.Add(managed)) && Refuses(s => s.Pick(2)!.ServerId = Guid.NewGuid()) &&
                Refuses(s => s.Pick(2)!.Access = AccessMode.SystemProxy) &&
                Refuses(s => s.Pick(2)!.CustomRules!.OnFailure = FailPolicy.Off) &&
                Refuses(s => s.Pick(2)!.CustomRules = null) && Refuses(s => s.Settings.AutoReconnect = false));
        }
        app.CleanUp();
        app = Preview.Demo();
        view = (FrameworkElement)app.Content;
        new WindowInteropHelper(app).EnsureHandle();
        Arrange();
        Expect("demo is isolated from the real vault and defaults to Telemost", app.demo && app.vault == null && app.tab == 2 &&
            app.Data.Pick(2)?.Rtc?.Service == ServiceKind.Telemost &&
            Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "Проверить без подключения"));
        Click("Проверить");
        Expect("demo batch does not contact a meeting or produce synthetic results", app.operation == null &&
            !app.session.Busy && app.measurements.Count == 0 && Walk<TextBlock>(app.modal).Any(v => v.Text == "Деморежим"));
        Click("Понятно");
        app.Go(1);
        Click("WireGuard");
        Expect("batch isolates ordinary WireGuard", Batch(1).Count > 0 && Batch(1).All(p => p.Engine == Engine.WireGuard));
        Click("AmneziaWG 3.1");
        Expect("batch isolates AmneziaWG", Batch(1).Count > 0 && Batch(1).All(p => p.Engine == Engine.AmneziaWG));
        var running = new SessionStatus(ConnectionStage.Running, "Synthetic", ProfileId: Batch(1)[0].Id);
        Expect("active VPN permits only its own HTTPS probe",
            ProbeUnavailable(Batch(1)[0], running) == null && ProbeUnavailable(Batch(2)[0], running)?.Skipped == true);
        var examples = Enumerable.Range(1, 3).Select(i => new Profile
            { Engine = Engine.OlcRtc, Name = "Scope XYZ " + i, Favorite = i == 2, Archived = i == 3 }).ToArray();
        app.Data.Profiles.AddRange(examples);
        app.Go(2);
        Find<TextBox>(b => AutomationProperties.GetName(b) == "Поиск по профилям").Text = "Scope XYZ";
        Expect("RTC batch follows the search and omits archived meetings", Batch(2).Count == 2);
        Click("Только избранные");
        Expect("RTC batch respects the favorites filter", Batch(2).Single().Id == examples[1].Id);
        app.Data.Profiles.RemoveAll(p => examples.Contains(p));
        app.Go(2);
        app.NewRtc();
        var guest = Find<CheckBox>(v => AutomationProperties.GetName(v).StartsWith("Телемост + WireGuard", StringComparison.Ordinal));
        guest.IsChecked = true;
        guest.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, guest));
        Arrange();
        var link = Find<ComboBox>(v => AutomationProperties.GetName(v) == "WireGuard на VPS");
        Expect("Telemost offers a managed WireGuard peer and skips choosing another host",
            link.SelectedIndex == 0 && link.Items.Count == 1 && app.operation == null);
        Click("Сеть");
        Expect("Meeting guest uses its own media parameters", Find<TextBox>(v => v.Text == "8").IsEnabled);
        Click("Встреча");
        Find<TextBox>(v => v.MaxLength == 1024).Text = "12345678901234";
        Click("Далее  ·  VPS профиля WireGuard");
        Click("Посмотреть план");
        Expect("Demo guest plan targets local WireGuard and does not connect",
            app.operation == null && !app.session.Busy && Find<TextBlock>(v => v.Text.Contains("127.0.0.1:51820")).Visibility == Visibility.Visible);
        Click("Закрыть");
        app.Go(0);
        app.Fetch(app.Data.Subscriptions.Single());
        Expect("demo subscription review without a network request", app.operation == null && app.pages.Count == 1 && app.Data.Subscriptions.Single().PendingPolicy != null);
        app.Go(0);
        var feed = app.Data.Subscriptions.Single();
        app.FailedRefresh(feed, true, new TimeoutException("NOT_FOR_HISTORY"));
        app.Push(() => app.RefreshLog(feed.Id));
        Arrange();
        Expect("failed sync shows a redacted history and keeps the selected profile",
            Walk<TextBlock>(app.body).Any(v => v.Text == "Время ожидания истекло.") &&
            Walk<TextBlock>(app.body).All(v => !v.Text.Contains("NOT_FOR_HISTORY")) && app.Data.Pick(0) != null);
        app.Go(0);
        Click("Добавить подписку");
        Click("Вставить пример");
        Click("Продолжить");
        Click("Добавить выбранные");
        Expect("demo paste uses a fixture", app.Data.Profiles.Any(p => p.Host == "sample.example.org"));
        var limits = Uri.EscapeDataString("""{"xmux":{"maxConnections":"2-4"},"scMaxBufferedPosts":8}""");
        var xhttp = XrayImport.Parse(Preview.ExampleUri.Replace("type=ws", "type=xhttp&extra=" + limits)).Profiles.Single();
        app.Data.Add(xhttp);
        app.Push(() => app.XrayPage(xhttp.Id));
        Find<TextBox>(v => v.Text == "2-4").Text = "3-6";
        Click("Применить");
        Expect("XHTTP and XMUX settings revalidated on apply", app.Data.Profiles.Single(p => p.Id == xhttp.Id).Payload.Contains("3-6"));
        app.Go(3);
        app.Data.Rules = new RoutingPolicy
        {
            Mode = TrafficMode.All,
            Items = Enumerable.Range(1, 1024).Select(n => new RouteRule
            {
                Value = $"site{n}.example.org",
                Kind = RuleKind.Domain,
                Action = n == 1 ? PathChoice.Direct : PathChoice.Tunnel
            }).ToList()
        };
        app.OpenRules();
        Click("Следующие правила");
        Expect("large routing list has bounded rendering and absolute priority", Walk<Button>(app.body).Count() < 100 &&
            Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "site21.example.org"));
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Поиск по правилам").Text = "site1024.";
        Click("site1024.example.org");
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Позиция в списке").Text = "1";
        Find<ComboBox>(v => AutomationProperties.GetName(v) == "Действие").SelectedIndex = (int)PathChoice.Direct;
        Click("Готово");
        Click("Сохранить правила");
        Click("Применить");
        Expect("moving the last rule to the top does not reactivate old exceptions", app.Data.Rules.Items.Count == 1024 &&
            app.Data.Rules.Items[0].Value == "site1024.example.org" && !app.Data.Rules.Items[1].Enabled && app.Data.Rules.Effective().Count(r => r.Action == PathChoice.Direct) == 1);
        app.Go(2);
        app.NewRtc(true);
        Arrange();
        Expect("offline demo uses fixtures only", app.Previewing && !Walk<Button>(app.body).Any(b =>
            AutomationProperties.GetName(b) is "Создать встречу в браузере" or "Создать через Яндекс ID"));
        Click("Подставить пример встречи");
        Click("Далее  ·  Выбрать VPS");
        Click("VPS");
        Click("Посмотреть план");
        Expect("Telemost install preview without credentials or network", app.operation == null &&
            app.modal.Visibility == Visibility.Visible && Walk<TextBlock>(app.modal).Any(v => v.Text.Contains("debian 12")));
        Click("Закрыть");
        app.Go(1);
        app.NewWire(Engine.AmneziaWG);
        Click("Выбрать VPS");
        Click("VPS");
        Click("Посмотреть план");
        Expect("AmneziaWG preview with no remote changes", app.operation == null &&
            app.modal.Visibility == Visibility.Visible && Walk<TextBlock>(app.modal).Any(v => v.Text.Contains("iptables")));
        Click("Закрыть");
        app.Go(1);
        app.BackupState();
        Arrange();
        Expect("demo does not export secrets", app.modal.Visibility == Visibility.Visible && Walk<TextBlock>(app.modal).Any(v => v.Text == "Деморежим"));
        app.Dismiss();
        app.Go(3);
        var coreStates = ComponentInfo.Inspect(app.kit, default);
        var lastStatus = new SessionStatus(ConnectionStage.Failed, "SENSITIVE_EXAMPLE", "SENSITIVE_EXAMPLE");
        app.Data.Profiles[0].Alias = "SENSITIVE_EXAMPLE";
        app.Data.Profiles[0].Notes = "SENSITIVE_EXAMPLE";
        app.Pref.ProxyPassword = "SENSITIVE_EXAMPLE";
        string report = ComponentInfo.Describe(app.Data, lastStatus, true, coreStates);
        var publicReport = ComponentInfo.Describe(app.Data, lastStatus, false, coreStates);
        Expect("diagnostics follow developer visibility", report.Contains("olcRTC") &&
            publicReport.Contains("olcrtc", StringComparison.OrdinalIgnoreCase) && !publicReport.Contains("Телемост + WireGuard"));
        Expect("local report verifies all cores and excludes user data",
            coreStates.Count == CoreKit.Names.Count() && CoreKit.Names.All(file => coreStates.TryGetValue(file, out var item) && item == ComponentState.Verified) &&
            !report.Contains("SENSITIVE_EXAMPLE") && !report.Contains("example.org") && !report.Contains("203.0.113"));
        var issue = new WfpProblem(0x80320002, WfpStep.Attach, 6);
        var reply = new SessionReply(ConnectionStage.Repair, "SENSITIVE_EXAMPLE", "SENSITIVE_EXAMPLE", issue);
        var incoming = System.Text.Json.JsonSerializer.Deserialize<SessionReply>(System.Text.Json.JsonSerializer.Serialize(reply))!;
        var withIssue = ComponentInfo.Describe(app.Data, lastStatus with
        {
            FilterError = incoming.FilterError
        }, true, coreStates);
        Expect("WFP diagnostic survives broker serialization with no raw messages",
            incoming.FilterError == issue && withIssue.Contains("IPv6 · привязка адаптера") &&
            withIssue.Contains("0x80320002") && !withIssue.Contains("SENSITIVE_EXAMPLE"));
        app.OpenDiagnostics(coreStates);
        Click("Готово");
        app.OpenDemoCabinet();
        Click("Создать участника");
        Expect("shared meeting offers all invitation formats", new[] { "QR-код", "Ссылка", "Копировать текст", "Сохранить файл" }
            .All(label => Walk<Button>(app.modal).Any(b => AutomationProperties.GetName(b) == label)));
        Click("Закрыть");
        Click("Добавить");
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Имя пользователя").Text = "Alice";
        Find<ComboBox>(v => AutomationProperties.GetName(v) == "Протокол").SelectedIndex = 1;
        Find<TextBox>(v => AutomationProperties.GetName(v) == "Лимит, ГиБ").Text = "1,5";
        Click("Создать пользователя");
        var issued = app.Data.Users.Single(u => u.Name == "Alice");
        var parent = app.Data.Profiles.Single(p => p.Id == issued.Parent);
        Expect("cabinet issues a distinct limited AmneziaWG key", parent.Engine == Engine.AmneziaWG &&
            issued.Limit == GiB + GiB / 2 && issued.Slot == 4 && issued.Applied &&
            !issued.Configuration(parent).Contains(WireConfig.Parse(parent.Payload).Interface["PrivateKey"]));
        Click("Alice");
        Click("Выдать конфигурацию");
        Click("Закрыть");
        Find<CheckBox>(v => AutomationProperties.GetName(v) == "Разрешить доступ").IsChecked = false;
        Click("Сохранить доступ");
        Expect("cabinet disables a single account without SSH in demo",
            !app.Data.Users.Single(u => u.Id == issued.Id).Enabled && app.operation == null);
        app.CleanUp();
        // Exercise WPF's actual window lifecycle in an isolated demo. No tray,
        // clipboard, network, proxy recovery or access to a user's vault.
        app = new MainWindow(restored, null, true)
        {
            ShowInTaskbar = false,
            ShowActivated = false,
            Opacity = 0,
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = SystemParameters.VirtualScreenLeft - 4096,
            Top = SystemParameters.VirtualScreenTop - 4096
        };
        void Dispatch() => app.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
        app.Show();
        Dispatch();
        Expect("WPF Loaded restores selected meeting and mode without starting background tasks",
            app.IsLoaded && app.started && app.Wide && app.tab == 2 && app.Data.Pick(app.tab)?.Rtc?.Service == ServiceKind.WbStream &&
            app.tray == null && !app.pulse.IsEnabled && app.operation == null && !app.session.Busy);
        app.Width = 434;
        Dispatch();
        Expect("live resize compacts the same meeting", !app.Wide && !app.Pref.Expanded && app.Data.Pick(2)?.Id == restored.Selected[2]);
        app.Width = 868;
        Dispatch();
        Expect("live resize restores the profile list", app.Wide && app.Pref.Expanded && app.Data.Pick(2)?.Id == restored.Selected[2]);
        var selectedBeforeLayout = app.Data.Pick(2)!.Id;
        Expect("panorama is the default layout", !app.Pref.TableLayout && Walk<WaveField>(app.body).Any());
        app.OpenSettings(9);
        Expect("release control is present and offline previews cannot access GitHub",
            !Find<Button>(v => AutomationProperties.GetName(v) == "Проверить обновления").IsEnabled &&
            !Find<CheckBox>(v => AutomationProperties.GetName(v) == "Проверять раз в сутки").IsEnabled);
        Click("Таблица");
        app.Go(2);
        Dispatch();
        Expect("table layout persists without replacing the selected server",
            app.Data.Copy(app.Data).Settings.TableLayout && app.Data.Pick(2)?.Id == selectedBeforeLayout &&
            Walk<TextBlock>(app.body).Any(t => t.Text == "Проверки"));
        app.Width = 408;
        app.Height = 536;
        Dispatch();
        Expect("compact table keeps the list on the home screen",
            app.Pref.TableLayout && !app.Wide && Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "Пинг") &&
            Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "Изменить профиль"));
        var longFeed = new Subscription { Name = "Тест", Url = "https://test.example.org/demo" };
        app.Data.Subscriptions.Add(longFeed);
        for (int i = 0; i < 50; i++)
        {
            var entry = new Profile { Name = "Test " + i, Engine = Engine.Xray, SubscriptionId = longFeed.Id };
            app.Data.Profiles.Add(entry);
            if (i == 28) app.Data.Selected[0] = entry.Id;
        }
        app.Go(0);
        Dispatch();
        var tableScroll = Walk<ScrollViewer>(app.body).First(v => v.ScrollableHeight > 0 && v.ViewportHeight > 140);
        var selectedEntry = Walk<Button>(tableScroll).Single(b => AutomationProperties.GetName(b) == "Test 28");
        var y = selectedEntry.TranslatePoint(new Point(), tableScroll).Y;
        Expect("short table scrolls header and pages together",
            Walk<ComboBox>(tableScroll).Any(v => AutomationProperties.GetName(v) == "Страница профилей"));
        Expect("current server is visible in the short table",
            y >= -1 && y + selectedEntry.ActualHeight <= tableScroll.ViewportHeight + 1);
        app.Go(2);
        Dispatch();
        var mock = new Profile { Name = "Хельсинки", Access = AccessMode.Adapter };
        var runningView = app.ConnectionDisplay(0, mock, new SessionStatus(ConnectionStage.Running,
            "Адаптер активен", ProfileId: mock.Id, Since: DateTimeOffset.UtcNow));
        runningView.Measure(new Size(408, 421));
        runningView.Arrange(new Rect(0, 0, 408, runningView.DesiredSize.Height));
        Expect("compact table renders the running session and both speed indicators",
            Walk<TextBlock>(runningView).Any(t => t.Text == "Адаптер активен") &&
            Walk<TextBlock>(runningView).Count(t => t == app.receiveRate || t == app.sendRate) == 2 &&
            runningView.DesiredSize.Height < 170);
        app.OpenSettings(9);
        Click("Панорама");
        app.Go(2);
        Dispatch();
        Expect("panorama restores the compact profile picker",
            !app.Pref.TableLayout && app.CurrentProfile(2)?.Id == selectedBeforeLayout &&
            !Walk<Button>(app.body).Any(b => AutomationProperties.GetName(b) == "Изменить профиль"));
        Expect("region artwork follows an explicit region, flag, alias or a neutral fallback",
            Region(new Profile { Region = "DE", Name = "🇫🇮" }) == "DE" &&
            Region(new Profile { Name = "Nord 🇫🇮", Alias = "Дом" }) == "FI" &&
            Region(new Profile { Name = "Неизвестный сервер" }) == "" &&
            Region(new Profile { City = "Амстердам" }) == "NL" &&
            Regions.Keys.Select(WaveField.Phase).Distinct().Count() == Regions.Count);
        // Use the live WPF visual tree throughout. Do not rebuild pages to simulate a resize.
        view = (FrameworkElement)app.Content;
        void ResizeEditor(double width, double height)
        {
            app.Width = width;
            app.Height = height;
            Dispatch();
        }
        bool FillsEditor()
        {
            var banner = Walk<WaveField>(app.body).Single();
            var scroll = Walk<ScrollViewer>(app.body).First();
            return Math.Abs(banner.ActualWidth - app.body.ActualWidth) < 2 &&
                Math.Abs(banner.TranslatePoint(new Point(), app.body).X) < 2 &&
                Math.Abs(scroll.ActualWidth - app.body.ActualWidth) < 2 && scroll.ScrollableWidth < 1;
        }
        Point Position(FrameworkElement element) => element.TranslatePoint(new Point(), app.body);
        ResizeEditor(1120, 810);
        app.OpenDemoCabinet();
        Dispatch();
        var alex = Find<Button>(v => AutomationProperties.GetName(v) == "Алексей");
        var maria = Find<Button>(v => AutomationProperties.GetName(v) == "Мария");
        Expect("wide VPS header and content fill the window and user cards share a row",
            FillsEditor() && Position(maria).X > Position(alex).X + alex.ActualWidth &&
            Math.Abs(Position(maria).Y - Position(alex).Y) < 2);
        ResizeEditor(408, 536);
        Expect("the narrow cabinet stacks the same user cards",
            FillsEditor() && Math.Abs(Position(maria).X - Position(alex).X) < 2 &&
            Position(maria).Y > Position(alex).Y + alex.ActualHeight);
        Click("Протоколы");
        ResizeEditor(1120, 810);
        var services = Walk<Button>(app.body).Where(b => AutomationProperties.GetName(b) == "Установить ещё одну службу").ToArray();
        Expect("the three server protocols fit on one row",
            FillsEditor() && services.Length == 3 && Position(services[2]).X > Position(services[0]).X + 500 &&
            Math.Abs(Position(services[2]).Y - Position(services[0]).Y) < 2);
        Click("Пользователи");
        Click("Добавить");
        Dispatch();
        var userName = Find<TextBox>(v => AutomationProperties.GetName(v) == "Имя пользователя");
        var userLimit = Find<TextBox>(v => AutomationProperties.GetName(v) == "Лимит, ГиБ");
        var userUntil = Find<TextBox>(v => AutomationProperties.GetName(v) == "Действует по");
        var userProtocol = Find<ComboBox>(v => AutomationProperties.GetName(v) == "Протокол");
        var create = Find<Button>(v => AutomationProperties.GetName(v) == "Создать пользователя");
        userName.Text = "Валерия";
        userLimit.Text = "25";
        userUntil.Text = "31.12.2031";
        userProtocol.SelectedIndex = 1;
        Dispatch();
        Expect("new user form spans the page and splits identity and limits",
            FillsEditor() && Position(userLimit).X > Position(userName).X + userName.ActualWidth &&
            Math.Abs(Position(userLimit).Y - Position(userName).Y) < 2);
        ResizeEditor(520, 720);
        Expect("compact user form puts access below identity and keeps short fields together",
            FillsEditor() && Position(userLimit).Y > Position(userName).Y &&
            Math.Abs(Position(userUntil).Y - Position(userLimit).Y) < 2 &&
            Position(userUntil).Y + userUntil.ActualHeight < Position(create).Y);
        ResizeEditor(408, 536);
        Expect("minimum size keeps the submit action visible and the editor scrollable",
            FillsEditor() && Walk<ScrollViewer>(app.body).First().ScrollableHeight > 0 &&
            Position(create).Y > 0 && Position(create).Y + create.ActualHeight <= app.body.ActualHeight + 1);
        ResizeEditor(1600, 900);
        Expect("restoring a large window preserves the input controls, draft, protocol and server",
            FillsEditor() && Position(userLimit).X > Position(userName).X + userName.ActualWidth &&
            Walk<TextBox>(app.body).Contains(userName) && userName.Text == "Валерия" &&
            userLimit.Text == "25" && userUntil.Text == "31.12.2031" &&
            userProtocol.SelectedIndex == 1 && app.Data.Users.Count == 3 && app.operation == null);
        app.Back();
        Dispatch();
        Click("Адрес и вход по SSH");
        Dispatch();
        var address = Find<TextBox>(v => AutomationProperties.GetName(v) == "IP или домен VPS");
        address.Text = "192.0.2.89";
        ResizeEditor(408, 536);
        ResizeEditor(1120, 810);
        Expect("resizing VPS access keeps the unsaved address in the editor",
            FillsEditor() && Walk<TextBox>(app.body).Contains(address) && address.Text == "192.0.2.89" &&
            app.Data.Servers[0].Address != address.Text && app.operation == null);
        app.Hide();
        var area = System.Windows.Forms.Screen.PrimaryScreen!.WorkingArea;
        var nearTray = new System.Drawing.Point(area.Right - 48, area.Bottom - 2);
        var display = new System.Drawing.Rectangle(0, 0, 2560, 1440);
        var workArea = new System.Drawing.Rectangle(0, 0, 2560, 1380);
        Expect("missing tray coordinates use the taskbar instead of the desktop origin",
            TrayOrigin(default, display, workArea, default, display, display, workArea) == new System.Drawing.Point(2552, 1380) &&
            TrayOrigin(new(-1,-1), display, workArea, default, display, display, new(0,60,2560,1380)).Y == 60 &&
            TrayOrigin(new(-1,-1), display, workArea, default, display, display, new(60,0,2500,1440)).X == 60);
        Expect("tray click survives movement to another monitor",
            TrayOrigin(new(-40,1410), new(-2560,0,2560,1440), new(-2560,0,2560,1380),
                new(20,50), display, display, workArea) == new System.Drawing.Point(-40,1410));
        app.OpenTrayWindow(nearTray);
        Dispatch();
        var menuWindow = app.trayWindow!;
        var hwnd = new System.Windows.Interop.WindowInteropHelper(menuWindow).Handle;
        bool AtClick() => GetTrayBounds(hwnd, out var actual) &&
            Math.Abs(actual.Right - nearTray.X) <= 1 && Math.Abs(actual.Bottom - (nearTray.Y - 6)) <= 1;
        Expect("tray opens next to the click with the main window hidden", AtClick());
        menuWindow.SizeToContent = SizeToContent.Manual;
        menuWindow.Height = 195;
        Dispatch();
        Expect("tray keeps the click anchor when a shorter menu opens", AtClick());
        menuWindow.Close();
        foreach (var scale in new[] { 1.0, 1.25, 1.5, 2.0 })
        {
            int width = (int)Math.Ceiling(328 * scale);
            int height = (int)Math.Ceiling(347 * scale);
            var anchor = TrayAnchor(new(2302, 1410), new(0, 0, 2560, 1380), width, height);
            var left = TrayAnchor(new(-26, 1410), new(-2560, 0, 2560, 1380), width, height);
            var top = TrayAnchor(new(32, -1420), new(0, -1380, 2560, 1380), width, height);
            Expect($"tray respects 1440p work areas and signed coordinates at {scale:P0}",
                anchor.X + width == 2302 && anchor.Y + height == 1376 &&
                left.X + width == -26 && left.Y + height == 1376 && top.X == 32 && top.Y == -1376);
        }
        app.ClosingViaShortcut();
        Dispatch();
        Expect("closing demo window releases timers and cancels work", !app.IsVisible && app.lifetime.IsCancellationRequested &&
            !app.toastTimer.IsEnabled && !app.pulse.IsEnabled);
        return passed;
    }
}
