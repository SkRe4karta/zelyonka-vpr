using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media.Animation;
using System.Windows.Shapes;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    internal static readonly Dictionary<string, string> Regions = new()
    {
        [""] = "По названию",
        ["FI"] = "Финляндия",
        ["NL"] = "Нидерланды",
        ["DE"] = "Германия",
        ["SE"] = "Швеция",
        ["PL"] = "Польша",
        ["FR"] = "Франция",
        ["RU"] = "Россия",
        ["EE"] = "Эстония",
        ["US"] = "США",
        ["JP"] = "Япония",
        ["GB"] = "Великобритания",
        ["IT"] = "Италия",
        ["LV"] = "Латвия",
        ["LT"] = "Литва",
        ["CA"] = "Канада",
        ["CH"] = "Швейцария",
        ["TR"] = "Турция",
        ["KZ"] = "Казахстан",
        ["ES"] = "Испания",
        ["AT"] = "Австрия",
        ["UA"] = "Украина",
        ["CZ"] = "Чехия"
    };
    private static string Region(Profile p)
    {
        if (p.Region.Length == 2 && Regions.ContainsKey(p.Region))
            return p.Region;
        var symbols = p.Title.EnumerateRunes().Take(2).Select(v => v.Value - 0x1F1E6).ToArray();
        if (symbols.Length == 2 && symbols.All(x => x is >= 0 and < 26))
        {
            string key = string.Concat(symbols.Select(i => (char)('A' + i)));
            if (Regions.ContainsKey(key))
                return key;
        }
        return "";
    }
    private string Friendly(Profile p)
    {
        var title = p.Title;
        if (Pref.MaskHosts && p.Host.Length > 0 && title.Contains(p.Host, StringComparison.OrdinalIgnoreCase))
            title = title.Replace(p.Host, "••••", StringComparison.OrdinalIgnoreCase);
        if (title.Length > 4 && char.IsHighSurrogate(title[0]) && char.IsHighSurrogate(title[2]) && Region(p) != "")
            title = title[4..].Trim();
        return title.Length == 0 ? p.TypeLabel : title;
    }
    private string Summary(Profile p)
    {
        List<string> parts = [];
        if (!string.IsNullOrWhiteSpace(p.City))
            parts.Add(p.City);
        if (p.Engine == Engine.OlcRtc)
        {
            var server = Data.Servers.FirstOrDefault(x => x.Id == p.ServerId);
            if (server != null)
                parts.Add(server.Name);
            else if (p.TypeLabel == Friendly(p))
                parts.Add("olcRTC");
            else
                parts.Add(p.TypeLabel);
        }
        else
            parts.Add(p.TypeLabel);
        if (p.NodeTcpOnly)
            parts.Add("Только TCP");
        if (Region(p) is { Length: > 0 } key)
            parts.Add(Regions[key]);
        if (p.Engine is Engine.WireGuard or Engine.AmneziaWG && p.Port > 0 && p.Host.Length != 0)
        {
            bool ours = Data.Servers.Any(s => (p.ServerId == null || p.ServerId == s.Id) &&
                (string.Equals(s.Address, p.Host, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(s.Endpoint, p.Host, StringComparison.OrdinalIgnoreCase)));
            if (ours) parts.Add(Pref.MaskHosts ? $"UDP {p.Port}" : Validate.Endpoint(p.Host, p.Port));
            else if (!Pref.MaskHosts) parts.Add(p.Host);
        }
        else if (!Pref.MaskHosts && p.Host != "")
            parts.Add(p.Engine == Engine.Xray ? Validate.Endpoint(p.Host, p.Port) : p.Host);
        if (parts.Count < 2)
            parts.Add(p.Access switch
            {
                AccessMode.Adapter => "Адаптер",
                AccessMode.SystemProxy => "Прокси Windows",
                _ => "Локальный прокси"
            });
        return string.Join("  ·  ", parts);
    }
    private static FrameworkElement Mark(Profile p, double w = 30)
    {
        string code = Region(p);
        if (code == "")
        {
            string icon = p.Engine == Engine.AmneziaWG ? "awg" : TabIcons[p.Tab];
            return Card(Icon(icon, w * .64, "Accent"), "Tint", 8, 0).Size(w + 3, w + 3);
        }
        var c = new Canvas { Width = 36, Height = 24, Clip = new RectangleGeometry(new Rect(0, 0, 36, 24), 4, 4) };
        void Stripe(string color, double x, double y, double width, double height)
        {
            var rect = new Rectangle { Width = width, Height = height, Fill = Paint("#" + color) };
            Canvas.SetLeft(rect, x);
            Canvas.SetTop(rect, y);
            c.Children.Add(rect);
        }
        void Bands(bool vertical, params string[] colors)
        {
            int n = colors.Length;
            for (int i = 0; i < n; i++)
                Stripe(colors[i], vertical ? i * 36d / n : 0, vertical ? 0 : i * 24d / n, vertical ? 36d / n : 36, vertical ? 24 : 24d / n);
        }
        switch (code)
        {
            case "FI" or "SE":
                bool fi = code == "FI";
                string cross = fi ? "15519D" : "FDD152";
                Bands(false, fi ? "FFFFFF" : "0960A2");
                Stripe(cross, 10, 0, 5, 24);
                Stripe(cross, 0, 9.5, 36, 5);
                break;
            case "DE":
                Bands(false, "211F1C", "DA3042", "FFCB37");
                break;
            case "NL":
                Bands(false, "BE2645", "FFFFFF", "2D5597");
                break;
            case "RU":
                Bands(false, "FFFFFF", "2255AA", "D93241");
                break;
            case "PL":
                Bands(false, "FFFFFF", "DD2144");
                break;
            case "FR":
                Bands(true, "244B92", "FFFFFF", "E43943");
                break;
            case "IT":
                Bands(true, "159366", "FFFFFF", "D23640");
                break;
            case "LT":
                Bands(false, "F9C341", "007F57", "C52D40");
                break;
            case "LV":
                Bands(false, "9B2638", "9B2638", "FFFFFF", "9B2638", "9B2638");
                break;
            case "EE":
                Bands(false, "369ADA", "1B1E22", "FFFFFF");
                break;
            case "UA":
                Bands(false, "0873BE", "FDD052");
                break;
            case "AT":
                Bands(false, "D53145", "FFFFFF", "D53145");
                break;
            case "JP":
                Bands(false, "FFFFFF");
                var disk = new Ellipse { Width = 14, Height = 14, Fill = Paint("#C71942") };
                Canvas.SetLeft(disk, 11);
                Canvas.SetTop(disk, 5);
                c.Children.Add(disk);
                break;
            case "CH":
                Bands(false, "DD253F");
                Stripe("FFFFFF", 16, 4, 4, 16);
                Stripe("FFFFFF", 10, 10, 16, 4);
                break;
            case "US":
                Bands(false, Enumerable.Range(0, 13).Select(i => i % 2 == 0 ? "BF3344" : "FFFFFF").ToArray());
                Stripe("304A84", 0, 0, 15, 13);
                for (int i = 0; i < 4; i++)
                    for (int j = 0; j < 3; j++)
                        Stripe("FFFFFF", 2 + i * 3, 2 + j * 4, 1.3, 1.3);
                break;
            default:
                return Card(Txt(code, 11, "Accent", true).Centered(), "Tint", 5, 0).Size(w, 23);
        }
        return Card(new Viewbox { Child = c, Width = w, Height = w * 2 / 3 }, "Surface", 5, 0, "Line").Centered();
    }

    private FrameworkElement Dashboard(int index)
    {
        if (Data.Profiles.Count == 0 && Data.Subscriptions.Count == 0 && !session.Busy)
            return FirstConnection(index);
        Profile? current = CurrentProfile(index);
        var hero = Hero(index, current, session.Status);
        var add = ActionButton(AddNames[index], () => AddProfile(index), "plus", "soft");
        if (Wide)
        {
            var summary = current == null ? V(Txt("Профиль не выбран", 16, "Ink", true).Centered(), Gap(5),
                Txt("Добавьте первый сервер справа", 12.5, "Muted").Centered()) :
                V(H(Mark(current, 25), Gap(10), Txt(Friendly(current), 16, "Ink", true).Limit(275)).Centered(), Gap(6),
                    Txt(Summary(current), 12.5, "Muted").Limit(344).Centered());
            var selected = Btn(summary, current == null ? () => AddProfile(index) : () => EditProfile(current), "bare");
            selected.Height = 79;
            selected.Margin = new Thickness(9, 1, 9, 16);
            var left = Frame(hero, bottom: selected);
            var right = Frame(ProfileList(index), bottom: add.MarginOf(22, 10, 22, 20));
            return Columns(left, new Border { BorderBrush = Ink("Line"), BorderThickness = new Thickness(1, 0, 0, 0), Child = right });
        }
        var profile = current == null ? Row(index < 2 ? "Открыть файл" : "Яндекс Телемост", index switch
        {
            0 => "JSON, YAML, TXT или список в Base64",
            1 => "Конфигурация .conf или архив ZIP",
            _ => "Вставить ссылку или создать встречу"
        },
            () => { if (index < 2) ImportFile(index); else Keep(() => MeetingForm(null, false, telemost: true)); }, index < 2 ? "file" : "rtc", "line") : ProfileButton(current, false, () => Push(() => ProfilePicker(index)));
        profile.MinHeight = 72;
        var feed = index == 0 && current?.SubscriptionId is Guid sid ? Data.Subscriptions.FirstOrDefault(x => x.Id == sid) : null;
        var actions = V(feed == null ? null : Between(Txt(ProviderName(feed), 13, "Muted", true),
            SubscriptionTools(feed), Icon("link", 16, "Accent").MarginOf(4, 0, 9, 0)).MarginOf(0, 0, 0, 6),
            profile, Gap(10), add).MarginOf(20, 5, 20, 15);
        return Frame(hero, bottom: actions);
    }
    private FrameworkElement Hero(int index, Profile? current, SessionStatus state)
    {
        bool here = state.Busy && state.ProfileId == current?.Id;
        bool ready = here && state.Stage == ConnectionStage.Running;
        bool failed = here && state.Stage == ConnectionStage.Repair;
        bool busy = here && !ready && !failed;
        string status = here ? state.Caption : state.Busy ? "Активен другой профиль" : "Отключено";
        string color = ready ? "Accent" : failed ? "Warn" : "Muted";
        var dot = new Ellipse { Width = 7, Height = 7, Fill = Ink(ready ? "Toggle" : failed ? "Warn" : "Disabled") };
        var top = H(Card(dot, ready ? "Tint" : "Clear", 8, 4), Gap(3), Txt(status, 13.2, color, true).Limit(284)).Centered();
        var button = Btn(Icon(busy ? "refresh" : "power", Wide ? 50 : 46, ready ? "Over" : "Accent"),
            () => { if (state.Busy && !here) JumpToActive(); else Power(index, current); }, "ghost",
            here ? "Остановить подключение" : state.Busy ? "К активному профилю" : current == null ? "Добавить профиль" : demo ? "Проверить без подключения" : "Подключить профиль");
        button.Padding = new Thickness(0);
        button.VerticalAlignment = VerticalAlignment.Center;
        button.HorizontalAlignment = HorizontalAlignment.Center;
        button.MinHeight = 0;
        var outer = new Grid();
        double diameter = Wide ? 158 : 146;
        var ring = new Ellipse { Fill = Ink("Tint"), Stroke = Ink(ready ? "Solid" : "Ring"), StrokeThickness = 1, Opacity = .84 };
        var orb = new Ellipse
        {
            Fill = ready ? Ink("Solid") : new LinearGradientBrush(Ink("Surface").Color, Ink("Raised").Color, 65),
            Stroke = Ink(ready ? "Solid" : "Ring"),
            StrokeThickness = 1,
            Margin = new Thickness(9)
        };
        var glyph = (UIElement)button.Content;
        button.Content = null;
        outer.Size(diameter, diameter).AddViews(ring, orb, glyph);
        button.Content = outer;
        button.Template = RoundButtonTemplate();
        outer.RenderTransformOrigin = new Point(.5, .5);
        var zoom = new ScaleTransform(1, 1);
        outer.RenderTransform = zoom;
        void Scale(double to)
        {
            if (!SystemParameters.ClientAreaAnimation)
                return;
            var anim = new DoubleAnimation(to, TimeSpan.FromMilliseconds(135)) { EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut } };
            zoom.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
            zoom.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
        }
        button.MouseEnter += (_, _) => Scale(1.045);
        button.MouseLeave += (_, _) => Scale(1);
        button.PreviewMouseLeftButtonDown += (_, _) => Scale(.96);
        button.PreviewMouseLeftButtonUp += (_, _) => Scale(1.045);
        var action = here ? busy ? "Отменить" : "Отключить" : state.Busy ? "К активному профилю" : current == null ? "Настроить" : demo ? "Проверить настройки" : "Подключить";
        var label = Txt(action, 20, "Ink", true).Centered();
        var group = V(top, Gap(Wide ? 20 : 15), button, Gap(16), label);
        counters = null;
        if (ready)
        {
            counters = Txt("00:00:00", 12, "Muted").Centered();
            group.AddViews(Gap(6), counters);
        }
        if (ready && session.RunningRequest?.PendingChanges(Data) == true)
            group.AddViews(Gap(6), Txt("Изменения после переподключения", 12, "Warn").Centered());
        if ((!state.Busy || ready && index != 2) && current != null)
        {
            var guard = Data.Policy(current).OnFailure;
            string hint = current.Access switch
            {
                AccessMode.Adapter => "Адаптер  ·  " + (guard == FailPolicy.Off ? "Без защиты при обрыве" : Protection[(int)guard]),
                AccessMode.SystemProxy => "Прокси Windows  ·  127.0.0.1:" + Pref.LocalPort,
                _ => "Локальный прокси  ·  127.0.0.1:" + Pref.LocalPort
            };
            if (index == 2) group.AddViews(Gap(6), Txt(hint, 12.5, "Muted").Centered());
            else
            {
                var mode = Btn(H(Icon(current.Access == AccessMode.Adapter ? "routes" : "globe", 15, "Accent"),
                    Gap(7), Txt((ready ? "Режим · " : "") + ConnectionLabel(current), 13, "Accent", true), Gap(9), Icon("next", 13, "Accent")),
                    () => Safe(() => PickTunnel(current)), "selected", "Режим подключения");
                mode.Padding = new Thickness(12, 6, 12, 6);
                group.AddViews(Gap(12), mode.Centered());
                if (!ready) group.AddViews(Gap(6),
                    Txt(current.Access == AccessMode.Adapter ? guard == FailPolicy.Off ? "Без защиты при обрыве" :
                        Protection[(int)guard] : "127.0.0.1:" + Pref.LocalPort, 12, "Muted").Centered());
            }
        }
        if (current != null)
            group.AddViews(Gap(10), ProbeActions(index, compactHome: !Wide).Centered());
        group.Centered();
        var g = new Grid { ClipToBounds = true };
        g.AddViews(new WaveField(ready), new Viewbox
        {
            Stretch = Stretch.Uniform,
            StretchDirection = StretchDirection.DownOnly,
            Child = group,
            Margin = new Thickness(15, 9, 15, 9)
        });
        return g;
    }
    private static ControlTemplate RoundButtonTemplate()
    {
        var t = new ControlTemplate(typeof(Button));
        var border = new FrameworkElementFactory(typeof(Border));
        border.SetValue(Border.BackgroundProperty, Brushes.Transparent);
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(100));
        var content = new FrameworkElementFactory(typeof(ContentPresenter));
        border.AppendChild(content);
        t.VisualTree = border;
        return t;
    }
    private FrameworkElement ProfilePicker(int index)
    {
        var title = Between(Txt("Выбор профиля", 19, "Ink", true), Gap(4), IconButton("back", "Назад", Back, "Ink").MarginOf(0, 0, 8, 0));
        return Frame(ProfileList(index, true), title.MarginOf(17, 12, 17, 0),
            ActionButton(AddNames[index], () => AddProfile(index), "plus", "soft").MarginOf(18, 9, 18, 14));
    }
    private static string ProviderName(Subscription feed) =>
        Uri.TryCreate(feed.Name, UriKind.Absolute, out var address) ? address.IdnHost : feed.Name;

    private FrameworkElement SubscriptionTools(Subscription feed)
    {
        var refresh = IconButton("refresh", "Обновить подписку", () => Safe(() => Fetch(feed)), "Accent", 17);
        var copy = IconButton("copy", "Скопировать ссылку HTTPS", () => Safe(() => CopySubscription(feed.Url)), "Muted", 16);
        var edit = IconButton("edit", "Изменить подписку", () => Push(() => EditSource(feed.Id)), "Muted", 16);
        return H(refresh, copy, edit);
    }

    private readonly string[] profileSearch = ["", "", ""];
    private readonly bool[] favoritesOnly = new bool[3];
    private Guid? filterSource;
    private Guid? sourceAnchor;
    private Engine? wireFilter;
    private Guid? wireAnchor;

    private List<Profile> ProfilesOnTab(int index) =>
        Data.Profiles.Where(p => p.Tab == index && !p.Archived && VisibleProfile(p))
            .OrderByDescending(p => index == 1 && p.Managed)
            .ThenByDescending(p => Pref.ShowFavoritesFirst && p.Favorite).ToList();

    // Both the list and the batch commands use this filter BEFORE paging.
    // On the compact home screen it is the displayed profile's source that is visible.
    private List<Profile> FilteredProfiles(int index, List<Profile> all, bool compactHome = false)
    {
        var current = CurrentProfile(index);
        Guid source = compactHome || sourceAnchor != current?.Id ? current?.SubscriptionId ?? Guid.Empty :
            filterSource ?? current?.SubscriptionId ?? Guid.Empty;
        var wire = compactHome || wireAnchor != current?.Id ? current?.Engine : wireFilter ?? current?.Engine;
        bool useSearch = index == 2 && all.Count >= 5;
        var query = useSearch ? profileSearch[index] : "";
        return all.Where(p => (index != 0 || (p.SubscriptionId ?? Guid.Empty) == source) &&
            (index != 1 || p.Engine == wire) && (!useSearch || !favoritesOnly[index] || p.Favorite) &&
            (query.Length == 0 || Friendly(p).Contains(query, StringComparison.OrdinalIgnoreCase) ||
            Summary(p).Contains(query, StringComparison.OrdinalIgnoreCase))).ToList();
    }

    private FrameworkElement ProfileList(int index, bool compact = false)
    {
        var all = ProfilesOnTab(index);
        var current = CurrentProfile(index);
        var active = current?.Id;
        string title = index switch
        {
            0 => "Серверы Xray", 1 => "Туннели", _ => "Профили olcRTC"
        };
        var count = new Border();
        var heading = Between(Txt(title, 18, "Ink", true), H(count,
            IconButton("settings", "Настройки протокола", () => OpenSettings(index switch { 0 => 1, 1 => 3, _ => 0 })).MarginOf(7, 0, 0, 0)));
        var top = V(compact ? null : heading);
        var list = V();
        var viewport = Scroll(list.MarginOf(19, 1, 15, 6));
        var pager = new Border();
        int page = 0;
        const int pageSize = 36;
        if (index == 0)
        {
            // Browsing another provider must not silently change the live selection.
            if (sourceAnchor != active || filterSource == null || filterSource != Guid.Empty &&
                !Data.Subscriptions.Any(s => s.Id == filterSource))
            {
                filterSource = current?.SubscriptionId ?? Guid.Empty;
                sourceAnchor = active;
            }
            var selector = new Border();
            void Sources()
            {
                var feeds = Data.Subscriptions.OrderByDescending(s => s.Favorite).ToArray();
                var totals = all.GroupBy(p => p.SubscriptionId ?? Guid.Empty).ToDictionary(g => g.Key, g => g.Count());
                var row = H();
                var sources = new ScrollViewer
                {
                    Content = row, Focusable = false, CanContentScroll = false,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden,
                    VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    PanningMode = PanningMode.HorizontalOnly, VerticalAlignment = VerticalAlignment.Center
                };
                System.Windows.Automation.AutomationProperties.SetName(sources, "Источники Xray");
                sources.PreviewMouseWheel += (_, e) =>
                {
                    if (sources.ScrollableWidth <= 0) return;
                    sources.ScrollToHorizontalOffset(sources.HorizontalOffset - e.Delta * .88);
                    e.Handled = true;
                };
                void AddSource(Subscription? source)
                {
                    var id = source?.Id ?? Guid.Empty;
                    var name = source == null ? "Конфигурации" : ProviderName(source);
                    bool chosen = filterSource == id;
                    var label = Txt(name, 12.6, chosen ? "Accent" : "Ink", chosen).Limit(Wide ? 145 : 119);
                    var chip = Btn(H(source?.Favorite == true ? Icon("starOn", 13, "Accent").MarginOf(0, 0, 5, 0) : null,
                        label, Gap(7), Txt(totals.GetValueOrDefault(id).ToString(), 11.5, chosen ? "Accent" : "Muted")), () =>
                    {
                        if (filterSource == id) return;
                        filterSource = id;
                        page = 0;
                        Sources();
                        Filter("");
                    }, chosen ? "selected" : "soft", name);
                    chip.BorderBrush = Ink(chosen ? "Accent" : "Line");
                    chip.Padding = new Thickness(10, 5, 10, 5);
                    chip.MinHeight = 34;
                    System.Windows.Automation.AutomationProperties.SetName(chip, "Источник · " + name);
                    chip.GotKeyboardFocus += (_, _) => chip.BringIntoView();
                    if (chosen) chip.Loaded += (_, _) => chip.BringIntoView();
                    row.AddViews(chip.MarginOf(0, 0, 6, 0));
                }
                foreach (var feed in feeds) AddSource(feed);
                AddSource(null);
                var selected = feeds.FirstOrDefault(s => s.Id == filterSource);
                if (selected == null) { selector.Child = sources; return; }
                var star = IconButton(selected.Favorite ? "starOn" : "star",
                    selected.Favorite ? "Открепить подписку" : "Закрепить подписку", () => Safe(() =>
                    {
                        Commit(s => s.Subscriptions.Single(x => x.Id == selected.Id).Favorite = !selected.Favorite);
                        RenderBody();
                    }), selected.Favorite ? "Accent" : "Muted", 18);
                selector.Child = Between(sources, H(star.MarginOf(4, 0, 0, 0), SubscriptionTools(selected)));
            }
            Sources();
            top.AddViews(selector.MarginOf(0, 10, 0, 0));
        }
        else if (index == 1)
        {
            if (wireAnchor != active || wireFilter == null)
            {
                wireAnchor = active;
                wireFilter = current?.Engine ?? Engine.WireGuard;
            }
            var mode = new Border();
            void Rebuild() => mode.Child = Segments(["WireGuard", "AmneziaWG 3.1"],
                wireFilter == Engine.WireGuard ? 0 : 1, i =>
                {
                    wireFilter = i == 0 ? Engine.WireGuard : Engine.AmneziaWG;
                    page = 0;
                    Rebuild();
                    Filter("");
                });
            Rebuild();
            top.AddViews(mode.MarginOf(0, 10, 0, 0));
        }
        else if (all.Count >= 5)
        {
            var search = Search("Поиск по профилям", v => { page = 0; Filter(v); }, profileSearch[index]);
            var filterIcon = new Border();
            void DrawFavorites()
            {
                bool only = favoritesOnly[index];
                filterIcon.Child = IconButton(only ? "starOn" : "star", only ? "Показать все профили" : "Только избранные", () =>
                {
                    favoritesOnly[index] = !only;
                    page = 0;
                    DrawFavorites();
                    Filter(profileSearch[index]);
                }, only ? "Accent" : "Muted", 18);
            }
            DrawFavorites();
            top.AddViews(Between(search, filterIcon.MarginOf(6, 0, 0, 0)).MarginOf(0, 9, 0, 0));
        }
        else { profileSearch[index] = ""; favoritesOnly[index] = false; }
        if (compact && all.Count > 0) top.AddViews(ProbeActions(index).MarginOf(0, 6, 0, 0));
        top.AddViews(pager);
        void Filter(string query, bool scrollToSelected = false)
        {
            profileSearch[index] = query;
            list.Children.Clear();
            pager.Child = null;
            viewport.ScrollToTop();
            var matches = FilteredProfiles(index, all);
            count.Child = Badge(matches.Count.ToString(), "Muted", "Soft");
            if (matches.Count == 0)
            {
                string head = index switch
                {
                    0 when filterSource == Guid.Empty => "Нет отдельных конфигураций",
                    0 => "В этой подписке нет серверов",
                    1 => "Нет туннелей " + AccessName(wireFilter!.Value),
                    _ => all.Count == 0 ? "Нет встреч" : "По этому запросу профилей нет."
                };
                var sub = Detail(index switch
                {
                    0 when filterSource == Guid.Empty => "Добавьте ссылку узла или откройте файл JSON, YAML или TXT.",
                    0 => "Проверьте подписку или выберите другой источник.",
                    1 => "Откройте файл .conf или установите туннель на VPS.",
                    _ => "Добавьте встречу Яндекс Телемоста и подключите свой сервер olcRTC."
                });
                sub.TextAlignment = TextAlignment.Center;
                sub.MaxWidth = 280;
                var prompt = V(Card(Icon(TabIcons[index], 26, "Accent"), "Tint", 16, 13).Centered(), Gap(11),
                    Txt(head, 16, "Ink", true, true).Centered(), Gap(6), sub.Centered()).MarginOf(8, 24);
                if (index == 0 && filterSource != Guid.Empty)
                    prompt.AddViews(Gap(12), ActionButton("Открыть подписку", () => Push(() => EditSource(filterSource!.Value)), "link", "text").Centered());
                else if (index < 2)
                    prompt.AddViews(Gap(12), ActionButton("Открыть файл", () => ImportFile(index), "file", "text").Centered());
                if (index == 1)
                    prompt.AddViews(Gap(8), ActionButton("Установить на VPS", () => NewWire(wireFilter!.Value), "node", "soft").Centered());
                list.AddViews(prompt);
                return;
            }
            if (scrollToSelected)
                page = Math.Max(0, matches.FindIndex(p => p.Id == active)) / pageSize;
            int lastPage = (matches.Count - 1) / pageSize;
            page = Math.Clamp(page, 0, lastPage);
            if (lastPage > 0)
            {
                void Move(int to) { page = to; Filter(query); }
                var previous = IconButton("back", "Предыдущая страница", () => Move(page - 1));
                var next = IconButton("next", "Следующая страница", () => Move(page + 1));
                previous.IsEnabled = page > 0;
                next.IsEnabled = page < lastPage;
                var jump = Select(page, Enumerable.Range(0, lastPage + 1).Select(i =>
                    $"{i * pageSize + 1}–{Math.Min(matches.Count, (i + 1) * pageSize)} из {matches.Count}").ToArray());
                System.Windows.Automation.AutomationProperties.SetName(jump, "Страница профилей");
                jump.SelectionChanged += (_, _) => { if (jump.SelectedIndex >= 0) Move(jump.SelectedIndex); };
                pager.Child = Between(jump, next, previous).MarginOf(0, 6, 0, 0);
            }
            foreach (var p in matches.Skip(page * pageSize).Take(pageSize))
            {
                bool selected = active == p.Id;
                var select = ProfileButton(p, selected, () =>
                {
                    Data.Selected[index] = p.Id;
                    Save();
                    if (compact) Back();
                    else RenderBody();
                });
                select.MouseDoubleClick += (_, e) => { e.Handled = true; EditProfile(p); };
                var edit = IconButton("edit", "Изменить профиль", () => EditProfile(p), "Muted", 16).MarginOf(2, 0, 0, 0);
                list.AddViews(Between(select, edit).MarginOf(0, 0, 0, 4));
            }
        }
        Filter(profileSearch[index], true);
        return Frame(viewport, top.MarginOf(22, compact ? 9 : 20, 19, 12));
    }
    private Button ProfileButton(Profile p, bool chosen, Action click)
    {
        var end = H(ProbeResults(p),
            p.Tab == 1 && p.Managed ? Badge("VPS").Tip("Создано в приложении").MarginOf(5) : null,
            p.Favorite ? Icon("starOn", 15, "Accent").MarginOf(4) : null, Icon(chosen ? "check" : "next", 17, chosen ? "Accent" : "Hint"));
        var content = Between(V(Txt(Friendly(p), 14.5, "Ink", true), Gap(3), Txt(Summary(p), 12, "Muted")), end,
            Mark(p, Wide ? 30 : 34).MarginOf(0, 0, 12, 0));
        var b = Btn(content, click, chosen ? "selected" : Wide ? "bare" : "line");
        b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        b.Padding = new Thickness(12, 8, 12, 8);
        if (chosen)
            b.BorderBrush = Ink("Ring");
        b.MinHeight = 56;
        System.Windows.Automation.AutomationProperties.SetName(b, Friendly(p));
        return b;
    }
    private static Grid Search(string hint, Action<string> onText, string initial = "")
    {
        var box = Box(initial);
        box.Padding = new Thickness(34, 8, 31, 8);
        System.Windows.Automation.AutomationProperties.SetName(box, hint);
        var icon = Icon("search", 16, "Muted");
        icon.HorizontalAlignment = HorizontalAlignment.Left;
        icon.Margin = new Thickness(11, 0, 0, 0);
        var placeholder = Txt(hint, 13, "Muted");
        placeholder.IsHitTestVisible = false;
        placeholder.Margin = new Thickness(35, 0, 0, 0);
        var clear = IconButton("cross", "Очистить поиск", () => { box.Clear(); box.Focus(); }, "Muted", 13);
        clear.HorizontalAlignment = HorizontalAlignment.Right;
        clear.Margin = new Thickness(0, 0, 2, 0);
        void Sync()
        {
            placeholder.ShowIf(box.Text.Length == 0);
            clear.ShowIf(box.Text.Length != 0);
        }
        Sync();
        box.TextChanged += (_, _) => { Sync(); onText(box.Text.Trim()); };
        return new Grid().AddViews(box, icon, placeholder, clear);
    }
    private void JumpToActive()
    {
        if (Data.Profiles.FirstOrDefault(p => p.Id == session.ProfileId && !p.Archived) is { } p)
        {
            Data.Selected[p.Tab] = p.Id;
            Go(p.Tab);
        }
        else if (session.Busy)
            Confirm("Завершить подключение?", "Активный профиль недоступен в списке.", "Отключить", Disconnect);
    }
}

internal static class Dimensions
{
    internal static T Size<T>(this T element, double w, double h) where T : FrameworkElement
    {
        element.Width = w;
        element.Height = h;
        return element;
    }
    internal static T Limit<T>(this T element, double maxWidth) where T : FrameworkElement
    {
        element.MaxWidth = maxWidth;
        return element;
    }
}

internal sealed class WaveField(bool ready) : FrameworkElement
{
    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w < 1 || h < 1)
            return;
        var green = Ink("Solid").Color;
        Color Tone(byte a) => Color.FromArgb(a, green.R, green.G, green.B);
        var wash = new RadialGradientBrush(Tone((byte)(Dark ? ready ? 49 : 25 : ready ? 38 : 29)), Tone(0))
        {
            Center = new Point(.5, .51),
            GradientOrigin = new Point(.5, .5),
            RadiusX = .63,
            RadiusY = .55
        };
        dc.DrawRectangle(wash, null, new Rect(0, 0, w, h));
        var gradient = new LinearGradientBrush { StartPoint = new Point(0, 0), EndPoint = new Point(1, 0) };
        gradient.GradientStops.Add(new(Tone((byte)(Dark ? 71 : 46)), 0));
        gradient.GradientStops.Add(new(Tone((byte)(Dark ? 23 : 19)), .5));
        gradient.GradientStops.Add(new(Tone((byte)(Dark ? 60 : 43)), 1));
        var pen = new Pen(gradient, .76);
        pen.Freeze();
        for (int i = 0; i < 31; i++)
        {
            double t = i / 30.0;
            Point P(double x, double y) => new(x * w, y * h);
            var line = new StreamGeometry();
            using (var g = line.Open())
            {
                g.BeginFigure(P(-.02, .08 + .65 * t), false, false);
                g.BezierTo(P(.14, .08 + .72 * t), P(.17, .70 + .28 * t), P(.46, .685 + .42 * t), true, true);
                g.BezierTo(P(.70, .685 + .42 * t), P(.78, .22 + .66 * t), P(1.03, .15 + .81 * t), true, true);
            }
            line.Freeze();
            dc.DrawGeometry(null, pen, line);
        }
    }
}
