using System.Windows.Automation;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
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
    private static string FlagCode(string text)
    {
        int first = -1;
        foreach (var rune in text.EnumerateRunes())
        {
            int value = rune.Value - 0x1F1E6;
            if (value is < 0 or >= 26) first = -1;
            else if (first < 0) first = value;
            else return string.Concat((char)('A' + first), (char)('A' + value));
        }
        return "";
    }

    private static string Region(Profile p)
    {
        if (p.Region.Length == 2 && p.Region.All(char.IsAsciiLetter)) return p.Region.ToUpperInvariant();
        if (FlagCode(p.Title) is { Length: 2 } flag) return flag;
        if (p.Title != p.Name && FlagCode(p.Name) is { Length: 2 } original) return original;
        // Exact labels only: avoid inferring a location from part of a host or a protocol name.
        foreach (var label in new[] { p.City, p.Title, p.Name })
        {
            if (string.IsNullOrWhiteSpace(label)) continue;
            var value = label.Trim();
            if (value.Length == 2 && Regions.ContainsKey(value)) return value;
            foreach (var (code, country) in Regions)
                if (code != "" && value.Equals(country, StringComparison.OrdinalIgnoreCase)) return code;
            string city = value.ToLowerInvariant() switch
            {
                "helsinki" or "хельсинки" or "finland" => "FI",
                "frankfurt" or "франкфурт" or "germany" or "berlin" or "берлин" => "DE",
                "amsterdam" or "амстердам" or "netherlands" => "NL",
                "stockholm" or "стокгольм" or "sweden" => "SE",
                "warsaw" or "варшава" or "poland" => "PL",
                "paris" or "париж" or "france" => "FR",
                "london" or "лондон" or "united kingdom" => "GB",
                "tokyo" or "токио" or "japan" => "JP",
                "moscow" or "москва" or "russia" => "RU",
                _ => ""
            };
            if (city != "") return city;
        }
        return "";
    }
    private string Friendly(Profile p)
    {
        var title = p.Title;
        if (title.Contains("://", StringComparison.Ordinal)) return p.TypeLabel;
        if (Pref.MaskHosts && p.Host.Length > 0 && title.Contains(p.Host, StringComparison.OrdinalIgnoreCase))
            title = title.Replace(p.Host, "••••", StringComparison.OrdinalIgnoreCase);
        if (title.Length > 4 && FlagCode(title[..4]) != "")
            title = title[4..].Trim();
        return title.Length == 0 ? p.TypeLabel : title;
    }
    private string Summary(Profile p)
    {
        List<string> parts = [];
        if (!string.IsNullOrWhiteSpace(p.City) && !p.City.Contains("://", StringComparison.Ordinal))
            parts.Add(p.City);
        if (p.Engine == Engine.OlcRtc)
        {
            var server = Data.Servers.FirstOrDefault(x => x.Id == p.ServerId);
            if (server != null && !server.Name.Contains("://", StringComparison.Ordinal))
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
            parts.Add(Regions.GetValueOrDefault(key, key));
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
        if (!Data.Profiles.Any(VisibleProfile) && Data.Subscriptions.Count == 0 && !session.Busy)
            return FirstConnection(index);
        Profile? current = CurrentProfile(index);
        var hero = ConnectionDisplay(index, current, session.Status);
        if (Pref.TableLayout)
            return Frame(ProfileList(index), hero);
        if (Wide)
        {
            var right = new Border { BorderBrush = Ink("Line"), BorderThickness = new Thickness(1, 0, 0, 0), Child = ProfileList(index) };
            var panels = Columns(hero, right);
            panels.ColumnDefinitions[0].Width = new GridLength(42, GridUnitType.Star);
            panels.ColumnDefinitions[0].MinWidth = 315;
            panels.ColumnDefinitions[1].Width = new GridLength(58, GridUnitType.Star);
            return panels;
        }
        var add = ActionButton(AddNames[index], () => AddProfile(index), "plus", "soft");
        var profile = current == null ? Row(index < 2 ? "Открыть файл" : "Яндекс Телемост", index switch
        {
            0 => "JSON, YAML, TXT или список в Base64",
            1 => "Конфигурация .conf или архив ZIP",
            _ => "Вставить ссылку или создать встречу"
        },
            () => { if (index < 2) ImportFile(index); else Keep(() => MeetingForm(null, false, telemost: true)); }, index < 2 ? "file" : "rtc", "line") : ProfileButton(current, false, () => Push(() => ProfilePicker(index)));
        profile.MinHeight = 62;
        var feed = index == 0 && current?.SubscriptionId is Guid sid ? Data.Subscriptions.FirstOrDefault(x => x.Id == sid) : null;
        var source = feed?.DisplayName is not { } site ? null : Between(Txt(site, 13, "Muted", true).Tip(site),
            SubscriptionTools(feed), Icon("link", 16, "Accent").MarginOf(4, 0, 9, 0)).MarginOf(0, 0, 0, 4);
        FrameworkElement tools = current == null ? add : Between(ProbeActions(index, compactHome: true),
            IconButton("plus", AddNames[index], () => AddProfile(index), "Accent", 19));
        var actions = V(Line(), V(source, profile, Gap(6), tools).MarginOf(16, 8, 16, 10));
        return Frame(hero, bottom: actions);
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
        return ProfileList(index, true);
    }
    private static string ProviderName(Subscription? feed) => feed?.DisplayName ?? "Конфигурации";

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

    // At most four priorities. Preserve feed order within each one without
    // sorting thousands of otherwise equivalent rows for the list and tray.
    private static List<Profile> OrderedProfiles(IEnumerable<Profile> profiles, bool managedFirst, bool favoritesFirst)
    {
        List<Profile>?[] groups = new List<Profile>?[4];
        foreach (var profile in profiles)
        {
            int priority = (managedFirst && profile.Managed ? 2 : 0) + (favoritesFirst && profile.Favorite ? 1 : 0);
            (groups[priority] ??= []).Add(profile);
        }
        List<Profile>? ordered = null;
        for (int i = groups.Length - 1; i >= 0; i--)
        {
            if (groups[i] is not { } group) continue;
            if (ordered == null) ordered = group;
            else ordered.AddRange(group);
        }
        return ordered ?? [];
    }

    private List<Profile> ProfilesOnTab(int index) =>
        OrderedProfiles(Data.Profiles.Where(p => p.Tab == index && !p.Archived && VisibleProfile(p)),
            index == 1, Pref.ShowFavoritesFirst);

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
        bool table = Pref.TableLayout && Wide;
        var all = ProfilesOnTab(index);
        var current = CurrentProfile(index);
        var active = current?.Id;
        string title = index switch
        {
            0 => "Серверы Xray", 1 => "Туннели", _ => "Профили olcRTC"
        };
        var count = new Border();
        var add = ActionButton("Добавить", () => AddProfile(index), "plus");
        add.MinHeight = 35;
        add.Tip(AddNames[index]);
        var heading = Between(Heading(title, Wide ? 20 : 18), H(count,
            IconButton("settings", "Настройки протокола", () => OpenSettings(ProtocolSection(index, wireFilter))).MarginOf(7, 0, 9, 0), add),
            compact ? IconButton("back", "Назад", Back, "Ink").MarginOf(0, 0, 8, 0) : null);
        var top = V(heading);
        var list = V();
        var scrollingHeader = new Border();
        var viewport = Scroll(V(scrollingHeader, list.MarginOf(19, 1, 15, 6)));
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
            var feeds = Data.Subscriptions.OrderByDescending(s => s.Favorite).ToArray();
            var totals = all.CountBy(p => p.SubscriptionId ?? Guid.Empty).ToDictionary();
            void Sources()
            {
                var row = H();
                var sources = new ScrollViewer
                {
                    Content = row, Focusable = false, CanContentScroll = false,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden,
                    VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    PanningMode = PanningMode.HorizontalOnly, VerticalAlignment = VerticalAlignment.Center
                };
                AutomationProperties.SetName(sources, "Источники Xray");
                KeyboardNavigation.SetDirectionalNavigation(row, KeyboardNavigationMode.Contained);
                sources.PreviewMouseWheel += (_, e) =>
                {
                    if (sources.ScrollableWidth <= 0) return;
                    sources.ScrollToHorizontalOffset(sources.HorizontalOffset - e.Delta * .88);
                    e.Handled = true;
                };
                void AddSource(Subscription? source)
                {
                    var id = source?.Id ?? Guid.Empty;
                    var name = ProviderName(source);
                    bool chosen = filterSource == id;
                    var label = Txt(name, 13, chosen ? "Accent" : "Ink", chosen).Limit(Wide ? 145 : 119);
                    var chip = Btn(H(source?.Favorite == true ? Icon("starOn", 13, "Accent").MarginOf(0, 0, 5, 0) : null,
                        label, Gap(7), Txt(totals.GetValueOrDefault(id).ToString(), 11.5, chosen ? "Accent" : "Muted")), () =>
                    {
                        if (filterSource == id) return;
                        filterSource = id;
                        page = 0;
                        Sources();
                        Filter("");
                    }, chosen ? "selected" : "soft", name);
                    chip.BorderBrush = Ink(chosen ? "Ring" : "Line");
                    chip.Padding = new Thickness(10, 5, 10, 5);
                    chip.MinHeight = 34;
                    AutomationProperties.SetName(chip, "Источник · " + name);
                    AutomationProperties.SetHelpText(chip, $"Профилей · {totals.GetValueOrDefault(id)}");
                    if (chosen) AutomationProperties.SetItemStatus(chip, "Выбрано");
                    chip.GotKeyboardFocus += (_, _) => chip.BringIntoView();
                    if (chosen) chip.Loaded += (_, _) => chip.BringIntoView();
                    row.AddViews(chip.MarginOf(0, 0, 6, 0));
                }
                foreach (var feed in feeds) AddSource(feed);
                AddSource(null);
                var strip = SourceStrip(sources);
                var selected = feeds.FirstOrDefault(s => s.Id == filterSource);
                if (selected == null) { selector.Child = strip; return; }
                var star = IconButton(selected.Favorite ? "starOn" : "star",
                    selected.Favorite ? "Открепить подписку" : "Закрепить подписку", () => Safe(() =>
                    {
                        Commit(s => s.Subscriptions.Single(x => x.Id == selected.Id).Favorite = !selected.Favorite);
                        RenderBody();
                    }), selected.Favorite ? "Accent" : "Muted", 18);
                selector.Child = V(strip, Between(SubscriptionStatus(selected),
                    H(star, SubscriptionTools(selected))).MarginOf(3, 5, 0, 0));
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
        top.AddViews(pager);
        if (table) top.AddViews(TableHeader().MarginOf(0, 10, 0, 0));
        void Filter(string query, bool scrollToSelected = false)
        {
            profileSearch[index] = query;
            ShowPage(FilteredProfiles(index, all), scrollToSelected);
        }
        void ShowPage(List<Profile> matches, bool scrollToSelected = false)
        {
            list.Children.Clear();
            pager.Child = null;
            viewport.ScrollToTop();
            count.Child = Badge(matches.Count.ToString(), "Muted", "Soft");
            count.ShowIf(Wide && index != 0);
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
                    2 when all.Count > 0 => "Измените запрос или сбросьте фильтр избранного.",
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
                if (index == 2 && all.Count > 0)
                    prompt.AddViews(Gap(8), ActionButton("Показать все", () =>
                    {
                        profileSearch[index] = "";
                        favoritesOnly[index] = false;
                        RenderBody();
                    }, "refresh", "soft").Centered());
                list.AddViews(prompt);
                return;
            }
            if (scrollToSelected)
                page = Math.Max(0, matches.FindIndex(p => p.Id == active)) / pageSize;
            int lastPage = (matches.Count - 1) / pageSize;
            page = Math.Clamp(page, 0, lastPage);
            if (lastPage > 0)
            {
                void Move(int to) { page = to; ShowPage(matches); }
                var previous = IconButton("back", "Предыдущая страница", () => Move(page - 1));
                var next = IconButton("next", "Следующая страница", () => Move(page + 1));
                previous.IsEnabled = page > 0;
                next.IsEnabled = page < lastPage;
                var jump = Select(page, Enumerable.Range(0, lastPage + 1).Select(i =>
                    $"{i * pageSize + 1}–{Math.Min(matches.Count, (i + 1) * pageSize)} из {matches.Count}").ToArray());
                AutomationProperties.SetName(jump, "Страница профилей");
                jump.SelectionChanged += (_, _) => { if (jump.SelectedIndex >= 0) Move(jump.SelectedIndex); };
                pager.Child = Between(jump, next, previous).MarginOf(0, 6, 0, 0);
            }
            foreach (var p in matches.Skip(page * pageSize).Take(pageSize))
            {
                bool selected = active == p.Id;
                void Choose()
                {
                    Data.Selected[index] = p.Id;
                    Save();
                    if (compact) Back();
                    else RenderBody();
                }
                var select = table ? TableRow(p, selected, Choose) : ProfileButton(p, selected, Choose);
                if (selected && scrollToSelected)
                    select.Loaded += (_, _) => select.Dispatcher.InvokeAsync(() =>
                    {
                        if (select.IsLoaded) select.BringIntoView();
                    }, System.Windows.Threading.DispatcherPriority.ContextIdle);
                select.MouseDoubleClick += (_, e) => { e.Handled = true; EditProfile(p); };
                var edit = IconButton("edit", "Изменить профиль", () => EditProfile(p), "Muted", 16).MarginOf(2, 0, 0, 0);
                list.AddViews(Between(select, edit).MarginOf(0, 0, 0, table ? 2 : 4));
            }
        }
        Filter(profileSearch[index], true);
        var footerActions = all.Count == 0 ? null : V(Line(), ProbeActions(index).MarginOf(20, 10, 20, 12));
        top.MarginOf(20, compact || Pref.TableLayout ? 10 : 20, 18, table ? 6 : 12);
        var fixedHeader = new Border { Child = top };
        var panel = Frame(viewport, fixedHeader, footerActions);
        // Keep the list usable at minimum height even with subscription tools and pagination.
        if (Pref.TableLayout)
            panel.SizeChanged += (_, e) =>
            {
                bool scroll = e.NewSize.Height < 370;
                if (scroll == (scrollingHeader.Child != null)) return;
                (scroll ? fixedHeader : scrollingHeader).Child = null;
                (scroll ? scrollingHeader : fixedHeader).Child = top;
            };
        return panel;
    }
    private static FrameworkElement SourceStrip(ScrollViewer sources)
    {
        void Move(int direction) => sources.ScrollToHorizontalOffset(sources.HorizontalOffset +
            direction * Math.Max(90, sources.ViewportWidth * .75));
        var previous = IconButton("previous", "Предыдущие источники", () => Move(-1)).ShowIf(false);
        var next = IconButton("next", "Следующие источники", () => Move(1)).ShowIf(false);
        static Border Fade(bool right)
        {
            var color = Ink("Surface").Color;
            var fade = new LinearGradientBrush(Color.FromArgb(0, color.R, color.G, color.B), color, right ? 0 : 180);
            fade.Freeze();
            return new Border
            {
                IsHitTestVisible = false, Width = 15, Background = fade, Visibility = Visibility.Collapsed,
                HorizontalAlignment = right ? HorizontalAlignment.Right : HorizontalAlignment.Left
            };
        }
        var start = Fade(false);
        var end = Fade(true);
        var strip = Between(new Grid().AddViews(sources, start, end), next, previous);
        void Update()
        {
            // The arrows reduce the viewport, so compare against the full strip.
            bool overflow = sources.ExtentWidth > strip.ActualWidth + 1;
            previous.ShowIf(overflow);
            next.ShowIf(overflow);
            previous.IsEnabled = sources.HorizontalOffset > 1;
            next.IsEnabled = sources.HorizontalOffset < sources.ScrollableWidth - 1;
            start.ShowIf(overflow && previous.IsEnabled && !SystemParameters.HighContrast);
            end.ShowIf(overflow && next.IsEnabled && !SystemParameters.HighContrast);
        }
        strip.SizeChanged += (_, _) => Update();
        sources.ScrollChanged += (_, _) => Update();
        return strip;
    }

    private Button ProfileButton(Profile p, bool chosen, Action click)
    {
        string title = Friendly(p);
        string summary = Summary(p);
        var tags = H(
            p.Tab == 1 && p.Managed ? Badge("VPS").Tip("Создано в приложении").MarginOf(5) : null,
            p.Favorite ? Icon("starOn", 15, "Accent").MarginOf(4) : null);
        var end = H(ProbeResults(p), Icon(chosen ? "check" : "next", 17, chosen ? "Accent" : "Hint"));
        // Keep enough width below the badges for the protocol, country and port.
        var details = Txt(summary.Replace("  ·  ", " · ").Replace("UDP ", "UDP\u00A0"), 12, "Muted", wrap: true);
        details.TextTrimming = TextTrimming.CharacterEllipsis;
        details.MaxHeight = details.LineHeight * 2 + 1;
        var content = Between(V(Between(Txt(title, 14.5, "Ink", true), tags), Gap(2), details), end,
            Mark(p, Wide ? 30 : 34).MarginOf(0, 0, 12, 0));
        var b = Btn(content, click, chosen ? "selected" : Wide ? "bare" : "line");
        b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        b.Padding = new Thickness(12, 8, 12, 8);
        if (chosen)
            b.BorderBrush = Ink("Ring");
        b.MinHeight = 61;
        b.ToolTip = title + Environment.NewLine + summary;
        AutomationProperties.SetName(b, title);
        AutomationProperties.SetHelpText(b, summary);
        if (chosen) AutomationProperties.SetItemStatus(b, "Выбрано");
        return b;
    }
    private static Grid Search(string hint, Action<string> onText, string initial = "")
    {
        var box = Box(initial);
        box.Padding = new Thickness(34, 8, 31, 8);
        AutomationProperties.SetName(box, hint);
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
