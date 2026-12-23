using Microsoft.Win32;
using System.Windows.Automation;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private bool settingsSelected;
    private string settingsQuery = "";
    internal static int ProtocolSection(int tab, Engine? wireFilter) => tab switch
    {
        0 => 1,
        1 => wireFilter == Engine.AmneziaWG ? 4 : 3,
        2 => 0,
        _ => throw new ArgumentOutOfRangeException(nameof(tab))
    };
    private static readonly (string Name, string Glyph, string Keys)[] Sections =
    [
        ("olcRTC / WebRTC","rtc","телемост яндекс встреча jitsi wb stream канал vp8 ice udp ключ liveness сеанс создание yandex"),
        ("Xray","xray","vless vmess trojan shadowsocks hysteria 2 hy2 транспорт tls reality mux quic ws grpc xhttp sniffing серверы"),
        ("Подписки Xray","link","ссылка json base64 обновление user agent фильтр remnawave 3x-ui срок трафик"),
        ("WireGuard","wg","пиры конфигурация zip conf ключ psk keepalive endpoint allowedips mtu импорт"),
        ("AmneziaWG 3.1","awg","awg амнезия jc jmin jmax headerprotectionkey mtu keepalive интерфейс"),
        ("Правила","routes","маршрутизация защита выборочная исключения приложение exe домен сеть ip cidr приоритет блокировать split tunnel kill switch"),
        ("DNS и сеть","globe","адаптер wintun tun прокси ipv6 порт socks5 http доступ локальная сеть lan"),
        ("VPS и SSH","node","впс кабинет пользователи доступ лимит трафик срок сервер пароль логин ключ хост смена адреса порт отпечаток установка linux"),
        ("Безопасность","lock","архив защита обрыв dpapi резервная копия восстановление скрыть адреса"),
        ("Приложение","monitor","версия тема светлая темная панорама таблица волны режим вид главный экран трей окно уведомления горячие клавиши запуск переподключение"),
        ("Ядра и журнал","code","версии проверка sha256 безопасность журнал логи события компоненты диагностика")
    ];
    private void OpenSettings(int index, int segment = 0)
    {
        if (!VisibleSection(index)) return;
        if (tab != 3) settingsQuery = "";
        tab = Pref.LastTab = 3;
        settingsIndex = index;
        settingsSelected = true;
        settingsSegment = segment;
        pages.Clear();
        Dismiss();
        Save();
        Render();
    }
    private FrameworkElement SettingsView()
    {
        if (!Wide && settingsSelected)
            return SettingsSection();
        var menu = V();
        void Filter(string query)
        {
            settingsQuery = query;
            menu.Children.Clear();
            var matches = SearchMatcher(query);
            // Keep the stable section IDs used by deep links and the search index.
            foreach (int i in new[] { 1, 2, 4, 3, 0, 5, 6, 7, 8, 9, 10 })
            {
                if (!VisibleSection(i)) continue;
                var info = Sections[i];
                int idx = i;
                if (!matches(info.Name + " " + info.Keys))
                    continue;
                if (query.Length == 0 && (i == 1 || i == 5))
                    menu.Children.Add(Txt(i == 1 ? "Подключения" : "Общие настройки", 12, "Muted", true).MarginOf(10, i == 1 ? 4 : 15, 0, 6));
                var active = Wide && i == settingsIndex;
                var text = Txt(info.Name, Wide ? 13.5 : 14.5, active ? "Accent" : "Ink", active);
                var tone = active ? "Accent" : "Muted";
                int? n = i switch
                {
                    0 => Data.Profiles.Count(p => p.Tab == 2 && !p.Archived && VisibleProfile(p)),
                    1 => Data.Profiles.Count(p => p.Tab == 0 && !p.Archived),
                    2 => Data.Subscriptions.Count,
                    3 => Data.Profiles.Count(p => p.Engine == Engine.WireGuard && !p.Archived),
                    4 => Data.Profiles.Count(p => p.Engine == Engine.AmneziaWG && !p.Archived),
                    5 => Data.Rules.Effective().Count(),
                    7 => Data.Servers.Count,
                    8 => Data.Profiles.Count(p => p.Archived && VisibleProfile(p)),
                    _ => null
                };
                var tail = H(n > 0 ? Txt(n.ToString()!, 12, tone) : null, !Wide ? Icon("next", 15, "Hint").MarginOf(8, 0, 0, 0) : null);
                var btn = Btn(Between(text, tail, Icon(info.Glyph, 17, tone).MarginOf(0, 0, 11, 0)), () => OpenSettings(idx), active ? "selected" : "ghost");
                AutomationProperties.SetName(btn, info.Name);
                if (active) AutomationProperties.SetItemStatus(btn, "Текущий раздел");
                if (active && query.Length == 0) btn.Loaded += (_, _) => btn.BringIntoView();
                if (n > 0) AutomationProperties.SetHelpText(btn, $"Количество · {n}");
                btn.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                btn.MinHeight = Wide ? 38 : 45;
                btn.Padding = new Thickness(10, 6, 9, 6);
                menu.Children.Add(btn);
            }
            if (query.Length >= 2)
                AppendShortcuts(menu, matches);
            if (menu.Children.Count == 0)
                menu.AddViews(Detail("Раздел не найден. Попробуйте другое слово.").MarginOf(9, 8));
        }
        Filter(settingsQuery);
        var top = V(Wide ? Heading("Настройки", 19, false).MarginOf(5, 0, 0, 14) :
            Heading("Настройки", 17).MarginOf(0, 7, 0, 10), Search("Поиск настроек", Filter, settingsQuery)).MarginOf(14, Wide ? 15 : 7, 14, 9);
        var side = Frame(Scroll(menu.MarginOf(11, 0, 11, 13)), top);
        if (!Wide)
            return side;
        var outer = new Border { Child = side, Background = Ink("Panel"), BorderBrush = Ink("Line"), BorderThickness = new Thickness(0, 0, 1, 0) };
        return Columns(outer, SettingsSection(), 235);
    }
    private FrameworkElement SettingsSection()
    {
        var advanced = Switch(Wide ? "Расширенные" : "Ещё", Pref.Advanced, on => { Pref.Advanced = on; Save(); RenderBody(); });
        AutomationProperties.SetHelpText(advanced, "Показывать дополнительные настройки");
        var head = Between(Heading(Sections[settingsIndex].Name, Wide ? 21 : 18), advanced,
            Wide ? null : IconButton("back", "Назад", () => { settingsSelected = false; RenderBody(); }, "Ink").MarginOf(0, 0, 6, 0));
        var inside = settingsIndex switch
        {
            0 or 1 or 3 or 4 => ProtocolSettings(settingsIndex),
            2 => SubscriptionSettings(),
            5 => PolicySettings(),
            6 => NetworkSettings(),
            7 => ServersSettings(),
            8 => SafetySettings(),
            9 => AppSettings(),
            _ => ComponentsSettings()
        };
        var top = V(head, session.Busy && settingsIndex is 5 or 6
            ? Detail("Настройки соединения вступят в силу после переподключения.", "Accent").MarginOf(0, 9, 0, 0) : null);
        return Frame(Scroll(inside.MarginOf(22, 14, 22, 22)),
            V(top.MarginOf(22, 17, 22, 16), Line()));
    }

    private FrameworkElement ProtocolSettings(int index)
    {
        Engine engine = index switch
        {
            0 => Engine.OlcRtc,
            1 => Engine.Xray,
            3 => Engine.WireGuard,
            _ => Engine.AmneziaWG
        };
        var profiles = Data.Profiles.Where(p => p.Engine == engine && !p.Archived && VisibleProfile(p)).OrderByDescending(x => x.Favorite).ToArray();
        var area = new Border();
        var segment = new Border();
        string[] labels = index switch
        {
            0 => ["Встреча", "Сеть", "Связь"],
            1 => ["Серверы", "Транспорт", "Правила"],
            _ => ["Туннели", "Установка", "Сеть"]
        };
        void Show(int page)
        {
            settingsSegment = page;
            segment.Child = Segments(labels, page, Show);
            var view = V();
            if (page == 0)
            {
                switch (index)
                {
                    case 0:
                        var provider = Select((int)Pref.DefaultService, ProviderLabels);
                        AutomationProperties.SetName(provider, "Сервис видеосвязи");
                        provider.SelectionChanged += (_, _) => { Pref.DefaultService = (ServiceKind)provider.SelectedIndex; Save(); };
                        view.AddViews(Card(V(Txt("Сервис видеосвязи", 14, "Accent", true), Gap(10), provider, Gap(8),
                            Detail("Вставьте ссылку участника или ID встречи. Для новой встречи откройте Телемост и скопируйте ссылку.")), "Tint", 13, 14),
                            Gap(9), Row("Встреча", "Готовая ссылка или идентификатор", () => NewRtc(), "link"), Line(),
                            demo ? null : Row("Открыть Телемост", "Создать встречу в браузере", OpenTelemost, "arrow"), demo ? null : Line(),
                            Row("Сервер olcRTC", "Выбрать VPS и установить службу", () => NewRtc(), "node"));
                        if (developer && !demo)
                            view.AddViews(Line(), Row("Создать через Яндекс ID", "Инструменты skre4karta", () => NewRtc(true), "arrow"),
                            Line(), Setting("Client ID Яндекса", Pref.YandexClientId == "" ? "Не задан" : "Настроен", () => Prompt("Client ID Яндекса",
                            Pref.YandexClientId, "Адрес возврата — " + Telemost.Callback, v => Pref.YandexClientId = v.Trim().Length == 0 ? "" : Validate.Text(v, "Client ID", 80))));
                        break;
                    case 1:
                        view.AddViews(Row("Добавить Xray", "Ссылка, JSON, Base64 или файл", () => AddProfile(0), "plus", "selected"),
                        Gap(6), Row("Подписки", "Источников · " + Data.Subscriptions.Count, () => OpenSettings(2), "link"));
                        break;
                    default:
                        view.AddViews(Row("Установить на VPS", "Мастер установки через SSH", () => NewWire(engine), "node", "selected"), Gap(6),
                            Row("Импортировать файл", "Одна конфигурация или архив ZIP", () => ImportFile(1), "file"), Line(),
                            Row("Вставить текст", "Конфигурация в формате .conf", () => Push(WireTextInput), "clipboard"));
                        break;
                }
                ListProfiles(view, "Профили", p => EditProfile(p));
            }
            else if (index == 0 && page == 1)
            {
                view.AddViews(Note("Настройки для новых встреч. Параметры существующих встреч изменяются вместе с серверной стороной.", "rtc", "Accent", "Tint"), Gap(10),
                    Setting("DNS самого olcRTC", Pref.RtcDns, () => Prompt("DNS самого olcRTC", Pref.RtcDns, "IP и порт", v =>
                    {
                        var endpoint = Validate.ParseEndpoint(v);
                        if (!System.Net.IPAddress.TryParse(endpoint.Host, out _))
                            throw new ClientException("Нужен IP и порт DNS.");
                        Pref.RtcDns = Validate.Endpoint(endpoint.Host, endpoint.Port);
                    })), Line(), Option("Передавать UDP приложений", Pref.DefaultRtcUdp, on => Pref.DefaultRtcUdp = on),
                    Line(), Row("Адаптер и прокси", AccessNames[(int)Pref.DefaultAccess], () => OpenSettings(6), "globe"));
                ListProfiles(view, "Канал, ICE, DNS и UDP", EditRtc);
            }
            else if (index == 0)
            {
                view.AddViews(ReconnectOptions(), Gap(10), Note("Для каждой встречи доступны интервал проверки, таймаут, число пропусков и ограничение длительности сеанса."));
                ListProfiles(view, "Восстановление связи", EditRtc);
            }
            else if (index == 1 && page == 1)
            {
                var strategy = Select(Array.IndexOf(Strategies, Pref.DefaultStrategy), Strategies);
                strategy.SelectionChanged += (_, _) => { Pref.DefaultStrategy = Strategies[strategy.SelectedIndex]; Save(); };
                view.AddViews(Caption("Новые профили"), Field("Стратегия доменов", strategy),
                    Option("Распознавать HTTP, TLS и QUIC", Pref.DefaultSniff, on => Pref.DefaultSniff = on),
                    Line(), Option("Блокировать UDP на порту 443", Pref.DefaultBlockQuic, on => Pref.DefaultBlockQuic = on),
                    Note("Фрагментация TLS и мультиплексор Mux настраиваются отдельно в параметрах узла Xray."));
                ListProfiles(view, "Параметры узлов", p => Push(() => XrayPage(p.Id)));
            }
            else if (index == 1)
            {
                view.AddViews(Row("Общие правила", Data.Rules.HasLists ? Data.Rules.ListSummary : Modes[(int)Data.Rules.Mode], () => OpenRules(), "routes", "selected"), Gap(10),
                    Row("DNS и сеть", Pref.DefaultDns, () => OpenSettings(6), "globe"));
                ListProfiles(view, "Правила каждого сервера", p => OpenRules(p.Id));
            }
            else if (page == 1)
            {
                bool awg = engine == Engine.AmneziaWG;
                view.AddViews(Note("Эти параметры используются при следующей установке. Действующие туннели сохранят свои настройки."),
                    Gap(10), NumericSetting("MTU", awg ? Pref.DefaultAwgMtu : Pref.DefaultMtu, 1280, 1500, n => { if (awg) Pref.DefaultAwgMtu = n; else Pref.DefaultMtu = n; }), Line(),
                    NumericSetting("PersistentKeepalive", Pref.DefaultKeepalive, 0, 65535, n => Pref.DefaultKeepalive = n), Line(),
                    Option("Создавать отдельный PSK", Pref.DefaultPsk, on => Pref.DefaultPsk = on),
                    Gap(10), ActionButton("Установить на VPS", () => NewWire(engine), "node"));
                if (awg)
                    view.AddViews(Gap(12), Detail("В мастере установки доступен ручной ввод полей Jc, Jmin, Jmax, S1–S4, H1–H4, I1–I5 и параметров версии 3.1."));
            }
            else
            {
                view.AddViews(Row("DNS и доступ", Pref.DefaultDns, () => OpenSettings(6), "globe", "selected"), Gap(8),
                    Row("Маршрутизация", Data.Rules.HasLists ? Data.Rules.ListSummary : Modes[(int)Data.Rules.Mode], () => OpenRules(), "routes"));
                ListProfiles(view, "Интерфейс и пиры", p => Push(() => WirePage(p.Id)));
            }
            area.Child = view;
        }
        void ListProfiles(StackPanel view, string title, Action<Profile> choose)
        {
            view.AddViews(Gap(9), Line(), Caption(title));
            if (profiles.Length == 0)
                view.AddViews(Detail("Сохранённых профилей пока нет."));
            else
                view.AddViews(ProfileRows(profiles, p => Row(Friendly(p), Summary(p), () => choose(p), Sections[index].Glyph)));
        }
        Show(settingsSegment);
        return V(segment, Gap(14), area);
    }

    private FrameworkElement SubscriptionSettings()
    {
        var group = V(Row("Добавить источник", "HTTPS, файл или текст", () => AddProfile(0), "plus", "selected"), Gap(12));
        foreach (var sub in Data.Subscriptions)
        {
            var stats = "Узлов — " + Data.Profiles.Count(p => p.SubscriptionId == sub.Id && !p.Archived) + "  ·  " +
                (sub.LastSuccess?.LocalDateTime.ToString("dd MMM HH:mm") ?? "Пока не загружено");
            if (sub.TotalBytes is long total)
                stats += $"\n{(sub.UsedBytes ?? 0) / 1073741824d:F1} из {total / 1073741824d:F1} ГБ";
            if (sub.Expires is DateTimeOffset expires)
                stats += "  ·  до " + expires.LocalDateTime.ToString("dd.MM.yyyy");
            var history = sub.History.FirstOrDefault();
            bool alert = history != null && (history.Status != RefreshStatus.Success || history.Rejected > 0 || history.Warnings > 0);
            group.AddViews(Between(Row(sub.DisplayName, stats, () => Push(() => EditSource(sub.Id)), "link"),
                H(history == null ? null : IconButton("info", "История обновлений", () => Push(() => RefreshLog(sub.Id)),
                    alert ? "Warn" : "Muted", 17).Tip(RefreshDescription(history)),
                    IconButton("refresh", "Обновить источник", () => Fetch(sub), "Accent", 18))));
            if (sub.Policy != null)
                group.AddViews(Row("Маршрутизация", sub.Policy.DisplayTitle ?? "DNS и правила источника", () => Push(() => SourcePolicy(sub.Id)), "routes", "line"));
            if (sub.PendingPolicy != null)
                group.AddViews(Row("Рассмотреть изменения", "Предложения DNS и маршрутов", () => Push(() => ReviewPolicy(sub.Id)), "routes", "selected"));
            group.AddViews(Line());
        }
        if (Data.Subscriptions.Count == 0)
            group.AddViews(Detail("Здесь появятся узлы, срок действия и расход трафика, если провайдер передаёт эти данные."), Gap(12));
        group.AddViews(Caption("Новые подписки"), Option("Включать автообновление", Pref.AutoRefreshNew, on => Pref.AutoRefreshNew = on), Line(),
            NumericSetting("Интервал, ч", Pref.SubscriptionHours, 1, 168, n => Pref.SubscriptionHours = n), Line(),
            NumericSetting("Таймаут HTTPS, с", Pref.DownloadTimeout, 5, 90, n => Pref.DownloadTimeout = n), Gap(10),
            Note("Серверы обновляются автоматически, когда это включено. Правила и DNS требуют отдельного подтверждения. Ссылки хранятся зашифрованными.", "lock"));
        return group;
    }
    private static string RefreshDescription(RefreshEntry entry) => entry.Status switch
    {
        RefreshStatus.Success => $"Добавлено {entry.Added} · изменено {entry.Updated} · в архив {entry.Archived}" +
            (entry.Rejected > 0 ? $"\nПропущено {entry.Rejected}. Прежние узлы оставлены в списке." : "") +
            (entry.Warnings > 0 ? $"\nЗамечаний при импорте — {entry.Warnings}." : ""),
        RefreshStatus.Gone => "Срок действия ссылки истёк или провайдер отозвал доступ. Нужна действующая ссылка.",
        RefreshStatus.Denied => "Доступ отклонён. Проверьте ссылку и лимит устройств, затем обновите вручную.",
        RefreshStatus.Limited => "Источник ограничил частоту запросов.",
        RefreshStatus.Timeout => "Время ожидания истекло.",
        RefreshStatus.Network => "Источник недоступен. Проверьте сеть и сертификат.",
        RefreshStatus.Incompatible => "Не удалось применить данные. Проверьте формат и фильтр.",
        _ => "Не удалось завершить обновление."
    };
    private FrameworkElement RefreshLog(Guid id)
    {
        var source = Data.Subscriptions.Single(x => x.Id == id);
        var group = V(Detail("До 12 записей на этом устройстве. После ошибки сохраняется последняя рабочая версия."), Gap(12));
        if (source.History.Count == 0)
            group.AddViews(Detail("Записей пока нет."));
        if (source.AutoUpdate && source.History.FirstOrDefault()?.Status is RefreshStatus.Gone or RefreshStatus.Denied)
            group.AddViews(Note("Автообновление приостановлено до успешной ручной проверки или смены ссылки.", "info", "Warn", "WarnTint"), Gap(12));
        foreach (var entry in source.History)
        {
            bool ok = entry.Status == RefreshStatus.Success;
            group.AddViews(Card(V(Between(Txt(entry.Time.LocalDateTime.ToString("dd MMM yyyy · HH:mm"), 13.5, "Ink", true),
                Badge(entry.Automatic ? "Авто" : "Вручную")), Gap(7), Detail(RefreshDescription(entry), ok ? "Muted" : "Warn"))), Gap(9));
        }
        return Editor("История обновлений", group, ActionButton("Обновить сейчас", () => Fetch(source), "refresh"), source.DisplayName);
    }
    private FrameworkElement PolicySettings()
    {
        var group = V(Card(V(Txt(Data.Rules.HasLists ? Data.Rules.ListSummary : Modes[(int)Data.Rules.Mode], 16, "Accent", true, true), Gap(6),
            Detail(Protection[(int)Data.Rules.OnFailure] + "  ·  Активных правил " + Data.Rules.Effective().Count()),
            Gap(10), ActionButton("Приложения и домены", () => OpenRules(), "routes")), "Tint", 12, 15), Gap(9),
            Row("Проверить маршрут", "Приложение, домен, IP и порт", () => TestRoute(Data.Rules, null), "search"), Line(),
            Caption("Правила профиля"));
        group.AddViews(ProfileRows(Data.Profiles.Where(p => !p.Archived && VisibleProfile(p)), p => Row(Friendly(p),
            p.TypeLabel + "  ·  " + (p.CustomRules == null ? "Общий набор" : "Собственные правила"), () => OpenRules(p.Id), TabIcons[p.Tab])));
        if (!Data.Profiles.Any(p => !p.Archived && VisibleProfile(p)))
            group.AddViews(Detail("После добавления профиля для него можно создать свой набор."));
        return group;
    }
    private FrameworkElement NetworkSettings()
    {
        var mode = Select((int)Pref.DefaultAccess, AccessNames);
        mode.SelectionChanged += (_, _) => { Pref.DefaultAccess = (AccessMode)mode.SelectedIndex; Save(); };
        var group = V(Field("Режим новых подключений", mode, "Профили с собственными настройками сохранят выбранный режим."),
            Setting("DNS для всех подключений", Pref.GlobalDns.Length == 0 ? "Из профиля или подписки" : Pref.GlobalDns,
                () => Prompt("Общий DNS", Pref.GlobalDns,
                    "Имя сервера DoH, например dns.adguard.com, полный адрес HTTPS или IP. Действует в туннеле и прокси после переподключения. Оставьте пустым для возврата к настройкам профиля.",
                    v => Pref.GlobalDns = DnsPlan.NormalizeGlobal(v, Pref.UseIPv6))), Line(),
            Setting("DNS по умолчанию", Pref.DefaultDns, () => Prompt("Серверы DNS", Pref.DefaultDns, "От одного до восьми IP через запятую.",
                v => Pref.DefaultDns = string.Join(", ", Validate.Dns(v)))), Line(),
            Option("Поддержка IPv6", Pref.UseIPv6, on => Pref.UseIPv6 = on), Line(),
            Option("Доступ к локальной сети", Pref.AllowLan, on => Pref.AllowLan = on), Gap(6),
            Row("DNS профиля", "HTTPS, отдельные домены и кеш", PerProfileDns, "globe", "line"), Gap(8),
            Note("Прямой доступ к локальным сетям открывает путь к принтерам и файловым серверам. В недоверенной сети такой доступ лучше отключить."),
            Gap(11), Caption("Прокси"), NumericSetting("Порт HTTP и SOCKS5", Pref.LocalPort, 1024, 65535, n => Pref.LocalPort = n),
            Detail("Локальный адрес 127.0.0.1. Работа системного прокси зависит от приложения. В этих режимах общесистемная защита при обрыве недоступна."), Gap(10),
            Row("Локальный SOCKS5 + HTTP", Pref.ProxyAuthentication ? "Вход по логину и паролю" : "Без пароля · только на этом компьютере",
                () => Push(ProxySettings), "lock", "line"));
        if (Pref.Advanced)
            group.AddViews(Gap(12), Setting("Внешний интерфейс", Pref.UpstreamInterface == "auto" ? "Автоматически" : Pref.UpstreamInterface, ChooseInterface),
            Detail("Выбор сетевого подключения Windows для выхода из адаптера. Если выбранный интерфейс недоступен, подключение остановится."), Gap(12),
            Row("Проверить остаточные настройки", "Восстановить прокси, если прежний сеанс завершился аварийно.", () =>
            {
                if (Previewing)
                {
                    DemoInfo();
                    return;
                }
                if (session.Busy)
                    throw new ClientException("Остановите сеанс перед восстановлением.");
                Toast(session.RecoverProxy() ? "Прежние настройки прокси восстановлены." : "Ожидающих изменений прокси нет.");
            }, "refresh", "line"));
        return group;
    }

    private FrameworkElement ProxySettings()
    {
        var auth = Switch("Требовать логин и пароль", Pref.ProxyAuthentication);
        var username = Box(Pref.ProxyUser, 64);
        var password = Secret(Pref.ProxyPassword, 128);
        var udp = Switch("Разрешить UDP через SOCKS5", Pref.ProxyUdp);
        var credentials = V(Gap(12), Field("Логин", username), Field("Пароль", password,
            "12–128 печатных символов ASCII без пробелов. Пароль хранится вместе с защищёнными настройками Windows."));
        void Draw() => credentials.ShowIf(auth.IsChecked == true);
        auth.Click += (_, _) => Draw();
        Draw();
        void Apply()
        {
            bool enabled = auth.IsChecked == true;
            string user = username.Text.Trim();
            if (enabled)
                XrayConfig.CheckProxyLogin(user, password.Password);
            Commit(state =>
            {
                state.Settings.ProxyAuthentication = enabled;
                state.Settings.ProxyUser = enabled ? user : "zelyonka";
                state.Settings.ProxyPassword = enabled ? password.Password : "";
                state.Settings.ProxyUdp = udp.IsChecked == true;
            });
            password.Clear();
            Back();
            Toast("Параметры будут использованы при следующем запуске прокси.");
        }
        return Editor("Локальный прокси", V(Card(V(Txt($"127.0.0.1:{Pref.LocalPort}", 17, "Accent", true), Gap(6),
            Detail("Укажите этот адрес в программе, которая поддерживает HTTP или SOCKS5.")), "Tint"), Gap(16),
            auth, credentials, Gap(12), udp, Gap(14), Note("Настройки действуют в режиме локального прокси. Для системного прокси Windows используется HTTP без пароля. Другие процессы на этом компьютере также смогут подключиться.")),
            ActionButton("Сохранить", () => Safe(Apply), "check"));
    }

    private void ChooseInterface()
    {
        List<string> names = demo ? ["Wi-Fi", "Ethernet"] : System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType != System.Net.NetworkInformation.NetworkInterfaceType.Loopback &&
                n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up && n.Name != "auto" &&
                !Data.Profiles.Any(p => p.TunnelName == n.Name))
            .Select(n => n.Name).Distinct().Order().ToList();
        if (Pref.UpstreamInterface != "auto" && !names.Contains(Pref.UpstreamInterface))
            names.Add(Pref.UpstreamInterface);
        var picker = Select(names.IndexOf(Pref.UpstreamInterface) + 1, ["Автоматически", .. names]);
        AutomationProperties.SetName(picker, "Внешний интерфейс");
        void Apply()
        {
            Pref.UpstreamInterface = picker.SelectedIndex == 0 ? "auto" : Validate.Text(names[picker.SelectedIndex - 1], "Интерфейс", 128);
            Save();
            Dismiss();
            RenderBody();
        }
        PopUp(V(Caption("Внешний интерфейс"), picker, Gap(9), Detail("Изменения вступят в силу при следующем подключении."), Gap(16),
            Pair(ActionButton("Отмена", Dismiss, style: "soft"), ActionButton("Сохранить", () => Safe(Apply)))));
    }

    private FrameworkElement ServersSettings()
    {
        var group = V(ActionButton("Добавить VPS", () => Keep(() => HostForm(null)), "plus"), Gap(10));
        foreach (var host in Data.Servers)
            group.AddViews(Between(Row(host.Name, "Кабинет VPS · " + HostSummary(host), () => ShowCabinet(host.Id), "node"),
                IconButton("settings", "Параметры SSH и адрес", () => Keep(() => HostForm(host)))), Line());
        if (Data.Servers.Count == 0)
            group.AddViews(Note("Нужен Linux x86-64 с systemd. После проверки пароль или ключ SSH сохранится под защитой Windows.", "lock"), Gap(12));
        group.AddViews(NumericSetting("Таймаут SSH, с", Pref.SshTimeout, 5, 90, n => Pref.SshTimeout = n),
            Gap(8), Note("При смене IP откройте нужный VPS и введите новый адрес. Клиент проверит сохранённый ключ хоста до обновления связанных профилей."));
        var install = FormGroup("Установка на сервер", "node", Row("WireGuard", "Системный интерфейс Linux", () => NewWire(Engine.WireGuard), "wg"), Line(),
            Row("AmneziaWG 3.1", "Ядро amneziawg-go", () => NewWire(Engine.AmneziaWG), "awg"),
            DeveloperMode ? Line() : null,
            DeveloperMode ? Row("olcRTC", "Яндекс Телемост, Jitsi Meet или WB Stream", () => NewRtc(), "rtc") : null);
        return new AdaptiveGrid(324).AddViews(group, install);
    }
    private FrameworkElement SafetySettings()
    {
        var group = V(Card(V(Txt("Хранилище защищено Windows", 14, "Accent", true), Gap(6),
            Detail("DPAPI привязывает данные к учётной записи Windows. Копии содержат ключи профилей и ссылки подписок, зашифрованные для этой записи.")), "Tint"),
            Gap(8), Option("Скрывать адреса в списках", Pref.MaskHosts, on => Pref.MaskHosts = on), Line(),
            Option("Скрывать введённые конфигурации", Pref.MaskImports, on => Pref.MaskImports = on), Line(),
            Option("Очищать буфер после кнопки «Вставить»", Pref.ClearPastedSecrets, on => Pref.ClearPastedSecrets = on),
            Detail("Клиент очистит только текст, вставленный кнопкой импорта. История буфера Windows и облачная синхронизация управляются отдельно."), Line(),
            Row("При обрыве соединения", Protection[(int)Data.Rules.OnFailure], () => OpenRules(), "lock"), Line(),
            Row("Сохранить резервную копию", "Зашифрованный файл .vpr для этой учётной записи", BackupState, "folder"), Line(),
            Row("Восстановить копию", "Текущее состояние будет заменено после подтверждения.", RestoreState, "refresh"), Line(),
            Caption("Архив профилей"));
        var archived = Data.Profiles.Where(p => p.Archived && VisibleProfile(p)).ToList();
        if (archived.Count == 0)
            group.AddViews(Detail("Здесь появятся скрытые или удалённые поставщиком узлы."));
        group.AddViews(ProfileRows(archived, p => Row(Friendly(p), p.TypeLabel, () => EditProfile(p), TabIcons[p.Tab])));
        return group;
    }
    private StackPanel ProfileRows(IEnumerable<Profile> profiles, Func<Profile, FrameworkElement> create)
    {
        var all = profiles.ToList();
        var rows = V();
        void Show(string query, int page)
        {
            rows.Children.Clear();
            var matches = all.Where(p => Friendly(p).Contains(query, StringComparison.OrdinalIgnoreCase) ||
                p.TypeLabel.Contains(query, StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches.Count > 24)
            {
                var back = IconButton("back", "Предыдущая страница", () => Show(query, page - 1));
                var next = IconButton("next", "Следующая страница", () => Show(query, page + 1));
                next.IsEnabled = (page + 1) * 24 < matches.Count;
                back.IsEnabled = page > 0;
                rows.AddViews(Between(Detail($"{page * 24 + 1}–{Math.Min(matches.Count, (page + 1) * 24)} из {matches.Count}").Centered(), next, back));
            }
            foreach (var p in matches.Skip(page * 24).Take(24))
                rows.AddViews(create(p), Line());
            if (all.Count != 0 && matches.Count == 0)
                rows.AddViews(Detail("По этому запросу профилей нет.").MarginOf(3, 10));
        }
        Show("", 0);
        return V(all.Count > 8 ? Search("Поиск по профилям", v => Show(v, 0)) : null, rows);
    }
    private void BackupState()
    {
        if (Previewing)
        {
            DemoInfo();
            return;
        }
        var dialog = new SaveFileDialog { FileName = "zelyonka-" + DateTime.Now.ToString("yyyy-MM-dd") + ".vpr", Filter = "Зашифрованная копия|*.vpr", OverwritePrompt = true };
        if (dialog.ShowDialog(this) != true)
            return;
        ProfileVault.Atomic(dialog.FileName, ProfileVault.Protect(Data));
        Toast("Зашифрованная копия сохранена.");
    }
    private void RestoreState()
    {
        if (Previewing)
        {
            DemoInfo();
            return;
        }
        if (session.Busy)
            throw new ClientException("Перед восстановлением отключитесь.");
        var file = new OpenFileDialog { Filter = "Резервная копия|*.vpr", CheckFileExists = true };
        if (file.ShowDialog(this) != true)
            return;
        var loaded = ProfileVault.Read(file.FileName);
        Confirm("Восстановить копию?", $"Будут заменены настройки и профили. В копии профилей — {loaded.Profiles.Count}, серверов VPS — {loaded.Servers.Count}. Автообновление подписок после восстановления будет выключено.", "Заменить", () =>
        {
            foreach (var sub in loaded.Subscriptions)
                sub.AutoUpdate = false;
            loaded.Settings.ConnectAtLaunch = false;
            vault?.Save(loaded);
            Data = loaded;
            ApplyTheme(Pref.Theme);
            ResizeFor(Pref.Expanded, true);
            Go(0);
            Toast("Копия восстановлена.");
        }, true);
    }
    private FrameworkElement ReconnectOptions() => V(Option("Автоматически перезапускать ядро", Pref.AutoReconnect, on => Pref.AutoReconnect = on),
        Line(), NumericSetting("Число попыток", Pref.ReconnectLimit, 1, 10, n => Pref.ReconnectLimit = n));
    private FrameworkElement AppSettings()
    {
        var theme = Segments(["Как в Windows", "Светлая", "Тёмная"], (int)Pref.Theme, i =>
        {
            Pref.Theme = (Theme)i;
            Save();
            ApplyTheme(Pref.Theme);
            Render();
        });
        var layout = Segments(["Панорама", "Таблица"], Pref.TableLayout ? 1 : 0, i =>
        {
            Pref.TableLayout = i == 1;
            Save();
            RenderBody();
        });
        var look = V(Caption("Главный экран"), layout, Gap(12), Caption("Тема"), theme, Gap(6),
            Setting("Размер окна", Wide ? "Расширенный" : "Компактный", ToggleWindow));
        return V(Card(look, "Raised", 14, 14, "Line"), Gap(12), Caption("Поведение"),
            Option("Подтверждать подключение", !Pref.SkipConnectPrompt, on => Pref.SkipConnectPrompt = !on), Line(),
            Option("Сворачивать в трей при закрытии", Pref.TrayOnClose, on => Pref.TrayOnClose = on), Line(),
            Option("Уведомления Windows", Pref.ShowNotifications, on => Pref.ShowNotifications = on), Line(),
            Option("Свернуть после запуска подключения", Pref.MinimizeOnConnect, on => Pref.MinimizeOnConnect = on), Line(),
            Option("Показывать избранное первым", Pref.ShowFavoritesFirst, on => Pref.ShowFavoritesFirst = on),
            StartupOptions(), Gap(9), Caption("Соединение"), ReconnectOptions(), Gap(9),
            Note($"Ctrl+1…{ProtocolCount + 1} — вкладки   ·   Ctrl+M — размер окна\nCtrl+N — добавить   ·   Ctrl+O — открыть файл\nEsc — назад   ·   Ctrl+Q — выход", "monitor"),
            Gap(15), Btn(Detail($"{ClientProduct.Title}  ·  {ClientProduct.Version}  ·  Windows x64"),
                VersionTap, "bare", "Версия приложения"),
            DeveloperMode ? Row("skre4karta", demo ? "Офлайн-демо" : "Режим разработчика", DeveloperPanel, "code") : null);
    }
    private FrameworkElement ComponentsSettings()
    {
        var list = V(Caption("Ядра подключения"));
        foreach (var (file, name, version) in ComponentInfo.Visible(DeveloperMode))
        {
            bool exists = File.Exists(kit.Location(file));
            list.AddViews(Between(V(Txt(name, 14, "Ink", true), Detail(version)), Badge(exists ? "На диске" : "Отсутствует", exists ? "Muted" : "Warn", exists ? "Soft" : "WarnTint")).MarginOf(0, 9), Line());
        }
        list.AddViews(Gap(12), ActionButton("Проверить и открыть отчёт", Diagnostics, "check", "soft"),
            Gap(8), Detail("Проверка SHA-256, версии, режимы подключения и число профилей."),
            Gap(12), Between(Caption("События сеанса"), IconButton("remove", "Очистить журнал", () => { events.Clear(); RenderBody(); })),
            Detail("В памяти остаются только статусы операций. Ключи, полные URL, ответы серверов и трафик в журнал не записываются."));
        foreach (string value in events)
            list.AddViews(Gap(7), Card(Detail(value)));
        return list;
    }
    private CheckBox Option(string label, bool value, Action<bool> edit) => Switch(label, value, on => { edit(on); Save(); }).MarginOf(2, 8, 2, 8);
    private Button Setting(string caption, string value, Action change)
    {
        var b = Btn(Between(Txt(caption, 13.8, "Ink", true, true),
            H(Txt(value, 12.4, "Muted").Limit(Wide ? 192 : 138).Tip(value), Gap(8), Icon("next", 14, "Muted"))), change, "bare");
        AutomationProperties.SetName(b, caption);
        AutomationProperties.SetHelpText(b, value);
        b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        b.Padding = new Thickness(1, 11, 1, 11);
        return b;
    }
    private Button NumericSetting(string caption, int value, int min, int max, Action<int> change)
        => Setting(caption, value.ToString(), () => Prompt(caption, value.ToString(), $"От {min} до {max}.", v => change(Validate.Number(v, caption, min, max))));
    private void Prompt(string title, string current, string hint, Action<string> apply)
    {
        var box = Box(current, 500);
        AutomationProperties.SetName(box, title);
        AutomationProperties.SetHelpText(box, hint);
        void Yes()
        {
            apply(box.Text.Trim());
            Save();
            Dismiss();
            RenderBody();
        }
        PopUp(V(Caption(title), box, Gap(8), Detail(hint), Gap(14),
            Pair(ActionButton("Отмена", Dismiss, style: "soft"), ActionButton("Сохранить", () => Safe(Yes)))));
        if (IsActive) box.Focus();
        box.SelectAll();
    }
}
