namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private int settingsSegment;

    private static Func<string, bool> SearchMatcher(string query)
    {
        static string Fold(string text) => text.ToLowerInvariant().Replace('ё', 'е')
            .Replace("3x-ui", "3xui").Replace("user-agent", "user agent")
            .Replace("x3-ui", "3xui").Replace("x3ui", "3xui").Replace("kill switch", "killswitch");
        var terms = Fold(query).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return value =>
        {
            var folded = Fold(value);
            return terms.All(word => folded.Contains(word, StringComparison.Ordinal));
        };
    }

    private void AppendShortcuts(StackPanel menu, Func<string, bool> matches)
    {
        bool quick = false;
        Link("Главный экран", 9, "панорама таблица волны режим вид", () => OpenSettings(9));
        Link("Обновления приложения", 9, "версия обновить проверить обновления github релиз", () => OpenSettings(9));
        void Link(string title, int section, string extra, Action open)
        {
            if (!VisibleSection(section)) return;
            var info = Sections[section];
            if (!matches($"{info.Name} {title} {extra}"))
                return;
            if (!quick)
            {
                menu.AddViews(Txt("Быстрый переход", 12, "Muted", true).MarginOf(10, 11, 0, 6));
                quick = true;
            }
            var b = Btn(Between(Txt(title, 13, "Ink", false, true), Icon("next", 14, "Muted").MarginOf(5),
                Icon(info.Glyph, 16, "Accent").MarginOf(0, 0, 11, 0)), open, "ghost", title);
            b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            b.Padding = new Thickness(10, 8, 7, 8);
            menu.AddViews(b);
        }

        if (!demo) Link("Открыть Телемост", 0, "яндекс создать yandex браузер встреча", OpenTelemost);
        if (developer && !demo) Link("Создать через Яндекс ID", 0, "телемост yandex id oauth client вход", () => NewRtc(true));
        Link("Вставить ссылку встречи", 0, "телемост яндекс jitsi wb stream ссылка комната id room ключ", () => NewRtc());
        Link("Сеть olcRTC", 0, "ключ udp потоки ipv4 канал vp8 ice dns resolver статистика", () => OpenSettings(0, 1));
        Link("Связь olcRTC", 0, "liveness проверка таймаут связь перезапуск минуты пропуски", () => OpenSettings(0, 2));
        Link("Добавить Xray", 1, "подписка 3x-ui remnawave vmess vless hysteria yaml json ссылка base64 clash mihomo sing-box", () => AddProfile(0));
        Link("Транспорт Xray", 1, "sni alpn tls reality xhttp xmux ws grpc mux tcp keepalive quic стратегия", () => OpenSettings(1, 1));
        Link("Правила Xray", 1, "маршрутизация dns исключения split", () => OpenSettings(1, 2));
        Link("Источники Xray", 2, "расход квота обновление история срок фильтр user agent подписка", () => OpenSettings(2));
        Link("Импорт WireGuard", 3, "amneziawg awg конфигурация ключ текст .conf zip", () => Push(WireInput));
        Link("Установка WireGuard", 3, "сервер vps порт psk mtu keepalive", () => OpenSettings(3, 1));
        Link("Установка AmneziaWG", 4, "сервер vps установка awg psk mtu keepalive", () => OpenSettings(4, 1));
        Link("Сеть WireGuard", 3, "dns интерфейс адрес пир endpoint ключ allowedips подсеть", () => OpenSettings(3, 2));
        Link("Сеть AmneziaWG", 4, "dns awg интерфейс адрес пир endpoint ключ allowedips подсеть", () => OpenSettings(4, 2));
        Link("Приоритет и защита", 5, "kill switch выборочная защита при обрыве режим исключения exe маршрут cidr", () => OpenRules());
        Link("Проверить маршрут", 5, "модель тест процесс программа ip домен адрес правила порт", () => TestRoute(Data.Rules, null));
        Link("DNS профиля", 6, "кеш кэш разделение split doh https суффикс dns сервер", PerProfileDns);
        Link("Локальный прокси", 6, "socks socks5 http udp пароль логин авторизация порт", () => Push(ProxySettings));
        Link("Добавить VPS", 7, "server сервер ключ пароль пользователь порт linux", () => Keep(() => HostForm(null)));
        Link("Сменить IP сервера", 7, "vps адрес порт endpoint ssh отпечаток", () => OpenSettings(7));
        Link("Архив и резервные копии", 8, "архив защита резервная копия восстановление dpapi буфер скрывать", () => OpenSettings(8));
        Link("Темы и окно", 9, "тема темный светлый компактный расширенный режим трей", () => OpenSettings(9));
        Link("Проверить компоненты", 10, "отчёт диагностика версия sha256 sha-256 журнал ядра драйверы wintun", Diagnostics);
    }

    private void PerProfileDns()
    {
        Push(() =>
        {
            var profiles = Data.Profiles.Where(p => !p.Archived && VisibleProfile(p)).ToList();
            var view = profiles.Count == 0 ? V(Note("Сначала добавьте профиль. Общие адреса можно изменить в разделе «DNS и сеть».")) :
                ProfileRows(profiles, p => Row(Friendly(p), Summary(p), () => Push(() => NetworkPage(p.Id)), TabIcons[p.Tab]));
            return Editor("DNS профиля", view, subtitle: "Выберите профиль для настройки обычного DNS, DNS over HTTPS и отдельных доменов.");
        });
    }
}
