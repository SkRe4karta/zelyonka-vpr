using System.Diagnostics;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] ProviderLabels = ["Яндекс Телемост", "Jitsi Meet", "WB Stream"];
    private void NewRtc(bool auto = false) => Keep(() => MeetingForm(null, auto));
    private void EditRtc(Profile p) => Keep(() => MeetingForm(p, false));
    private FrameworkElement MeetingForm(Profile? source, bool auto)
    {
        var old = source == null ? null : Data.Copy(source);
        var options = old?.Rtc ?? new RtcOptions
        {
            Key = RtcConfig.NewKey(),
            Service = auto ? ServiceKind.Telemost : Pref.DefaultService,
            Udp = Pref.DefaultRtcUdp,
            Resolver = Pref.RtcDns
        };
        var name = Box(old?.Title ?? options.ProviderLabel);
        var service = Select((int)options.Service, ProviderLabels);
        var role = Select(0, "Установить на VPS", "Подключить готовый сервер");
        var room = Box(options.Room, 1024);
        var roomHelp = Detail("");
        var linkId = Box(Pref.YandexClientId, 80);
        var key = Secret(options.Key, 64);
        var newKey = IconButton("refresh", "Создать новый ключ", () => Confirm("Заменить ключ?",
            "После замены ключа обновите обе стороны подключения.", "Заменить", () => key.Password = RtcConfig.NewKey()), "Accent", 19);
        var manual = V(Field("Ссылка участника или ID", ProtectedImport(room)).MarginOf(0, 0, 0, 4), roomHelp, Gap(12));
        var created = Detail("Создастся встреча без комнаты ожидания. Присоединиться сможет любой, у кого есть ссылка.", "Warn");
        var automatic = demo ? V(Note("В этом окне можно попробовать создать профиль с вымышленным ID встречи. Вход в Яндекс и создание встречи отключены."), Gap(12)) : V(Field("Client ID приложения Яндекс OAuth", linkId, "Для приложения нужно право " + Telemost.Scope + "."),
            Detail("Адрес возврата"), Box(Telemost.Callback).ReadOnlyField().MarginOf(0, 5, 0, 10), created, Gap(10));
        Action? refreshMeeting = null;
        void ManualMeeting()
        {
            auto = false;
            refreshMeeting?.Invoke();
        }
        var create = ActionButton(demo ? "Подставить пример встречи" : "Создать через Яндекс ID", () => Safe(() =>
        {
            if (demo)
            {
                room.Text = "https://telemost.yandex.ru/j/12345678901234";
                auto = false;
                refreshMeeting?.Invoke();
                Toast("Демо · подставлен пример. Встреча не создавалась.");
                return;
            }
            var id = Validate.Text(linkId.Text, "Client ID", 80);
            if (id.Length < 12)
                throw new ClientException("Сначала укажите Client ID приложения.");
            Confirm("Создать встречу в Телемосте?", "Откроется браузер Яндекса. Будет создана встреча без ожидания и автоматической записи. Доступ приложению нужен только на создание встреч.", "Создать", () =>
            {
                Work("Завершите вход в Яндекс ID в браузере…", ct => Telemost.CreateAsync(id, uri =>
                    Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true }), ct), meeting =>
                {
                    Pref.YandexClientId = id;
                    Save();
                    room.Text = "https://telemost.yandex.ru/j/" + meeting;
                    ManualMeeting();
                    Toast("Встреча создана. Подключение ещё не запущено.");
                }, failed: _ => ManualMeeting(), cancelled: ManualMeeting);
            });
        }), "arrow", "soft");
        automatic.AddViews(create, Gap(13));
        var method = new Border();
        var keyHint = Detail("");
        var channel = Select((int)options.Transport, "VP8", "DataChannel · Jitsi", "SEI");
        var fps = Box(options.Frames.ToString(), 3);
        var batch = Box(options.BatchSize.ToString(), 3);
        var flows = Box(options.UdpFlows.ToString(), 5);
        var udp = Switch("Передавать UDP приложений", options.Udp, on => flows.IsEnabled = on);
        flows.IsEnabled = options.Udp;
        var resolver = Box(options.Resolver);
        var ice = Box(options.ServerIceAddress);
        var max = Box(options.MaxPayload.ToString(), 5);
        var statsPort = Box(options.StatsPort.ToString(), 5);
        statsPort.IsEnabled = options.Stats;
        var stats = Switch("Статистика на VPS · только localhost", options.Stats, on => statsPort.IsEnabled = on);
        var interval = Box(options.PingInterval.ToString(), 3);
        var timeout = Box(options.Timeout.ToString(), 3);
        var limit = Box(options.Failures.ToString(), 2);
        var duration = Box(options.SessionMinutes.ToString(), 5);
        var meeting = V(Field("Сервис видеосвязи", service), method, automatic, manual,
            old == null ? Field("Сервер olcRTC", role) : null,
            Field("Название профиля", name), Field("Общий ключ olcRTC", Between(key, newKey.MarginOf(6, 0, 0, 0))).MarginOf(0, 0, 0, 4), keyHint);
        var network = V(Field("Канал WebRTC", channel, "Для Телемоста используется VP8. Перед запуском VPN клиент проверит HTTPS через встречу. Для WB Stream доступны VP8 и SEI."),
            Pair(Field("Кадров в секунду", fps), Field("Размер пакета", batch)),
            Field("DNS самого olcRTC", resolver, "IP и порт сервера разрешения имён, отдельно от DNS адаптера."),
            udp, Gap(8), Field("Потоки UDP", flows, "Если UDP выключен, DNS в туннеле отправляется по TCP."),
            Advanced(V(Field("IPv4 для ICE на VPS", ice, "Пустое поле оставляет автоматический выбор сетевого интерфейса."),
                Field("Размер сообщения, байт", max, "0 — ограничение канала."), stats, Gap(8), Field("Порт статистики", statsPort))));
        var health = V(Field("Интервал проверки связи, с", interval),
            Field("Ожидание ответа, с", timeout), Field("Допустимые пропуски", limit),
            Field("Плановый перезапуск, мин", duration, "0 — не перезапускать сеанс по времени."),
            Note("Сервис не переключается сам. Если встреча закончится, укажите новую ссылку на клиенте и на сервере.", "info"));
        var pane = new Border();
        var modes = new Border();
        void Show(int i)
        {
            pane.Child = i switch
            {
                0 => meeting,
                1 => network,
                _ => health
            };
            modes.Child = Segments(["Встреча", "Сеть", "Связь"], i, Show);
        }
        var next = ActionButton("Продолжить", () => Safe(Proceed), "next");
        void DrawMeeting()
        {
            bool tm = service.SelectedIndex == 0;
            if (tm) channel.SelectedIndex = 0;
            channel.IsEnabled = !tm;
            fps.IsEnabled = batch.IsEnabled = channel.SelectedIndex != 1;
            method.Child = tm ? Segments(["Готовая ссылка", "Создать встречу"], auto ? 1 : 0, i => { auto = i == 1; DrawMeeting(); }).MarginOf(0, 0, 0, 14) : null;
            automatic.ShowIf(tm && auto);
            manual.ShowIf(!tm || !auto);
            roomHelp.Text = service.SelectedIndex switch
            {
                0 => "Например, https://telemost.yandex.ru/j/… . Ссылка на трансляцию не подходит.",
                1 => "Ссылка вида https://meet.example.org/room",
                _ => "Укажите ID комнаты WB Stream."
            };
            bool install = old == null && role.SelectedIndex == 0;
            keyHint.Text = install ? "Сгенерирован отдельный ключ. Установщик настроит обе стороны." :
                "Ключ должен совпадать с сервером. Введите 64 символа в шестнадцатеричном формате.";
            next.Content = install ? "Далее  ·  Выбрать VPS" : old?.Managed == true ? "Обновить встречу на VPS" : "Сохранить профиль";
            if (tm && auto)
                next.Content = "Сначала создайте встречу";
            System.Windows.Automation.AutomationProperties.SetName(next, (string)next.Content);
            next.IsEnabled = !tm || !auto;
        }
        var last = service.SelectedIndex;
        service.SelectionChanged += (_, _) =>
        {
            if (name.Text == ProviderLabels[last])
                name.Text = ProviderLabels[service.SelectedIndex];
            last = service.SelectedIndex;
            room.Text = "";
            auto = false;
            if (last != 1 && channel.SelectedIndex == 1)
                channel.SelectedIndex = 0;
            DrawMeeting();
        };
        role.SelectionChanged += (_, _) => { key.Password = role.SelectedIndex == 0 ? RtcConfig.NewKey() : ""; DrawMeeting(); };
        channel.SelectionChanged += (_, _) => { fps.IsEnabled = batch.IsEnabled = channel.SelectedIndex != 1; };
        refreshMeeting = DrawMeeting;
        Show(0);
        DrawMeeting();
        void Proceed()
        {
            var o = new RtcOptions
            {
                Service = (ServiceKind)service.SelectedIndex,
                Transport = (RtcTransport)channel.SelectedIndex,
                Room = room.Text,
                Key = key.Password,
                Resolver = resolver.Text.Trim(),
                Udp = udp.IsChecked == true,
                Frames = Validate.Number(fps.Text, "Кадры", 1, 120),
                BatchSize = Validate.Number(batch.Text, "Размер пакета", 1, 256),
                UdpFlows = Validate.Number(flows.Text, "UDP", 1, 16384),
                ServerIceAddress = ice.Text.Trim(),
                MaxPayload = Validate.Number(max.Text, "Сообщение", 0, 65535),
                Stats = stats.IsChecked == true,
                StatsPort = Validate.Number(statsPort.Text, "Порт", 1024, 65535),
                PingInterval = Validate.Number(interval.Text, "Интервал", 1, 300),
                Timeout = Validate.Number(timeout.Text, "Ожидание", 1, 300),
                Failures = Validate.Number(limit.Text, "Пропуски", 1, 20),
                SessionMinutes = Validate.Number(duration.Text, "Сеанс", 0, 10080)
            };
            var p = RtcConfig.Create(name.Text, o);
            if (old != null)
            {
                old.Rtc = o;
                old.Alias = p.Name;
                if (old.Managed)
                    Manage(old, HostAction.ReplaceMeeting);
                else
                    Replace(old);
                return;
            }
            if (role.SelectedIndex == 0)
                ChooseServer(new DeployChoice { Engine = Engine.OlcRtc, Name = p.Name, Meeting = o });
            else
            {
                Pref.InitializeNew(p);
                Commit(state => state.Add(p));
                Go(2);
                Toast("Профиль olcRTC сохранён.");
            }
        }
        return Editor(old == null ? "Настроить olcRTC" : "Встреча и канал", V(modes, Gap(15), pane), next);
    }
}
internal static class FieldExtras
{
    internal static TextBox ReadOnlyField(this TextBox value)
    {
        value.IsReadOnly = true;
        value.Foreground = Ink("Muted");
        return value;
    }
}
