using System.Diagnostics;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] ProviderLabels = ["Яндекс Телемост", "Jitsi Meet", "WB Stream"];
    private void OpenTelemost()
    {
        if (Previewing) return;
        Safe(() =>
        {
            using var browser = Process.Start(new ProcessStartInfo("https://telemost.yandex.ru/") { UseShellExecute = true });
        });
    }
    private void NewRtc(bool auto = false)
    {
        Keep(() => MeetingForm(null, auto && DeveloperMode));
    }
    private void EditRtc(Profile p)
    {
        if (VisibleProfile(p)) Keep(() => MeetingForm(p, false));
    }
    private FrameworkElement MeetingForm(Profile? source, bool auto, bool previewGuest = false, Server? cabinetHost = null,
        bool telemost = false, string? initialRoom = null)
    {
        if (!DeveloperMode && (source?.Rtc?.Guest == true || previewGuest))
            throw new ClientException("Связка с WireGuard доступна в режиме разработчика.");
        var old = source == null ? null : Data.Copy(source);
        var options = old?.Rtc ?? new RtcOptions
        {
            Key = RtcConfig.NewKey(),
            Service = telemost || auto || cabinetHost != null || initialRoom != null ? ServiceKind.Telemost : Pref.DefaultService,
            Room = initialRoom ?? "",
            Udp = Pref.DefaultRtcUdp,
            Resolver = Pref.RtcDns
        };
        if (old == null && options.Service == ServiceKind.Telemost)
            RtcConfig.ApplyOlcbox(options, rotate: false);
        auto &= DeveloperMode;
        var name = Box(old?.Title ?? options.ProviderLabel);
        var service = Select((int)options.Service, ProviderLabels);
        var role = Select(0, "Установить на VPS", "Подключить готовый сервер");
        var room = Box(options.Room, 1024);
        var roomHelp = Detail("");
        var linkId = Box(developer && !demo ? Pref.YandexClientId : "", 80);
        var key = Secret(options.Key, 64);
        var newKey = IconButton("refresh", "Создать новый ключ", () => Confirm("Заменить ключ?",
            "После замены ключа обновите обе стороны подключения.", "Заменить", () => key.Password = RtcConfig.NewKey()), "Accent", 19);
        var copyRoom = IconButton("copy", "Скопировать ссылку на встречу", () => Safe(() =>
        {
            var provider = (ServiceKind)service.SelectedIndex;
            var id = RtcConfig.NormalizeRoom(provider, room.Text);
            string link = provider switch
            {
                ServiceKind.Telemost => "https://telemost.yandex.ru/j/" + id,
                ServiceKind.WbStream => "https://stream.wb.ru/meet/" + id,
                _ => id
            };
            CopyPrivateLink(link, "Ссылка на встречу скопирована на 60 секунд.");
        }));
        copyRoom.IsEnabled = room.Text.Length > 0;
        room.TextChanged += (_, _) => copyRoom.IsEnabled = room.Text.Length > 0;
        var browser = ActionButton("Создать встречу в браузере", OpenTelemost, "arrow", "soft").MarginOf(0, 9, 0, 0);
        var manual = V(Field("Ссылка участника или ID", Between(ProtectedImport(room), copyRoom.MarginOf(6, 0, 0, 0))).MarginOf(0, 0, 0, 4),
            roomHelp, demo ? null : browser, Gap(12));
        var created = Detail("Создастся встреча без комнаты ожидания. Присоединиться сможет любой, у кого есть ссылка.", "Warn");
        var automatic = !DeveloperMode ? V() : demo ? V(Note("В этом окне можно попробовать создать профиль с вымышленным ID встречи. Вход в Яндекс и создание встречи отключены."), Gap(12)) : V(Field("Client ID приложения Яндекс OAuth", linkId, "Для приложения нужно право " + Telemost.Scope + "."),
            Detail("Адрес возврата"), Between(Box(Telemost.Callback).ReadOnlyField().MarginOf(0, 5, 0, 5),
                IconButton("copy", "Скопировать адрес возврата", () => Safe(() =>
                    CopyPrivateLink(Telemost.Callback, "Адрес возврата скопирован на 60 секунд."))).MarginOf(6, 0, 0, 0)),
            Detail("Оставьте этот адрес. При регистрации приложения в Яндекс OAuth укажите его целиком, включая последний слеш. Для готовой встречи OAuth не нужен."),
            Gap(10), created, Gap(10));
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
            if (!developer || Previewing) return;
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
        if (DeveloperMode) automatic.AddViews(create, Gap(13));
        var method = new Border();
        var keyHint = Detail("");
        RtcTransport[] channels = [];
        var channel = Select(0, "VP8");
        RtcTransport SelectedChannel() => channel.SelectedIndex >= 0 && channel.SelectedIndex < channels.Length
            ? channels[channel.SelectedIndex] : RtcTransport.Vp8;
        void SetChannels()
        {
            var provider = (ServiceKind)service.SelectedIndex;
            channels = provider == ServiceKind.Jitsi
                ? [RtcTransport.Vp8, RtcTransport.DataChannel, RtcTransport.Sei]
                : [RtcTransport.Vp8, RtcTransport.Sei];
            // Legacy video and DataChannel profiles must remain editable without
            // silently changing the transport on an otherwise unrelated edit.
            if (old != null && !options.Guest && options.Service == provider && !channels.Contains(options.Transport))
                channels = [.. channels, options.Transport];
            channel.ItemsSource = channels.Select(c => c switch
            {
                RtcTransport.Vp8 => "VP8", RtcTransport.Sei => "SEI", RtcTransport.DataChannel => "DataChannel",
                RtcTransport.VideoTile => "Video · Tile", _ => "Video · QR"
            }).ToArray();
            channel.SelectedIndex = options.Service == provider ? Math.Max(Array.IndexOf(channels, options.Transport), 0) : 0;
        }
        SetChannels();
        var wires = Data.Profiles.Where(GuestChannel.Eligible)
            .Where(w => old == null || w.Id == options.WireProfileId && w.ServerId == old.ServerId).ToArray();
        var picker = Select(0, wires.Length == 0 ? ["Нет доступных профилей"] :
            wires.Select(w => $"{Friendly(w)}  ·  UDP {w.Port}").ToArray());
        picker.IsEnabled = old == null && wires.Length > 0;
        var guest = Switch("Телемост + WireGuard  ·  тестовый режим", options.Guest || previewGuest, _ => refreshMeeting?.Invoke());
        guest.IsEnabled = old == null;
        if (options.Guest) service.IsEnabled = false;
        bool ViaGuest() => DeveloperMode && service.SelectedIndex == 0 && guest.IsChecked == true;
        var guestField = V(guest, Gap(8));
        var linked = V(Field("WireGuard на VPS", picker, "Два гостя подключаются по ссылке. Понадобится отдельная служба на том же VPS. Камера и микрофон не используются."),
            wires.Length > 0 ? null : V(
                Detail(old == null ? "Для начала установите обычный WireGuard из клиента." : "Верните связанный профиль WireGuard из архива.", "Warn"), Gap(10),
                old == null ? ActionButton("Установить WireGuard", () => NewWire(Engine.WireGuard), "plus", "soft") : null, Gap(10)));
        var roleField = Field("Сервер olcRTC", role);
        var mediaFps = Box(options.Guest ? options.Frames.ToString() : "30", 2);
        var mediaBatch = Box(options.Guest ? options.BatchSize.ToString() : "8", 2);
        var guestNetwork = V(Pair(Field("Кадры в секунду", mediaFps, "10–60"), Field("Размер пакета", mediaBatch, "1–16")),
            Note("WireGuard использует MTU 1280. Пакеты идут через встречу без прямого подключения к UDP-порту VPS. Поддерживаются TCP и UDP.", "lock", "Accent", "Tint"));
        var guestHealth = V(Note("Перед включением адаптера клиент проверит передачу крупного пакета и HTTPS. Если гость перестанет отвечать, канал закроется. Настройки повторного подключения действуют для всего сеанса.", "info"));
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
        var meeting = V(old == null && !auto && cabinetHost == null
                ? Row("Импорт olcRTC", "Ссылка, QR-код, текст или файл", () => Keep(() => ImportMeeting()), "link", "line").MarginOf(0, 0, 0, 12) : null,
            Field("Сервис видеосвязи", service), DeveloperMode ? guestField : null,
            DeveloperMode ? linked : null, method, DeveloperMode ? automatic : null, manual,
            roleField, Field("Название профиля", name),
            Field("Ключ подключения", Between(key, newKey.MarginOf(6, 0, 0, 0))).MarginOf(0, 0, 0, 4), keyHint);
        var preset = ActionButton("Применить параметры olcbox", () => Safe(() =>
        {
            var template = new RtcOptions { Transport = SelectedChannel() };
            RtcConfig.ApplyOlcbox(template, rotate: true);
            fps.Text = template.Frames.ToString();
            batch.Text = template.BatchSize.ToString();
            interval.Text = template.PingInterval.ToString();
            timeout.Text = template.Timeout.ToString();
            limit.Text = template.Failures.ToString();
            duration.Text = template.SessionMinutes.ToString();
            Toast("60 кадров/с · пакет 64 · сеанс 6 ч. Сохраните изменения и переподключитесь.");
        }), "refresh", "soft").MarginOf(0, 0, 0, 12);
        void UpdateChannel()
        {
            fps.IsEnabled = SelectedChannel() != RtcTransport.DataChannel;
            batch.IsEnabled = SelectedChannel() is RtcTransport.Vp8 or RtcTransport.Sei;
            preset.ShowIf(service.SelectedIndex == (int)ServiceKind.Telemost && batch.IsEnabled);
        }
        var network = V(Field("Канал WebRTC", channel, "Канал должен совпадать с сервером. Перед запуском VPN клиент проверит HTTPS через встречу."),
            Pair(Field("Кадров в секунду", fps), Field("Размер пакета", batch)),
            preset,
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
                1 => ViaGuest() ? guestNetwork : network,
                _ => ViaGuest() ? guestHealth : health
            };
            modes.Child = Segments(["Встреча", "Сеть", "Связь"], i, Show);
        }
        var next = ActionButton("Продолжить", () => Safe(Proceed), "next");
        void DrawMeeting()
        {
            bool tm = service.SelectedIndex == 0;
            bool useGuest = ViaGuest();
            guestField.ShowIf(DeveloperMode && cabinetHost == null && tm && (old == null || options.Guest));
            linked.ShowIf(useGuest);
            roleField.ShowIf(old == null && !useGuest);
            if (old == null && useGuest && name.Text == ProviderLabels[0]) name.Text = "Телемост + WireGuard";
            if (old == null && !useGuest && name.Text == "Телемост + WireGuard") name.Text = ProviderLabels[service.SelectedIndex];
            if (useGuest && old == null && role.SelectedIndex != 0) role.SelectedIndex = 0;
            UpdateChannel();
            method.Child = tm && DeveloperMode ? Segments(["Готовая ссылка", demo ? "Пример встречи" : "Яндекс ID"], auto ? 1 : 0, i => { auto = i == 1; DrawMeeting(); }).MarginOf(0, 0, 0, 14) : null;
            automatic.ShowIf(tm && auto && DeveloperMode);
            browser.ShowIf(tm && !demo);
            manual.ShowIf(!tm || !auto);
            roomHelp.Text = service.SelectedIndex switch
            {
                0 => "Вставьте ссылку вида https://telemost.yandex.ru/j/… или номер встречи. Ссылка на трансляцию не подходит.",
                  1 => "Jitsi Meet можно развернуть самостоятельно. Вставьте полную ссылку, например https://meet.example.org/room.",
                  _ => "Вставьте ID комнаты или ссылку https://stream.wb.ru/meet/… . Для WB Stream используйте VP8 или SEI."
            };
            bool install = old == null && role.SelectedIndex == 0;
            keyHint.Text = install && tm && !useGuest ?
                "Ваш профиль станет владельцем встречи. В кабинете VPS можно выдать каждому участнику личный ключ." :
                install ? "Сгенерирован отдельный ключ. Установщик настроит обе стороны." :
                "Ключ должен совпадать с сервером. Введите 64 символа в шестнадцатеричном формате.";
            next.Content = install ? "Далее  ·  Выбрать VPS" : old?.Managed == true ? "Обновить встречу на VPS" : "Сохранить профиль";
            if (install && cabinetHost != null) next.Content = "Далее  ·  SSH";
            if (useGuest && old == null) next.Content = "Далее  ·  VPS профиля WireGuard";
            if (tm && auto)
                next.Content = "Сначала создайте встречу";
            System.Windows.Automation.AutomationProperties.SetName(next, (string)next.Content);
            next.IsEnabled = (!tm || !auto) && (!useGuest || wires.Length != 0);
        }
        var last = service.SelectedIndex;
        service.SelectionChanged += (_, _) =>
        {
            if (name.Text == ProviderLabels[last])
                name.Text = ProviderLabels[service.SelectedIndex];
            last = service.SelectedIndex;
            room.Text = "";
            auto = false;
            SetChannels();
            DrawMeeting();
        };
        role.SelectionChanged += (_, _) => { key.Password = role.SelectedIndex == 0 ? RtcConfig.NewKey() : ""; DrawMeeting(); };
        channel.SelectionChanged += (_, _) => UpdateChannel();
        refreshMeeting = DrawMeeting;
        Show(0);
        DrawMeeting();
        void Proceed()
        {
            var peer = ViaGuest() ? wires.ElementAtOrDefault(picker.SelectedIndex) ??
                throw new ClientException("Сначала установите WireGuard на VPS.") : null;
            var o = peer != null ? new RtcOptions
            {
                Service = ServiceKind.Telemost, Transport = RtcTransport.TelemostWireGuard,
                Room = room.Text, Key = key.Password, Udp = true, WireProfileId = peer.Id, WirePort = peer.Port,
                Frames = Validate.Number(mediaFps.Text, "Кадры", 10, 60),
                BatchSize = Validate.Number(mediaBatch.Text, "Размер пакета", 1, 16)
            } : new RtcOptions
            {
                Service = (ServiceKind)service.SelectedIndex,
                Transport = SelectedChannel(),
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
            if (peer != null)
            {
                var server = Data.Servers.Single(s => s.Id == peer.ServerId);
                var choice = new DeployChoice { Engine = Engine.OlcRtc, Name = p.Name, Meeting = o, GuestWire = Data.Copy(peer) };
                UseHost(server, choice);
            }
            else if (role.SelectedIndex == 0)
            {
                var choice = new DeployChoice { Engine = Engine.OlcRtc, Name = p.Name, Meeting = o };
                if (cabinetHost == null) ChooseServer(choice);
                else UseHost(cabinetHost, choice);
            }
            else
            {
                Pref.InitializeNew(p);
                Commit(state => state.Add(p));
                Go(2);
                Toast("Профиль olcRTC сохранён.");
            }
        }
        return Editor(old == null ? "Настроить WebRTC" : "Встреча и канал", V(modes, Gap(15), pane), next);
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
