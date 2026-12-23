using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] AccessNames = ["Адаптер Windows · TUN", "Системный прокси Windows", "Локальный SOCKS5 + HTTP"];
    private static readonly string[] Modes = ["Весь трафик через VPN", "Всё, кроме выбранного", "Только выбранное"];
    private static readonly string[] Protection = ["Выборочная защита", "Строгая защита", "Отключена"];
    private static readonly string[] Strategies = ["AsIs", "IPIfNonMatch", "IPOnDemand"];
    private static readonly string[] DnsKinds = ["UseIP", "UseIPv4", "UseIPv6"];

    private void EditProfile(Profile item)
    {
        if (!VisibleProfile(item)) return;
        var edits = new ProfileEdits(item);
        Push(() => ProfilePage(item.Id, edits));
    }
    private void Replace(Profile draft, string message = "Настройки сохранены.")
    {
        Commit(state =>
        {
            int idx = state.Profiles.FindIndex(p => p.Id == draft.Id);
            if (idx < 0)
                throw new ClientException("Этот профиль больше не существует.");
            state.Profiles[idx] = draft;
        });
        Back();
        Toast(draft.Id == session.ProfileId && session.RunningRequest?.PendingChanges(Data) == true
            ? "Сохранено. Переподключитесь, чтобы применить изменения." : message);
    }

    private sealed class ProfileEdits(Profile original)
    {
        internal string Title = original.Title, City = original.City, Region = original.Region, Notes = original.Notes;
        internal bool Favorite = original.Favorite;
        internal AccessMode Access = original.Access;
        internal int Pane;
    }

    private FrameworkElement ProfilePage(Guid id, ProfileEdits edits)
    {
        var p = Data.Profiles.Single(x => x.Id == id);
        var draft = Data.Copy(p);
        var name = Box(edits.Title, 128);
        var fav = Switch("Избранное", edits.Favorite);
        var region = Select(Regions.Keys.ToList().IndexOf(edits.Region), Regions.Values.ToArray());
        var city = Box(edits.City, 70);
        var notes = Box(edits.Notes, 1500, true);
        notes.Height = 70;
        var access = Select((int)edits.Access, AccessNames);
        name.TextChanged += (_, _) => edits.Title = name.Text;
        fav.Checked += (_, _) => edits.Favorite = true;
        fav.Unchecked += (_, _) => edits.Favorite = false;
        region.SelectionChanged += (_, _) => edits.Region = Regions.Keys.ElementAt(region.SelectedIndex);
        city.TextChanged += (_, _) => edits.City = city.Text;
        notes.TextChanged += (_, _) => edits.Notes = notes.Text;
        access.SelectionChanged += (_, _) => edits.Access = (AccessMode)access.SelectedIndex;
        var description = Detail("");
        void Coverage() => description.Text = access.SelectedIndex switch
        {
            0 => "Трафик Windows через виртуальный адаптер. При запуске Windows запросит повышение прав.",
            1 => "Системный прокси применяется только в программах, которые его поддерживают. Защита при обрыве недоступна.",
            _ => $"Для программ с ручной настройкой прокси. Адрес 127.0.0.1:{Pref.LocalPort}. Остальная система выходит напрямую."
        };
        access.SelectionChanged += (_, _) => Coverage();
        Coverage();
        var summary = Between(V(Txt(Friendly(p), 16, "Ink", true), Gap(2), Txt(Summary(p), 12, "Muted")), Badge(p.TypeLabel), Mark(p).MarginOf(0, 0, 10, 0));
        var metadata = V(Field("Название профиля", name), fav, Gap(12), Pair(Field("Страна", region), Field("Город", city)),
            Field("Заметка", notes));
        var policy = Data.Policy(p);
        var routes = Row("Маршрутизация", (p.CustomRules == null ? "Общие правила" : "Свои правила") + " · " + (policy.HasLists ? policy.ListSummary : Modes[(int)policy.Mode]),
            () => OpenRules(id), "routes", "line");
        var network = V(Field("Режим подключения", access).MarginOf(0, 0, 0, 5), description, Gap(13),
            Row("DNS и параметры сети", p.DnsHttps != "" ? "DNS over HTTPS" : p.SplitDns != "" ? "Раздельный DNS" : p.Dns.Length == 0 ? "По умолчанию" : p.Dns, () => Push(() => NetworkPage(id)), "globe", "line"), Gap(7), routes,
            Gap(7), Row(p.Engine switch
            {
                Engine.Xray => "Параметры Xray",
                Engine.OlcRtc => "Встреча и канал",
                _ => "Интерфейс и пиры"
            },
                p.Engine switch
                {
                    Engine.Xray => "Транспорт, TLS, фрагментация и Mux",
                    Engine.OlcRtc when p.Rtc?.Guest == true => "Телемост, WireGuard и параметры видео",
                    Engine.OlcRtc => "Сервис, UDP, liveness и ICE",
                    _ => "Endpoint, AllowedIPs и ключи"
                },
                () => { if (p.Engine == Engine.OlcRtc) EditRtc(p); else Push(() => p.Engine == Engine.Xray ? XrayPage(id) : WirePage(id)); }, TabIcons[p.Tab], "line"));
        if (p.ServerId is { } serverId && Data.Servers.FirstOrDefault(x => x.Id == serverId) is { } host)
        {
            network.AddViews(Gap(7), Row("VPS · " + host.Name, "Отпечаток SSH, смена адреса", () => Keep(() => HostForm(host)), "node", "line"));
            if (p.Managed)
            {
                string last = p.ServiceLastChecked is { } when ?
                    (p.ServiceRunning ? "Работала" : "Была остановлена") + "  ·  " + when.ToLocalTime().ToString("dd.MM.yyyy HH:mm") :
                    "Статус ещё не проверяли";
                network.AddViews(Gap(13), Caption("Служба на VPS"), Detail(last), Gap(8),
                    Pair(ActionButton("Статус", () => Manage(p, HostAction.Status), "info", "soft"),
                        ActionButton("Перезапуск", () => Manage(p, HostAction.Restart), "refresh", "soft")), Gap(7),
                    Pair(ActionButton("Запустить", () => Manage(p, HostAction.Start), "power", "soft"),
                        ActionButton("Остановить", () => Manage(p, HostAction.Stop), style: "danger")));
            }
        }
        var actions = V(Row("Проверить конфигурацию", "Локальная проверка ядром без подключения", () => CheckProfile(p), "check", "line"), Gap(7),
            Row("Создать копию", p.Rtc?.Guest == true ? "Та же встреча и профиль WireGuard без управления службой" :
                "Отдельный профиль без привязки к службе на VPS и подписке", () => Clone(p), "copy", "line"));
        if (p.SubscriptionId is { } sub)
            actions.AddViews(Gap(7), Row("Открыть подписку", Data.Subscriptions.Single(s => s.Id == sub).Name,
            () => Push(() => EditSource(sub)), "link", "line"));
        if (p.Tab == 1)
            actions.AddViews(Gap(7), Row("Экспорт .conf", "Файл содержит закрытые ключи", () => ExportWire(p), "file", "line"));
        if (p.Tab is 0 or 1 && !p.PendingInstall && !p.Archived)
            actions.AddViews(Gap(7), Row("QR-код профиля", "Перенос на другое устройство",
                () => Confirm("Показать QR-код?", "В коде будут данные доступа к этому узлу. Не показывайте его посторонним.",
                    "Показать", () => ShowQr(p.TypeLabel, p.Tab == 1 ? WireConfig.Parse(p.Payload).Write() : p.Payload)), "qr", "line"));
        if (p.Rtc is { Guest: false } && !p.PendingInstall && p.PendingMeeting == null && !p.Archived)
            actions.AddViews(Gap(7), Row("Поделиться подключением", p.Managed ? "Выдать личный ключ или перенести профиль" :
                "Ссылка olcrtc://, текст или файл", () => ShareMeeting(p), "link", "line"));
        if (p.Engine == Engine.OlcRtc)
            actions.AddViews(Gap(7), Row("Проверить канал HTTPS", "Проверка через встречу без смены маршрутов Windows", () => Safe(() => CheckMeeting(p)), "globe", "line"),
                Gap(7), Row("Экспорт для сервера", p.Rtc?.Guest == true ? "Настройки гостя Телемоста с ключом встречи" :
                    "Конфигурация olcRTC с ключом встречи", () => ExportRtc(p), "file", "line"));
        actions.AddViews(Gap(15), ActionButton(p.Archived ? "Восстановить" : "Переместить в архив", () =>
        {
            Commit(state =>
            {
                var item = state.Profiles.Single(x => x.Id == id);
                item.ArchivedByUser = item.Archived = !p.Archived;
            });
            Go(p.Tab);
            Toast(p.Archived ? "Профиль восстановлен." : "Профиль в архиве.");
        }, "folder", "soft"), Gap(8), ActionButton("Удалить профиль", () => DeleteProfile(p), "remove", "danger"));
        var content = new Border();
        var segment = new Border();
        var panes = new[] { network, metadata, actions };
        void Show(int i)
        {
            edits.Pane = i;
            content.Child = panes[i];
            segment.Child = Segments(["Подключение", "Профиль", "Действия"], i, Show);
        }
        Show(edits.Pane);
        void SaveForm()
        {
            string newName = Validate.Text(name.Text, "Название");
            draft.Alias = newName == p.Name ? "" : newName;
            draft.Favorite = fav.IsChecked == true;
            draft.City = string.IsNullOrWhiteSpace(city.Text) ? "" : Validate.Text(city.Text, "Город", 70);
            draft.Region = Regions.Keys.ElementAt(region.SelectedIndex);
            draft.Notes = notes.Text.Trim();
            draft.Access = (AccessMode)access.SelectedIndex;
            Replace(draft);
        }
        var fields = V(p.PendingMeeting != null ? Note("Смена встречи не подтверждена. Нажмите «Статус», чтобы сверить конфигурацию с VPS.", "info", "Warn", "WarnTint").MarginOf(0, 0, 0, 10) : null,
            p.PendingInstall ? Note("Статус установки не подтверждён. Проверьте службу на VPS.", "info", "Warn", "WarnTint").MarginOf(0, 0, 0, 10) : null,
            p.Id == session.ProfileId ? Note("Настройки соединения изменятся после переподключения.").MarginOf(0, 0, 0, 10) : null,
            Card(summary), Gap(14), segment, Gap(14), content);
        return Editor("Профиль", fields, ActionButton("Сохранить", () => Safe(SaveForm), "check"), region: Region(p));
    }
    private void Clone(Profile p)
    {
        var copy = Data.Copy(p);
        copy.Id = Guid.NewGuid();
        copy.Alias = Friendly(p) + " · копия";
        copy.SubscriptionId = null;
        if (copy.Rtc?.Guest != true) copy.ServerId = null;
        copy.Managed = copy.PendingInstall = copy.UseServerAddress = copy.ArchivedByUser = copy.Archived = copy.Favorite = false;
        copy.Created = DateTimeOffset.UtcNow;
        copy.SourceId = "";
        copy.ServiceDigest = "";
        copy.PendingMeeting = null;
        copy.ServiceLastChecked = null;
        copy.ServiceRunning = false;
        Commit(s => s.Add(copy));
        Go(copy.Tab);
        EditProfile(copy);
    }
    private void DeleteProfile(Profile p) => Confirm("Удалить профиль?",
        Data.Profiles.Any(x => x.Rtc?.WireProfileId == p.Id) ?
        "Связанные профили Телемоста перестанут подключаться. Службы на VPS останутся. Сохраните резервную копию перед удалением ключа или переместите профиль в архив." : p.Managed ?
        "Будет удалена клиентская конфигурация с ключом. Служба на VPS останется. Перед удалением сохраните резервную копию." :
        "Конфигурация будет удалена с устройства. Узлы из подписки могут вернуться после обновления.", "Удалить", () =>
        {
            Commit(s => s.Profiles.RemoveAll(x => x.Id == p.Id));
            Go(p.Tab);
        }, true);

    private void ExportWire(Profile p) => Confirm("Экспорт ключей", "Файл .conf будет содержать закрытый ключ и настройки пиров в открытом виде. Храните его в защищённом месте.", "Экспорт", () =>
        WriteConfig(p.TunnelName + ".conf", "WireGuard|*.conf", WireConfig.Parse(p.Payload).Write()), true);
    private void ExportRtc(Profile p) => Confirm("Экспорт ключа встречи", "Серверный файл содержит общий ключ и идентификатор встречи. Не отправляйте его посторонним.", "Экспорт", () =>
        WriteConfig(p.TunnelName + (p.Rtc!.Guest ? "-telemost.json" : ".yaml"),
            p.Rtc.Guest ? "JSON|*.json" : "YAML|*.yaml", RtcConfig.Build(p.Rtc)), true);
    private void WriteConfig(string name, string filter, string text)
    {
        if (Previewing)
        {
            DemoInfo();
            return;
        }
        var dialog = new SaveFileDialog { FileName = name, Filter = filter, OverwritePrompt = true, AddExtension = true };
        if (dialog.ShowDialog(this) != true)
            return;
        File.WriteAllText(dialog.FileName, text.Replace("\r\n", "\n"), new UTF8Encoding(false));
        Toast("Файл сохранён.");
    }
    private void CheckMeeting(Profile p)
    {
        if (p.PendingInstall || p.PendingMeeting != null)
            throw new ClientException("Сначала проверьте статус службы на VPS.");
        if (session.Busy)
            throw new ClientException("Перед проверкой встречи отключите текущий сеанс.");
        var meeting = Data.Copy(p);
        var wire = GuestChannel.Resolve(Data, meeting);
        var target = p.Managed || wire != null ? Data.Servers.Single(s => s.Id == p.ServerId).Address : "";
        Confirm("Проверить канал встречи?",
            "Клиент проверит внешний IP через Cloudflare (1.1.1.1). Если ответ не придёт, он проверит HTTPS через Google (код 204). Оба запроса пойдут только через встречу. " +
            "Адаптер, DNS и прокси Windows останутся без изменений. Проверка не применяет правила маршрутизации.",
            "Проверить", () => Work("Проверяю передачу HTTPS через встречу…", async ct =>
            {
                var bridge = TransportHost.NewBridge(0);
                await using var worker = new TransportHost(kit);
                await worker.StartRtc(meeting, bridge, ct, wire);
                try
                {
                    var observed = await ExitCheck.ReadAsync(bridge, ct);
                    if (!worker.MeetingReady)
                        throw new ClientException("Канал встречи закрылся во время проверки.");
                    if (!System.Net.IPAddress.TryParse(target, out var expected))
                        return "HTTPS через встречу работает. Адрес выхода не сверялся.";
                    if (!observed.Equals(expected))
                        throw new ClientException("HTTPS работает, но внешний IP отличается от адреса VPS. Проверьте NAT и маршрут.");
                    return "HTTPS через встречу работает. Внешний IP совпал с VPS.";
                }
                catch (Exception e) when (!ct.IsCancellationRequested &&
                    e is HttpRequestException or OperationCanceledException or IOException or InvalidDataException)
                {
                    try
                    {
                        if (worker.MeetingReady && await ExitCheck.NoContentAsync(bridge, ct) && worker.MeetingReady)
                            return "Google ответил через встречу. Проверить внешний IP у Cloudflare не удалось.";
                    }
                    catch (Exception alternate) when (!ct.IsCancellationRequested &&
                        alternate is HttpRequestException or OperationCanceledException or IOException or InvalidDataException) { }
                    ct.ThrowIfCancellationRequested();
                    throw new ClientException(worker.MeetingReady
                        ? "SOCKS5 открыт. Ни Cloudflare, ни Google не подтвердили передачу HTTPS через встречу."
                        : "Канал встречи закрылся во время проверки.");
                }
            }, message => { Log(message); Toast(message); }));
    }

    private void CheckProfile(Profile p)
    {
        p = Data.EffectiveProfile(p);
        var policy = Data.Copy(Data.Policy(p));
        var settings = Data.Copy(Pref);
        Work("Проверяю локальную конфигурацию…", async ct =>
        {
            var bridge = p.Engine == Engine.OlcRtc ? LocalBridge.Ephemeral(settings.LocalPort == 18081 ? 18082 : 18081) : null;
            string cfg = XrayConfig.Build(p, settings, policy, bridge, kit.Location(CoreKit.MeetingFile(p)));
            if (p.Access == AccessMode.Adapter)
                using (kit.OpenVerified(CoreKit.Wintun))
                {
                }
            if (bridge != null)
            {
                _ = RtcConfig.Build(p.Rtc!, bridge);
                using (kit.OpenVerified(CoreKit.MeetingFile(p)))
                {
                    if (GuestChannel.Resolve(Data, p) is { } wire)
                    {
                        var inner = GuestChannel.Build(p, wire, bridge, 18083);
                        await kit.ValidateAsync(Engine.WireGuard, inner.Json, ct);
                    }
                }
            }
            await kit.ValidateAsync(p.Engine, cfg, ct);
            return true;
        }, _ => { Log("Локальная проверка конфигурации пройдена."); Toast("Ядро приняло конфигурацию. Сеть не использовалась."); }, true);
    }
    private FrameworkElement NetworkPage(Guid id)
    {
        var draft = Data.Copy(Data.Profiles.Single(x => x.Id == id));
        var dns = Box(draft.Dns, 440);
        var mtu = Box(draft.Mtu?.ToString() ?? "", 5);
        var rule = Select(Array.IndexOf(Strategies, draft.DomainStrategy), "Без разрешения IP · AsIs", "Если не совпало · IPIfNonMatch", "По запросу · IPOnDemand");
        var query = Select(Array.IndexOf(DnsKinds, draft.QueryStrategy), "IPv4 и IPv6", "Только IPv4", "Только IPv6");
        var tcp = Switch("Запросы DNS по TCP", draft.UseTcpDns);
        var noCache = Switch("Отключить кэш DNS ядра", draft.DisableDnsCache);
        var timeout = Box(draft.DnsTimeout.ToString(), 2);
        var https = Box(draft.DnsHttps, 1024);
        var zones = Box(draft.SplitDns, 20000, true);
        var extra = Advanced(V(
            Field("DNS over HTTPS", https, "Адрес вида https://dns.example.org/dns-query. Оставьте пустым для обычного DNS."),
            Field("Раздельный DNS", zones, "Одна зона на строку, например corp.example.org = 10.77.0.1. Поддомены входят в зону. При ошибке другой сервер не используется."),
            Field("Ожидание ответа DNS, с", timeout, "От 1 до 30 секунд."), noCache, Gap(10),
            Note("В режиме адаптера DoH и раздельный DNS обрабатывают запросы A и AAAA на порту 53. Для остальных типов ответ пустой. В режиме прокси настройки действуют только на запросы ядра.")),
            "DNS over HTTPS и раздельный DNS");
        var recovery = Switch("DNS при восстановлении Телемоста", draft.GuestRecoveryDns);
        var sniff = Switch("Распознавать HTTP, TLS и QUIC", draft.SniffRoutes);
        var routeOnly = Switch("Использовать имя только для правил", draft.RouteOnly);
        var quic = Switch("Блокировать UDP на порту 443", draft.BlockQuic);
        var form = V(Field("DNS профиля", dns, "Адреса через запятую. Если пусто, используется " + Pref.DefaultDns + "."),
            Field("MTU", mtu, "Пустое поле оставляет стандартное значение."), Field("Семейство адресов DNS", query), tcp,
            Gap(8), extra, draft.Rtc?.Guest == true ? V(Gap(12), recovery, Gap(5),
                Note("При обрыве с активной защитой гость запрашивает только имена серверов Яндекса через HTTPS у 1.1.1.1. Работает при стандартном DNS и автоподключении.")) : Gap(0),
            Gap(14), Caption("Распознавание трафика"), Field("Поиск домена для IP-правил", rule),
            sniff, Gap(6), routeOnly, Gap(6), quic, Gap(10), Note("При наличии доменных правил будет включено распознавание имён. Зашифрованные имена и программы с собственным DNS могут ограничивать точность."));
        void Apply()
        {
            draft.Dns = string.IsNullOrWhiteSpace(dns.Text) ? "" : string.Join(", ", Validate.Dns(dns.Text));
            draft.Mtu = string.IsNullOrWhiteSpace(mtu.Text) ? null : Validate.Number(mtu.Text, "MTU", Pref.UseIPv6 ? 1280 : 576, 9000);
            draft.DomainStrategy = Strategies[rule.SelectedIndex];
            draft.QueryStrategy = DnsKinds[query.SelectedIndex];
            draft.UseTcpDns = tcp.IsChecked == true;
            draft.GuestRecoveryDns = recovery.IsChecked == true;
            draft.SniffRoutes = sniff.IsChecked == true;
            draft.RouteOnly = routeOnly.IsChecked == true;
            draft.BlockQuic = quic.IsChecked == true;
            draft.DisableDnsCache = noCache.IsChecked == true;
            draft.DnsTimeout = Validate.Number(timeout.Text, "Ожидание DNS", 1, 30);
            draft.DnsHttps = https.Text.Trim();
            draft.SplitDns = zones.Text.Trim();
            DnsPlan.Check(draft, Pref);
            if (draft.Tab == 1)
            {
                var cfg = WireConfig.Parse(draft.Payload);
                if (draft.Mtu != null)
                    cfg.Interface["MTU"] = draft.Mtu.Value.ToString();
                else
                    cfg.Interface.Remove("MTU");
                var suffixes = Validate.List(cfg.Interface.GetValueOrDefault("DNS", ""))
                    .Where(x => !System.Net.IPAddress.TryParse(x, out _));
                string combined = string.Join(", ", Validate.List(draft.Dns).Concat(suffixes));
                if (combined != "")
                    cfg.Interface["DNS"] = combined;
                else
                    cfg.Interface.Remove("DNS");
                draft.Payload = WireConfig.Parse(cfg.Write()).Write();
            }
            Replace(draft);
        }
        return Editor("DNS и сеть", form, ActionButton("Сохранить", () => Safe(Apply), "check"), draft.Title);
    }
    private FrameworkElement XrayPage(Guid id)
    {
        var p = Data.Copy(Data.Profiles.Single(x => x.Id == id));
        var root = JsonNode.Parse(p.Payload)!.AsObject();
        var stream = root["streamSettings"]!.AsObject();
        var network = stream["network"]!.ToString();
        var secure = stream["security"]!.ToString();
        bool editable = p.SubscriptionId == null;
        var fields = V(Card(Between(Txt($"{p.TypeLabel}  ·  {network.ToUpperInvariant()}", 14, "Ink", true), Badge(secure.ToUpperInvariant()))), Gap(12));
        if (!editable)
            fields.AddViews(Note("Параметры узла обновляет подписка. Для изменения адреса и транспорта создайте независимую копию профиля."), Gap(12));
        var host = Box(p.Host);
        var port = Box(p.Port.ToString(), 5);
        var settings = root["settings"]!.AsObject();
        var main = V(Columns(Field("Адрес сервера", host).MarginOf(0, 0, 10, 0), Field("Порт", port), 0, 100));
        var edits = new List<Action>();
        void Property(JsonObject obj, string key, string title, bool hidden = false)
        {
            string value = obj[key]?.ToString() ?? "";
            if (hidden)
            {
                var password = Secret(value);
                main.Children.Add(Field(title, password));
                edits.Add(() => obj[key] = password.Password);
            }
            else
            {
                var box = Box(value, 4096);
                main.Children.Add(Field(title, box));
                edits.Add(() => { if (box.Text.Length > 0) obj[key] = box.Text.Trim(); else obj.Remove(key); });
            }
        }
        if (settings.ContainsKey("id"))
            Property(settings, "id", "UUID или ID", true);
        if (settings.ContainsKey("password"))
            Property(settings, "password", "Пароль узла", true);
        if (settings.ContainsKey("method"))
            Property(settings, "method", "Алгоритм Shadowsocks");
        if (p.Protocol == "vless")
            Property(settings, "flow", "Flow");
        if (stream[secure + "Settings"] is JsonObject sec)
        {
            Property(sec, "serverName", "Имя сервера · SNI");
            if (network != "hysteria")
                Property(sec, "fingerprint", "Отпечаток TLS");
            if (secure == "reality")
            {
                Property(sec, "password", "Публичный ключ REALITY", true);
                Property(sec, "shortId", "Short ID", true);
                Property(sec, "spiderX", "SpiderX");
                Property(sec, "mldsa65Verify", "Дополнительная проверка REALITY · ML-DSA-65", true);
            }
            if (secure == "tls")
            {
                var alpn = Box(sec["alpn"] is JsonArray a ? string.Join(", ", a.Select(x => x?.ToString())) : "");
                main.AddViews(Field("ALPN", alpn, "Через запятую, например h2, http/1.1."));
                edits.Add(() => { if (alpn.Text.Trim() == "") sec.Remove("alpn"); else sec["alpn"] = JsonSerializer.SerializeToNode(Validate.List(alpn.Text)); });
            }
        }
        if (stream[network + "Settings"] is JsonObject transport)
        {
            if (network is "ws" or "xhttp" or "httpupgrade")
            {
                Property(transport, "path", "Путь");
                Property(transport, "host", "Host");
            }
            if (network == "grpc")
            {
                Property(transport, "serviceName", "Сервис gRPC");
                Property(transport, "authority", "Authority");
            }
            if (network == "xhttp")
            {
                var modes = new[] { "auto", "packet-up", "stream-up", "stream-one" };
                var mode = Select(Math.Max(0, Array.IndexOf(modes, transport["mode"]?.ToString())), modes);
                main.AddViews(Field("Режим XHTTP", mode));
                edits.Add(() => transport["mode"] = modes[mode.SelectedIndex]);
                var xmux = transport["xmux"]?.AsObject() ?? new JsonObject();
                var bounds = V(Detail("Пустое поле оставляет значение ядра. Диапазон указывается через дефис, например 10-25."), Gap(12));
                void Limit(JsonObject scope, string field, string label, string hint)
                {
                    var value = Box(scope[field]?.ToString() ?? "", 22);
                    bounds.AddViews(Field(label, value, hint));
                    edits.Add(() =>
                    {
                        if (value.Text.Trim() == "")
                            scope.Remove(field);
                        else
                            scope[field] = value.Text.Trim();
                    });
                }
                Limit(transport, "scMaxEachPostBytes", "Размер POST, байт", "До 16 МБ.");
                Limit(transport, "scMinPostsIntervalMs", "Интервал POST, мс", "До 60 000 мс.");
                Limit(transport, "scMaxBufferedPosts", "Буфер запросов", "Одно значение до 256.");
                Limit(transport, "scStreamUpServerSecs", "Интервал ответа, с", "До 86 400 с.");
                bounds.AddViews(Caption("XMUX"), Detail("Укажите параллелизм или число подключений. Одновременно задать оба ограничения нельзя."), Gap(10));
                Limit(xmux, "maxConnections", "Число подключений", "До 64.");
                Limit(xmux, "maxConcurrency", "Параллельные потоки", "До 256.");
                Limit(xmux, "cMaxReuseTimes", "Повторное использование подключения", "До 1 000 000 раз.");
                Limit(xmux, "hMaxRequestTimes", "Запросы на подключение", "До 1 000 000.");
                Limit(xmux, "hMaxReusableSecs", "Срок повторного использования, с", "До 604 800 с.");
                Limit(xmux, "hKeepAlivePeriod", "Интервал Keepalive, с", "Одно значение до 86 400 с.");
                edits.Add(() =>
                {
                    if (xmux.Count == 0)
                        transport.Remove("xmux");
                    else if (xmux.Parent == null)
                        transport["xmux"] = xmux;
                });
                main.AddViews(Advanced(bounds, "Лимиты XHTTP и XMUX"));
            }
            if (network == "hysteria")
            {
                Property(transport, "auth", "Пароль Hysteria 2", true);
                if (stream["finalmask"]?["udp"]?[0]?["settings"] is JsonObject sal)
                    Property(sal, "password", "Пароль Salamander", true);
                var idle = Box(transport["udpIdleTimeout"]?.ToString() ?? "0", 3);
                main.AddViews(Field("Таймаут UDP, с", idle, "2–600 секунд. Значение 0 оставляет настройку ядра."));
                edits.Add(() => transport["udpIdleTimeout"] = Validate.Number(idle.Text, "Таймаут UDP", 0, 600));
            }
        }
        main.IsEnabled = editable;
        var concurrency = Box(p.MuxConcurrency.ToString(), 3);
        var keep = Box(p.TcpKeepAlive.ToString(), 4);
        var mux = Switch("Мультиплексор · Mux", p.Mux);
        var fragment = Switch("Фрагментация TLS ClientHello", p.FragmentTls);
        var bytes = Box(p.FragmentBytes.ToString(), 4);
        var delay = Box(p.FragmentDelayMs.ToString(), 2);
        bool supportsFragments = secure is "tls" or "reality" && network is "tcp" or "raw" or "ws" or "grpc" or "httpupgrade" or "xhttp";
        if (network == "hysteria")
            fields.AddViews(main, Note("Hysteria 2 использует QUIC поверх UDP. Серверу нужна поддержка TLS 1.3 и HTTP/3."));
        else
            fields.AddViews(main, Caption("Транспорт"), mux, Gap(10), Field("Одновременные потоки", concurrency, "1–128. Для Vision Mux следует отключить."),
            Field("TCP Keepalive, с", keep, "0 — использовать настройки ядра."));
        if (supportsFragments || p.FragmentTls)
        {
            var options = Columns(Field("Размер, байт", bytes, "16–4096").MarginOf(0, 0, 10, 0),
                Field("Пауза, мс", delay, "0–50"), 0, 135);
            void ShowFragmentOptions() => options.ShowIf(fragment.IsChecked == true);
            fragment.Click += (_, _) => ShowFragmentOptions();
            ShowFragmentOptions();
            fields.AddViews(Gap(10), fragment, Gap(6), options);
        }
        void SaveXray()
        {
            if (editable)
            {
                settings["address"] = Validate.Host(host.Text);
                settings["port"] = Validate.Port(port.Text);
                foreach (var edit in edits)
                    edit();
                var parsed = XrayImport.Parse(root.ToJsonString()).Profiles.Single();
                p.Payload = parsed.Payload;
                p.Host = parsed.Host;
                p.Port = parsed.Port;
            }
            p.FragmentTls = fragment.IsChecked == true;
            if (p.FragmentTls)
            {
                p.FragmentBytes = Validate.Number(bytes.Text, "Размер фрагмента", 16, 4096);
                p.FragmentDelayMs = Validate.Number(delay.Text, "Пауза", 0, 50);
            }
            p.Mux = mux.IsChecked == true;
            p.MuxConcurrency = Validate.Number(concurrency.Text, "Mux", 1, 128);
            p.TcpKeepAlive = Validate.Number(keep.Text, "Keepalive", 0, 3600);
            _ = XrayConfig.Build(p, Pref, Data.Policy(p));
            Replace(p);
        }
        return Editor("Параметры Xray", fields, ActionButton("Применить", () => Safe(SaveXray), "check"), p.Title);
    }
    private FrameworkElement WirePage(Guid id)
    {
        var p = Data.Copy(Data.Profiles.Single(x => x.Id == id));
        var cfg = WireConfig.Parse(p.Payload);
        var fields = V();
        var apply = new List<Action>();
        void FieldFor(StackPanel panel, Dictionary<string, string> data, string key, string label, bool hidden = false, bool readOnly = false, List<Action>? group = null)
        {
            string val = data.GetValueOrDefault(key, "");
            FrameworkElement input;
            Func<string> value;
            if (hidden)
            {
                var pw = Secret(val);
                value = () => pw.Password;
                input = pw;
            }
            else
            {
                bool multi = key == "AllowedIPs" || key is "DNS" or "Address" && val.Length > 100;
                var box = Box(val, multi ? 524288 : 8192, multi);
                if (multi)
                    box.Height = val.Length > 80 ? 112 : 64;
                value = () => multi ? string.Join(", ", Validate.List(box.Text)) : box.Text;
                input = box;
            }
            input.IsEnabled = !readOnly;
            panel.AddViews(Field(label, input));
            (group ?? apply).Add(() => { if (readOnly) return; string v = value().Trim(); if (v == "") data.Remove(key); else data[key] = v; });
        }
        if (p.Managed)
            fields.AddViews(Note("Адрес и ключи связаны с сервером. Для смены IP откройте VPS и SSH. Изменения клиентских полей не меняют VPS.", "lock"), Gap(10));
        var saved = Data.Servers.Where(s => s.Fingerprint.Length >= 16).ToList();
        int bound = saved.FindIndex(s => s.Id == p.ServerId);
        var link = Select(bound + 1, ["Независимый профиль", .. saved.Select(s => s.Name)]);
        if (!p.Managed)
            fields.AddViews(saved.Count > 0 ?
            Field("Обновлять адрес вместе с VPS", link, "Привязка доступна для пиров с совпадающим адресом VPN. Их порты и ключи сохранятся.") :
            Note("Чтобы обновлять адрес вместе с VPS, добавьте его в разделе «VPS и SSH» и сверьте ключ хоста.", "node"), Gap(8));
        FieldFor(fields, cfg.Interface, "Address", "Адреса интерфейса", false, p.Managed);
        FieldFor(fields, cfg.Interface, "PrivateKey", "Закрытый ключ устройства", true, p.Managed);
        FieldFor(fields, cfg.Interface, "DNS", "DNS и поисковые домены");
        if (Validate.List(cfg.Interface.GetValueOrDefault("DNS", "")).Any(v => !System.Net.IPAddress.TryParse(v, out _)))
            fields.AddViews(Detail("Поисковые домены сохраняются для экспорта .conf. Windows получает только IP-адреса DNS.").MarginOf(0, 0, 0, 12));
        FieldFor(fields, cfg.Interface, "MTU", "MTU");
        if (cfg.Interface.ContainsKey("ListenPort"))
            FieldFor(fields, cfg.Interface, "ListenPort", "Порт прослушивания · 0 для автоматического");
        if (cfg.Interface.ContainsKey("Table"))
            FieldFor(fields, cfg.Interface, "Table", "Таблица маршрутов · auto / off");
        var peers = new Border();
        var visibleEdits = new List<Action>();
        void CollectPeer()
        {
            foreach (var edit in visibleEdits)
                edit();
        }
        void DrawPeer(int index)
        {
            visibleEdits.Clear();
            var peer = cfg.Peers[index];
            var items = cfg.Peers.Select((entry, i) => "Пир " + (i + 1) +
                (Pref.MaskHosts || !entry.TryGetValue("Endpoint", out var server) ? "" : " · " + server)).ToArray();
            var choice = Select(index, items);
            System.Windows.Automation.AutomationProperties.SetName(choice, "Выбор пира");
            choice.SelectionChanged += (_, _) =>
            {
                if (choice.SelectedIndex < 0 || choice.SelectedIndex == index)
                    return;
                CollectPeer();
                DrawPeer(choice.SelectedIndex);
            };
            var add = IconButton("plus", "Добавить пира", () =>
            {
                CollectPeer();
                cfg.Peers.Add(new(StringComparer.OrdinalIgnoreCase));
                DrawPeer(cfg.Peers.Count - 1);
            }, "Accent");
            add.IsEnabled = cfg.Peers.Count < 256;
            var remove = IconButton("remove", "Удалить пира", () =>
                Confirm("Удалить пира " + (index + 1) + "?", "Изменение коснётся этого профиля после сохранения. На сервере данные сохранятся.", "Убрать", () =>
                {
                    cfg.Peers.RemoveAt(index);
                    DrawPeer(Math.Min(index, cfg.Peers.Count - 1));
                }, true), "Danger");
            remove.IsEnabled = cfg.Peers.Count > 1;
            var rows = V(Line(), Gap(12), Between(choice, p.Managed ? Gap(0) : H(add, remove).MarginOf(5)), Gap(13));
            FieldFor(rows, peer, "Endpoint", "Endpoint · адрес и порт", false, p.Managed, visibleEdits);
            FieldFor(rows, peer, "PublicKey", "Публичный ключ сервера", true, p.Managed, visibleEdits);
            FieldFor(rows, peer, "PresharedKey", "Общий ключ PSK", true, p.Managed, visibleEdits);
            FieldFor(rows, peer, "AllowedIPs", "Разрешённые сети · AllowedIPs", group: visibleEdits);
            FieldFor(rows, peer, "PersistentKeepalive", "PersistentKeepalive, с", group: visibleEdits);
            peers.Child = rows;
        }
        fields.AddViews(peers);
        DrawPeer(0);
        apply.Add(CollectPeer);
        if (p.Engine == Engine.AmneziaWG)
        {
            var extra = V(Detail("Значения должны совпадать с серверной стороной.").MarginOf(0, 4, 0, 12));
            foreach (string k in new[]{"Jc","Jmin","Jmax","S1","S2","S3","S4","H1","H2","H3","H4","I1","I2","I3","I4","I5",
                "HeaderProtectionKey","ContentPaddingAddition","RandomTrailers","DisableCookies","RekeyAfterTime","RekeyTimeout",
                "RejectAfterTime","KeepaliveTimeout","MaxHandshakeAttempts"})
                if (p.Protocol != WireConfig.Awg20Protocol || WireConfig.Awg20Field(k))
                    FieldFor(extra, cfg.Interface, k, k, k == "HeaderProtectionKey", p.Managed);
            fields.AddViews(Advanced(extra, p.TypeLabel + " · параметры протокола"));
        }
        void Apply()
        {
            foreach (var update in apply)
                update();
            var parsed = WireConfig.Parse(cfg.Write()).CreateProfile(p.Name, p.Engine == Engine.AmneziaWG);
            p.Payload = parsed.Payload;
            p.Dns = parsed.Dns;
            p.Mtu = parsed.Mtu;
            p.Host = parsed.Host;
            p.Port = parsed.Port;
            if (!p.Managed)
                WireConfig.BindImported(p, link.SelectedIndex == 0 ? null : saved[link.SelectedIndex - 1]);
            _ = XrayConfig.Build(p, Pref, Data.Policy(p));
            Replace(p);
        }
        return Editor(p.TypeLabel, fields, ActionButton("Проверить и сохранить", () => Safe(Apply), "check"), p.Title);
    }
}
