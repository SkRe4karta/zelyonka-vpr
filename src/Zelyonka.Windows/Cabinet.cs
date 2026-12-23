using System.Globalization;
using System.Windows.Automation;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private const long GiB = 1L << 30;

    private static string AccessName(Engine engine) => engine switch
    {
        Engine.WireGuard => "WireGuard",
        Engine.AmneziaWG => "AmneziaWG",
        _ => "olcRTC · Телемост"
    };

    private static string AccessIcon(Engine engine) =>
        engine == Engine.WireGuard ? "wg" : engine == Engine.AmneziaWG ? "awg" : "rtc";

    private static string Volume(decimal bytes) => bytes switch
    {
        >= GiB => $"{bytes / GiB:0.##} ГиБ",
        >= 1048576 => $"{bytes / 1048576:0.##} МиБ",
        >= 1024 => $"{bytes / 1024:0.##} КиБ",
        _ => $"{bytes} Б"
    };

    private static string UsageText(AccessUser u) =>
        Volume(u.Used) + (u.Limit == 0 ? " · без лимита" : " из " + Volume(u.Limit));

    private static string Until(AccessUser u) => u.Expires == 0 ? "" :
        DateTimeOffset.FromUnixTimeSeconds(u.Expires - 1).LocalDateTime.ToString("dd.MM.yyyy");

    private Profile[] Services(Guid serverId) => Data.Profiles.Where(p =>
        p.ServerId == serverId && VisibleProfile(p) && AccessUser.Supports(p)).OrderBy(p => p.Engine).ToArray();

    private void OpenCabinet()
    {
        if (Previewing) { OpenDemoCabinet(); return; }
        OpenSettings(7);
        if (Data.Servers.Count == 1) ShowCabinet(Data.Servers[0].Id);
    }

    internal void OpenDemoCabinet()
    {
        if (!Previewing) return;
        var host = Data.Servers.First();
        if (Data.Users.Count == 0)
        {
            foreach (var old in Data.Profiles.Where(p => p.ServerId == host.Id)) old.Managed = false;
            foreach (var engine in new[] { Engine.WireGuard, Engine.AmneziaWG, Engine.OlcRtc })
            {
                bool awg = engine == Engine.AmneziaWG;
                var profile = ProvisionPlan.Prepare(host, new DeployChoice
                {
                    Engine = engine, Name = AccessName(engine), Port = awg ? 51821 : 51820,
                    Subnet = awg ? "10.78.0.0/24" : "10.77.0.0/24",
                    Meeting = new RtcOptions { Room = "demo-owner", Key = RtcConfig.NewKey() }
                }).Profile;
                ManagedService.Reconcile(profile, new(true, profile.ServiceDigest));
                Data.Profiles.Add(profile);
                var u = AccessUser.Issue(profile, engine switch
                {
                    Engine.WireGuard => "Алексей", Engine.AmneziaWG => "Мария", _ => "Гостевой доступ"
                });
                u.Used = engine == Engine.WireGuard ? 12 * GiB : awg ? 37 * GiB : GiB / 4;
                u.Limit = engine == Engine.WireGuard ? 50 * GiB : awg ? 40 * GiB : 5 * GiB;
                u.Enabled = profile.Rtc == null;
                u.Expires = new DateTimeOffset(DateTime.Today.AddDays(awg ? 7 : 31)).ToUnixTimeSeconds();
                DemoApply(u, profile);
                Data.Users.Add(u);
            }
        }
        OpenSettings(7);
        ShowCabinet(host.Id);
    }

    private void DemoApply(AccessUser u, Profile p)
    {
        if (u.Pending && p.Rtc == null)
            u.Slot = Enumerable.Range(3, 252).First(i => !Data.Users.Any(x => x.Parent == p.Id && x.Slot == i));
        u.Pending = false;
        u.Applied = u.Allowed;
        u.Checked = DateTimeOffset.Now;
    }

    private void ShowCabinet(Guid serverId)
    {
        int section = Services(serverId).Length == 0 ? 1 : 0;
        string search = "";
        Push(() =>
        {
            var host = Data.Servers.Single(s => s.Id == serverId);
            var profiles = Services(serverId);
            var owners = profiles.Where(p => p.Engine == Engine.OlcRtc).ToArray();
            var members = Data.Users.Where(u => profiles.Any(p => p.Id == u.Parent)).ToArray();
            var info = Between(V(Txt(host.Name, 18, "Ink", true), Gap(4),
                Detail(Previewing ? "Демонстрационные данные" : HostSummary(host))),
                H(IconButton("settings", "Адрес и вход по SSH", () => Keep(() => HostForm(host))),
                    section == 0 ? null : IconButton("refresh", "Обновить трафик по SSH", () => MemberRequest(host, profiles, null), "Accent")),
                Card(Icon("node", 22, "Accent"), "Tint", 10, 11).MarginOf(0, 0, 12, 0));
            var tabs = Segments(["Пользователи", "Протоколы"], section, i => { section = i; RenderBody(); });
            tabs.VerticalAlignment = VerticalAlignment.Center;
            var overview = new AdaptiveGrid(328, gap: 14).AddViews(info, tabs);
            var bodyView = V(Card(overview, "Raised", 14, 14, "Line"), Gap(16));
            if (section == 1)
            {
                var protocols = new AdaptiveGrid(310, 3, 12);
                foreach (var engine in new[] { Engine.WireGuard, Engine.AmneziaWG, Engine.OlcRtc })
                {
                    void Deploy()
                    {
                        if (engine == Engine.OlcRtc) Keep(() => MeetingForm(null, false, cabinetHost: host));
                        else Keep(() => WireDeployForm(engine, host));
                    }
                    var rows = V(Between(H(Icon(AccessIcon(engine), 19, "Accent"), Gap(10), Txt(AccessName(engine), 15, "Ink", true)),
                        IconButton("plus", "Установить ещё одну службу", Deploy, "Accent")));
                    var group = Data.Profiles.Where(p => p.ServerId == serverId && p.Managed && p.Engine == engine &&
                        !p.Archived && (p.Rtc == null || p.Rtc is { Guest: false, Service: ServiceKind.Telemost })).ToArray();
                    foreach (var p in group)
                    {
                        string detail = p.PendingInstall || p.PendingMeeting != null ? "Требуется сверка по SSH" :
                            (p.Rtc == null ? $"UDP {p.Port} · {p.Network}" : "Яндекс Телемост · личные ключи");
                        rows.AddViews(Gap(5), Line(), Row(p.Title, detail, () => EditProfile(p), style: "bare"));
                    }
                    if (group.Length == 0) rows.AddViews(Gap(7), ActionButton("Установить по SSH", Deploy, "plus", "line"));
                    protocols.AddViews(Card(rows, "Raised", 12, 14, "Line"));
                }
                bodyView.AddViews(protocols, Gap(12), Note("Каждая служба устанавливается отдельно. Проверка VPS и подтверждение изменений выполняются перед установкой.", "lock"));
                return Editor("Кабинет VPS", bodyView);
            }
            if (profiles.Length == 0)
            {
                bodyView.AddViews(Note("Сначала установите протокол или завершите проверку службы по SSH."),
                    Gap(12), ActionButton("К протоколам", () => { section = 1; RenderBody(); }, "next"));
                return Editor("Кабинет VPS", bodyView);
            }
            var stamp = members.Min(u => u.Checked);
            var summary = V(Txt($"Ключи · {members.Length}     С доступом · {members.Count(u => u.Allowed && u.Applied)}", 14, "Ink", true),
                Gap(4), Detail(stamp == null ? "Обновите данные по SSH" : $"Данные от {stamp.Value.LocalDateTime:dd.MM HH:mm}"));
            bodyView.AddViews(Between(summary, Badge(Volume(members.Sum(u => (decimal)u.Used)) + " трафика")), Gap(13));
            var list = V();
            void Draw()
            {
                list.Children.Clear();
                foreach (var owner in owners.Where(p => ("Владелец Телемост olcRTC " + p.Title)
                    .Contains(search.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    var pending = members.Any(u => u.Parent == owner.Id && u.Pending);
                    bool legacy = members.Any(u => u.Parent == owner.Id && u.Room != owner.Rtc!.Room);
                    var identity = V(Between(Txt(owner.Title, 15, "Ink", true, true), Badge("Владелец"),
                            Icon("rtc", 17, "Accent").MarginOf(0, 0, 9, 0)), Gap(5),
                        Detail(legacy ? "Телемост · сохранена отдельная встреча участников" : "Телемост · общая встреча"));
                    identity.VerticalAlignment = VerticalAlignment.Center;
                    var invite = Between(Row(pending ? "Завершить выдачу" : "Создать участника",
                            pending ? "Проверьте ожидающий ключ" : "Личный ключ без лимитов",
                            () => IssueMeeting(owner), "plus", "line"),
                            IconButton("edit", "Открыть профиль владельца", () => EditProfile(owner), "Accent").MarginOf(7, 0, 0, 0));
                    var entry = new AdaptiveGrid(332, gap: 12).AddViews(identity, invite);
                    list.AddViews(Card(entry, "Raised", 12, 14, "Line"), Gap(12));
                }
                var users = new AdaptiveGrid(318, 4, 12);
                foreach (var u in members.Where(u => u.Name.Contains(search.Trim(), StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(u => u.Pending).ThenBy(u => u.Name))
                {
                    var p = profiles.Single(v => v.Id == u.Parent);
                    var tone = u.Allowed && u.Applied ? "Accent" : u.Expired || u.Over ? "Danger" : "Muted";
                    var row = V(Between(Txt(u.Name, 15, "Ink", true), Badge(u.Status, tone, tone == "Accent" ? "Tint" : tone == "Danger" ? "DangerTint" : "Soft"),
                            Icon(AccessIcon(p.Engine), 17, "Accent").MarginOf(0, 0, 9, 0)), Gap(6),
                        Between(Detail(AccessName(p.Engine)), Txt(u.Expires == 0 ? "Бессрочно" : "По " + Until(u), 12, "Muted")),
                        Gap(6), Between(Detail(UsageText(u)), Icon("next", 13, "Muted")));
                    if (u.Limit > 0)
                        row.AddViews(Gap(6), new ProgressBar
                        {
                            Height = 4, Background = Ink("Line"), Maximum = 1,
                            Value = Math.Min(1, (double)u.Used / u.Limit), BorderThickness = new Thickness(0),
                            Foreground = Ink(u.Used >= 0.9 * u.Limit ? "Warn" : "Solid")
                        });
                    var button = Btn(row, () => OpenMember(serverId, u), "line");
                    button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                    button.Padding = new Thickness(14, 10, 14, 11);
                    AutomationProperties.SetName(button, u.Name);
                    users.AddViews(button);
                }
                if (users.Children.Count > 0) list.AddViews(users);
                if (list.Children.Count == 0) list.AddViews(Note(members.Length == 0 ?
                    "Здесь появятся выданные ключи. Для загрузки пользователей с VPS нажмите «Обновить»." : "Никого не найдено."));
            }
            if (members.Length > 5)
            {
                var query = Box(search, 64);
                query.TextChanged += (_, _) => { search = query.Text; Draw(); };
                bodyView.AddViews(Field("Поиск по имени", query));
            }
            Draw();
            bodyView.AddViews(list);
            return Editor("Кабинет VPS", bodyView, Pair(
                ActionButton("Обновить", () => MemberRequest(host, profiles, null), "refresh", "soft"),
                ActionButton("Добавить", () => OpenMember(serverId), "plus")));
        });
    }

    internal void OpenMember(Guid serverId, AccessUser? current = null, Guid? serviceId = null) => Keep(() =>
    {
        var host = Data.Servers.Single(s => s.Id == serverId);
        var profiles = Services(serverId);
        var name = Box(current?.Name ?? "", 64);
        var choose = Select((current?.Parent ?? serviceId) is { } service ? Array.FindIndex(profiles, p => p.Id == service) : 0,
            profiles.Select(p => AccessName(p.Engine) + (profiles.Count(q => q.Engine == p.Engine) > 1 ? " · " + p.Title : "")).ToArray());
        choose.IsEnabled = current == null;
        var limit = Box(current == null || current.Limit == 0 ? "" : ((decimal)current.Limit / GiB).ToString("0.############"), 20);
        var until = Box(current == null ? "" : Until(current), 10);
        var enabled = Switch("Разрешить доступ", current?.Enabled ?? true);
        var help = Detail("");
        Profile Selected() => profiles[choose.SelectedIndex];
        string MembersRoom() => Data.Users.FirstOrDefault(u => u.Parent == Selected().Id && !u.Pending)?.Room ?? Selected().Rtc?.Room ?? "";
        void ShowOptions()
        {
            if (choose.SelectedIndex < 0) return;
            bool rtc = Selected().Rtc != null;
            help.Text = rtc ?
                (MembersRoom() == Selected().Rtc!.Room ? "Общая встреча, отдельный ключ для каждого. " : "Используется ранее созданная встреча пользователей. ") +
                "Расход учитывается после завершения потоков. Возможен перерасход лимита." :
                "Каждому ключу назначается отдельный адрес. Расход включает приём и передачу. Проверка лимита выполняется на VPS каждые 5 секунд.";
        }
        choose.SelectionChanged += (_, _) => ShowOptions();
        ShowOptions();
        var fields = V();
        if (current != null)
        {
            var summary = V(Between(Txt(UsageText(current), 15, "Ink", true), Badge(current.Status)),
                Gap(6), Detail(current.Checked == null ? "Повторите отправку или обновите список по SSH." :
                    $"Последняя сверка {current.Checked.Value.LocalDateTime:dd.MM.yyyy HH:mm}"));
            var actions = new AdaptiveGrid(310, gap: 12).AddViews(summary);
            if (current.Secret.Length == 0)
                actions.AddViews(Note("Ключ выдан на другом компьютере. На этом устройстве можно управлять доступом."));
            else if (!current.Pending && current.Allowed && current.Applied)
                actions.AddViews(ActionButton("Выдать конфигурацию", () => ShowAccessKey(Selected(), current), "file", "line"));
            fields.AddViews(Card(actions, "Raised", 14, 14, "Line"), Gap(12));
        }
        var identity = new AdaptiveGrid(184, gap: 10).AddViews(Field("Имя пользователя", name),
            Field("Протокол", choose, current == null ? null : "Для другого протокола выдайте новый ключ."));
        var limits = new AdaptiveGrid(148, gap: 10).AddViews(
            Field("Лимит, ГиБ", limit, "Пусто — без лимита."),
            Field("Действует по", until, "ДД.ММ.ГГГГ или пусто."));
        var layout = new AdaptiveGrid(340, gap: 12).AddViews(
            FormGroup("Профиль", "key", identity, help),
            FormGroup("Условия доступа", "lock", limits, Line(), Gap(10), enabled));
        // When the two groups stack, shorter fields can share a row within each group.
        layout.SizeChanged += (_, _) => identity.Stack = limits.Stack = layout.MultipleColumns;
        fields.AddViews(layout);
        void Submit()
        {
            decimal cap = 0;
            if (limit.Text.Trim() != "" && (!decimal.TryParse(limit.Text.Trim().Replace(',', '.'),
                NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out cap) || cap <= 0 ||
                cap > 8_000_000_000 || cap * GiB < 1))
                throw new ClientException("Введите положительное число ГиБ или оставьте поле пустым.");
            long expires = 0;
            if (until.Text.Trim() != "")
            {
                if (!DateTime.TryParseExact(until.Text.Trim(), "dd.MM.yyyy", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var end) || end.Year is < 1971 or > 9998)
                    throw new ClientException("Введите дату в формате ДД.ММ.ГГГГ.");
                expires = new DateTimeOffset(end.AddDays(1)).ToUnixTimeSeconds();
            }
            var p = Selected();
            var u = current == null ? AccessUser.Issue(p, name.Text, MembersRoom()) : Data.Copy(current);
            u.Name = Validate.Text(name.Text, "Имя", 64);
            u.Limit = (long)decimal.Round(cap * GiB);
            u.Enabled = enabled.IsChecked == true;
            u.Expires = expires;
            if (u.Enabled && (u.Over || u.Expired))
                throw new ClientException("Для включения продлите срок или увеличьте исчерпанный лимит.");
            MemberRequest(host, [p], u);
        }
        var submit = ActionButton(current == null ? "Создать пользователя" : current.Pending ? "Повторить отправку" :
            "Сохранить доступ", () => Safe(Submit), current == null ? "plus" : "lock");
        return Editor(current == null ? "Новый пользователь" : "Управление доступом", fields, submit,
            Previewing ? "Демо · изменения сохраняются до закрытия окна" : host.Name + " · срок до конца выбранного дня по местному времени");
    });

    private void ShowAccessKey(Profile p, AccessUser u)
    {
        if (p.Rtc != null)
        {
            ShareMeeting(p, u);
            return;
        }
        void Reveal()
        {
            var config = u.Configuration(p);
            var view = Box(config, Math.Max(config.Length, 16384), true);
            view.IsReadOnly = true;
            view.Height = 216;
            var info = V(Txt(u.Name, 18, "Ink", true), Gap(6), Detail(AccessName(p.Engine)), Gap(12));
            info.AddViews(Field("Конфигурация туннеля", view),
                Previewing ? Note("Демонстрационный ключ. Экспорт и подключение отключены.") : null, Gap(8));
            var close = ActionButton("Закрыть", Dismiss, style: "soft");
            info.AddViews(Previewing ? close : Pair(close, ActionButton("Сохранить", () => Safe(() =>
                WriteConfig("zv-" + u.Id.ToString("N")[..10] + ".conf", "WireGuard|*.conf", config)), "file")));
            PopUp(info, 540);
        }
        if (Previewing) { Safe(Reveal); return; }
        Confirm("Показать секретный ключ?", "Конфигурация содержит данные для входа. Передавайте файл только этому пользователю по защищённому каналу.", "Показать", Reveal);
    }

    private void IssueMeeting(Profile profile) => Safe(() =>
    {
        var p = Data.Profiles.Single(item => item.Id == profile.Id);
        var host = Data.Servers.Single(s => s.Id == p.ServerId);
        var pending = Data.Users.FirstOrDefault(u => u.Parent == p.Id && u.Pending);
        if (pending != null) { OpenMember(host.Id, pending); return; }
        var member = AccessUser.QuickMeeting(p, Data.Users);
        MemberRequest(host, [p], member, directIssue: true);
    });

    private void MemberRequest(Server host, Profile[] profiles, AccessUser? change, bool directIssue = false)
    {
        if (profiles.Length == 0) { Toast("Установите протокол или проверьте состояние службы."); return; }
        bool share = change is { Pending: true } && profiles[0].Engine == Engine.OlcRtc;
        void Apply(List<AccessUser> updates)
        {
            Commit(state =>
            {
                foreach (var old in state.Users.Where(u => profiles.Any(p => p.Id == u.Parent)))
                    if (!updates.Any(u => u.Id == old.Id && u.Parent == old.Parent))
                    {
                        old.Applied = false;
                        old.Checked = null;
                    }
                foreach (var u in updates)
                {
                    if (state.Users.Any(x => x.Id == u.Id && x.Parent != u.Parent))
                        throw new ClientException("Получен ключ другой службы. Обновление отменено.");
                    state.Users.RemoveAll(x => x.Id == u.Id);
                    state.Users.Add(u);
                }
            });
            if (change == null || directIssue) RenderBody();
            else Back();
            if (share && change != null)
            {
                var member = Data.Users.Single(u => u.Id == change.Id);
                if (!member.Pending && member.Applied && member.Allowed && member.Secret.Length > 0)
                    ShareMeeting(Data.Profiles.Single(p => p.Id == member.Parent), member);
                else Toast("Ключ сохранён. Перед выдачей проверьте доступ в кабинете VPS.");
                return;
            }
            Toast(change == null ? "Данные обновлены." : Previewing ? "Изменения внесены в демо." :
                "VPS подтвердил настройки. Откройте пользователя для выдачи конфигурации.");
        }
        if (Previewing)
        {
            var samples = Data.Users.Where(u => profiles.Any(p => p.Id == u.Parent) && u.Id != change?.Id)
                .Select(u => Data.Copy(u)).ToList();
            if (change != null) samples.Add(change);
            foreach (var u in samples) DemoApply(u, profiles.Single(p => p.Id == u.Parent));
            Apply(samples);
            return;
        }
        var local = new SshVault(vault!);
        bool saved = local.Has(host);
        var pass = Secret();
        void EditLogin() { Dismiss(); Keep(() => HostForm(host)); }
        if (!saved && host.Login == LoginKind.Key && string.IsNullOrEmpty(host.KeyPath))
        {
            Confirm("Нужен ключ SSH", "Выберите закрытый ключ или смените способ входа в профиле VPS.",
                "Настроить вход", EditLogin);
            return;
        }
        void Send()
        {
            SshCredential secret = saved ? local.Saved(host) : pass.Password;
            pass.Clear();
            if (change is { Pending: true })
                Commit(state =>
                {
                    state.Users.RemoveAll(u => u.Id == change.Id);
                    state.Users.Add(state.Copy(change));
                });
            Dismiss();
            var previous = Data.Users;
            int timeout = Pref.SshTimeout;
            void Interrupted()
            {
                if (change != null)
                {
                    if (!change.Pending)
                        Commit(s => s.Users.Single(u => u.Id == change.Id).Applied = false);
                    if (directIssue) RenderBody();
                    else Back();
                }
            }
            Work("Сверяем доступ с VPS…", ct => RemoteHost.UsersAsync(host, secret, timeout, profiles, previous, change, ct),
                Apply, failed: _ => Interrupted(), cancelled: Interrupted);
        }
        if (directIssue && saved && change is { Pending: true, Allowed: true } &&
            Data.Users.Any(u => u.Parent == change.Parent && !u.Pending && u.Checked != null))
        {
            Safe(Send);
            return;
        }
        var info = change == null ? "Загрузка списка пользователей и расхода. Настройки VPS останутся прежними." :
            change.Name + " · " + AccessName(profiles[0].Engine) + (change.Enabled ? " · разрешить доступ" : " · отключить доступ") +
            "\nПри первой выдаче на VPS будет установлена служба учёта с автозапуском." +
            (profiles[0].Rtc == null ? "" : " При первой выдаче и в старых установках пользователи могут переподключиться.");
        PopUp(V(Txt(host.Name + " · SSH", 18, "Ink", true), Gap(10), Detail(info), Gap(14),
            saved ? V(Detail("Вход по сохранённым данным SSH.", "Accent"), Gap(8),
                ActionButton("Изменить вход", EditLogin, "edit", "soft"), Gap(12)) :
                Field(host.Login == LoginKind.Password ? "Пароль SSH" : "Парольная фраза ключа, если есть", pass,
                    "Для одной операции. Запомнить вход можно в профиле VPS."),
            Pair(ActionButton("Отмена", Dismiss, style: "soft"),
                ActionButton(change == null ? "Обновить" : "Применить", () => Safe(Send), "lock"))));
    }
}
