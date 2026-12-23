using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] UserAgents = [ClientProduct.Agent, "v2rayN/7.16.0", "Happ/3.0", "V2RayNG/1.10.0"];
    private void AddProfile(int index)
    {
        if (index == 0)
            Push(() => XrayInput());
        else if (index == 1)
            Push(WireInput);
        else
            NewRtc();
    }
    private void ImportFile(int index)
    {
        if (Previewing)
        {
            if (!demo)
                return;
            if (index == 1)
            {
                var test = WireConfig.Parse(Preview.ExampleWire()).CreateProfile("Учебный туннель");
                Push(() => ReviewProfiles([test]));
            }
            else
                ReviewXray(XrayImport.Parse(Preview.ExampleUri));
            Toast("Использован встроенный пример.");
            return;
        }
        var dialog = new OpenFileDialog
        {
            Title = index == 1 ? "Выберите конфигурацию WireGuard" : "Открыть конфигурацию Xray",
            Filter = index == 1 ? "Конфигурации и архивы|*.conf;*.zip;*.txt|Все файлы|*.*" : "Подписки и конфигурации|*.json;*.txt;*.url;*.b64;*.yaml;*.yml|Все файлы|*.*",
            CheckFileExists = true,
            Multiselect = false
        };
        if (dialog.ShowDialog(this) != true)
            return;
        var path = dialog.FileName;
        Safe(() =>
        {
            if (new FileInfo(path).Length > XrayImport.Limit)
                throw new ClientException("Слишком большой файл. Предел 2 МБ.");
            if (index == 1)
            {
                if (System.IO.Path.GetExtension(path).Equals(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    using var input = File.OpenRead(path);
                    var items = WireConfig.ReadArchive(input);
                    Push(() => ReviewProfiles(items));
                    return;
                }
                var cfg = WireConfig.Parse(File.ReadAllText(path, Encoding.UTF8));
                var item = cfg.CreateProfile(System.IO.Path.GetFileNameWithoutExtension(path));
                Push(() => ReviewProfiles([item]));
                return;
            }
            var value = File.ReadAllText(path, Encoding.UTF8).Trim();
            if (value.StartsWith("[InternetShortcut]", StringComparison.OrdinalIgnoreCase))
                value = value.Split('\n').FirstOrDefault(s => s.StartsWith("URL=", StringComparison.OrdinalIgnoreCase))?[4..].Trim() ?? "";
            if (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                Push(() => XrayInput(value));
            else
                ReviewXray(XrayImport.Parse(value));
        });
    }

    private FrameworkElement XrayInput(string initial = "")
    {
        var raw = Box(initial, XrayImport.Limit, true);
        raw.Height = 116;
        var name = Box("", 80);
        var auto = Switch("Обновлять узлы автоматически", Pref.AutoRefreshNew);
        var paste = ActionButton(demo ? "Вставить пример" : "Вставить", () => Safe(() => PasteImport(raw)), "clipboard", "soft");
        var open = ActionButton("Из файла", () => ImportFile(0), "file", "soft");
        var advanced = V();
        var refresh = Box(Pref.SubscriptionHours.ToString(), 3);
        var filter = Box();
        var agent = Box(UserAgents[0], 128);
        advanced.AddViews(Gap(12), Field("Интервал в часах", refresh, "От 1 до 168 часов. Интервал можно изменить после первого обновления."),
            Field("Фильтр по названию", filter, "Оставить пустым для всех узлов."), AgentChoice(agent));
        var options = V(Gap(14), Field("Название подписки", name, "Если оставить пустым, используем имя сайта."), auto,
            Advanced(advanced, "Параметры загрузки"));
        bool Url() => raw.Text.TrimStart().StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        options.ShowIf(Url());
        raw.TextChanged += (_, _) => options.ShowIf(Url());
        var fields = V(Field("Ссылка подписки или конфигурация", ProtectedImport(raw), "HTTPS, JSON Xray, Base64, VLESS, VMess, Trojan, Shadowsocks, Hysteria 2. Совместимые узлы sing-box и Clash/Mihomo."),
            Pair(paste, open), Gap(8), ActionButton("Сканировать QR-код", () => ScanQr(text => raw.Text = text), "qr", "soft"), options, Gap(12),
            Note("DNS и маршруты подписки применяются после подтверждения.", "lock"));
        void Proceed()
        {
            if (!Url())
            {
                ReviewXray(XrayImport.Parse(raw.Text));
                return;
            }
            var uri = Subscriptions.CheckUrl(raw.Text);
            var existing = Data.Subscriptions.FirstOrDefault(x => x.Url == uri.AbsoluteUri);
            if (existing != null)
            {
                Confirm("Подписка уже добавлена", "Обновить «" + existing.DisplayName + "» с её текущими настройками?", "Обновить", () => Fetch(existing));
                return;
            }
            var sub = new Subscription
            {
                Name = string.IsNullOrWhiteSpace(name.Text) ? uri.IdnHost : Validate.Text(name.Text, "Название", 80),
                Url = uri.AbsoluteUri,
                AutoUpdate = auto.IsChecked == true,
                RefreshHours = Validate.Number(refresh.Text, "Интервал", 1, 168),
                Filter = filter.Text.Trim(),
                UserAgent = Validate.Text(agent.Text, "User-Agent")
            };
            Fetch(sub);
        }
        return Editor("Добавить Xray", fields, ActionButton("Продолжить", () => Safe(Proceed), "next"),
            "Подписки 3x-ui и Remnawave, отдельные узлы и файлы.");
    }

    private StackPanel Advanced(FrameworkElement content, string label = "Дополнительные параметры")
    {
        bool open = Pref.Advanced;
        var toggle = Btn("", null, "text");
        System.Windows.Automation.AutomationProperties.SetName(toggle, label);
        toggle.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        toggle.Padding = new Thickness(1, 6, 1, 6);
        void Draw()
        {
            toggle.Content = Between(Txt(label, 13, "Accent", true, true), Icon(open ? "up" : "down", 16, "Accent"));
            content.ShowIf(open);
        }
        toggle.Click += (_, _) => { open = !open; Draw(); };
        Draw();
        return V(Gap(6), toggle, content);
    }
    private static FrameworkElement AgentChoice(TextBox agent)
    {
        var options = Select(0, ["Свой User-Agent", .. UserAgents]);
        options.SelectionChanged += (_, _) => { if (options.SelectedIndex > 0) agent.Text = UserAgents[options.SelectedIndex - 1]; };
        return V(Field("Формат ответа панели", options), Field("User-Agent", agent, "Некоторые панели подбирают формат подписки по клиенту."));
    }
    private void ReviewXray(ImportResult result) => Push(() => ReviewProfiles(result.Profiles, result));

    private FrameworkElement ReviewProfiles(List<Profile> profiles, ImportResult? source = null)
    {
        var selected = profiles.Select(p => p.Id).ToHashSet();
        var info = Txt("", 14, "Accent", true);
        var list = V();
        var all = Switch("Выбрать все", true);
        int page = 0;
        var pager = new Border();
        Action? refreshReview = null;
        void Count()
        {
            info.Text = $"Выбрано {selected.Count} из {profiles.Count}";
            refreshReview?.Invoke();
        }
        void Draw()
        {
            list.Children.Clear();
            Count();
            foreach (var p in profiles.Skip(page * 40).Take(40))
            {
                var toggle = Switch(Friendly(p), selected.Contains(p.Id), on =>
                {
                    if (on)
                        selected.Add(p.Id);
                    else
                        selected.Remove(p.Id);
                    all.IsChecked = selected.Count == profiles.Count;
                    Count();
                });
                list.AddViews(V(toggle, Detail(Summary(p))).MarginOf(1, 8), Line());
            }
            if (profiles.Count > 40)
            {
                var prev = IconButton("back", "Предыдущие", () => { page--; Draw(); });
                var next = IconButton("next", "Далее", () => { page++; Draw(); });
                prev.IsEnabled = page > 0;
                next.IsEnabled = (page + 1) * 40 < profiles.Count;
                pager.Child = Between(Txt("Страница " + (page + 1), 12.5, "Muted").Centered(), next, prev);
            }
        }
        Draw();
        all.Click += (_, _) => { selected.Clear(); if (all.IsChecked == true) selected.UnionWith(profiles.Select(p => p.Id)); Draw(); };
        var fields = V(info, Gap(10), all, Line(), list, pager);
        if (source?.Warnings.Count > 0)
            fields.AddViews(Gap(14), Note(string.Join("\n", source.Warnings), "info", "Warn", "WarnTint"));
        var offers = source?.Proposals;
        var approval = offers is { Count: > 0 } ? PolicyChoices(fields, offers, () => profiles.Where(p => selected.Contains(p.Id))) : null;
        refreshReview = approval?.Refresh;
        void Add()
        {
            var picked = profiles.Where(x => selected.Contains(x.Id)).ToList();
            if (picked.Count == 0)
                throw new ClientException("Выберите хотя бы один профиль.");
            var existing = Data.Profiles.Where(p => !p.Archived).Select(p => (p.Engine, p.Payload)).ToHashSet();
            var fresh = picked.Where(p => existing.Add((p.Engine, p.Payload))).ToList();
            if (fresh.Count == 0)
                throw new ClientException("Все выбранные профили уже есть в списке.");
            Commit(state =>
            {
                var applied = fresh.Select(state.Copy).ToList();
                foreach (var item in applied)
                {
                    state.Settings.InitializeNew(item);
                    state.Add(item);
                }
                if (approval?.Read() is { } edit)
                    PolicyReview.Apply(state, applied, edit.Proposal, edit.Dns, edit.Routes, edit.Direct);
                state.Selected[fresh[0].Tab] = fresh[0].Id;
            });
            Go(fresh[0].Tab);
            Toast($"Добавлено профилей — {fresh.Count}. Пропущено дублей — {picked.Count - fresh.Count}.");
        }
        return Editor("Проверить импорт", fields, ActionButton("Добавить выбранные", () => Safe(Add), "plus"));
    }
    private FrameworkElement WireInput()
    {
        var fields = V(Caption("Установить на VPS"),
            Row("AmneziaWG 3.1", "Расширенные параметры туннеля", "awg", Engine.AmneziaWG),
            Awg20InstallRow(),
            Gap(8), Row("WireGuard", "Стандартная установка на Linux", "wg", Engine.WireGuard),
            Gap(16), Caption("Конфигурация"),
            Ui.Row("Сканировать QR-код", "WireGuard или AmneziaWG", () => ScanQr(text =>
            {
                var item = WireConfig.Parse(text).CreateProfile("Мой туннель");
                Push(() => ReviewProfiles([item]));
            }), "qr", "line"), Gap(8),
            Ui.Row("Открыть файл", ".conf или ZIP с несколькими профилями", () => ImportFile(1), "file", "line"), Gap(8),
            Ui.Row("Вставить текст", "Секции [Interface] и [Peer]", () => Push(WireTextInput), "clipboard", "line"),
            Gap(16), Note("Сохранение данных входа на этом компьютере можно включить в профиле VPS.", "lock"));
        return Editor("Добавить туннель", fields);
        Button Row(string title, string hint, string icon, Engine engine) => Ui.Row(title, hint, () => NewWire(engine), icon, "line");
    }
    private FrameworkElement WireTextInput()
    {
        var name = Box("Мой туннель");
        var raw = Box("", 524288, true);
        raw.Height = 190;
        var form = V(Field("Название", name), Field("Конфигурация", ProtectedImport(raw), "WireGuard или AmneziaWG определяется по полям. Команды PostUp и PreDown запрещены."),
            ActionButton(demo ? "Вставить пример" : "Вставить из буфера", () => Safe(() => PasteImport(raw)), "clipboard", "soft"));
        return Editor("Импорт туннеля", form, ActionButton("Проверить", () => Safe(() =>
        {
            var item = WireConfig.Parse(raw.Text).CreateProfile(name.Text);
            Push(() => ReviewProfiles([item]));
        }), "check"));
    }

    private void Fetch(Subscription source)
    {
        if (Data.Profiles.Any(p => p.Id == session.ProfileId && p.SubscriptionId == source.Id))
        {
            Toast("Остановите подключение перед обновлением этой подписки.", true);
            return;
        }
        var copy = Data.Copy(source);
        if (demo)
        {
            if (copy.Url != "https://feed.example.org/demo")
            {
                DemoInfo();
                return;
            }
            Commit(state => Subscriptions.Merge(state, copy, ExampleFeed()));
            Go(0);
            if (copy.PendingPolicy != null)
                Push(() => ReviewPolicy(copy.Id));
            Toast("Использован встроенный пример подписки.");
            return;
        }
        int timeout = Pref.DownloadTimeout;
        Work("Получаю список серверов…", ct => Subscriptions.FetchAsync(copy, timeout, ct), result =>
        {
            UpdateStats? stats = null;
            Commit(state => stats = Subscriptions.Merge(state, copy, result));
            Log($"Подписка обновлена. Добавлено {stats!.Added}, изменено {stats.Updated}, в архиве {stats.Archived}.");
            Go(0);
            if (copy.PendingPolicy != null)
                Push(() => ReviewPolicy(copy.Id));
            else if (result.Warnings.Count > 0)
                PopUp(V(Caption("Обновление с замечаниями"), Detail(string.Join("\n", result.Warnings)),
                Gap(12), ActionButton("Готово", Dismiss)));
            else
                Toast(events[0][11..]);
        }, failed: error => FailedRefresh(source, false, error));
    }

    private void FailedRefresh(Subscription request, bool automatic, Exception error)
    {
        var stored = Data.Subscriptions.SingleOrDefault(x => x.Id == request.Id);
        if (stored == null || stored.Url != request.Url || stored.UserAgent != request.UserAgent || stored.Filter != request.Filter)
            return;
        if (error is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
            return;
        RefreshHistory.Failure(stored, automatic, error);
        Safe(Save);
        if (pages.Count == 0 && tab == 3 && settingsIndex == 2)
            RenderBody();
    }

    private async void MaybeUpdate()
    {
        if (Previewing || backgroundSync != null || operation != null || pages.Count > 0 || modal.IsVisible || session.Busy || lifetime.IsCancellationRequested)
            return;
        var now = DateTimeOffset.UtcNow;
        var item = Data.Subscriptions.FirstOrDefault(s => RefreshHistory.Due(s, now));
        if (item == null)
            return;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        backgroundSync = cts;
        var source = Data.Copy(item);
        try
        {
            var input = await Subscriptions.FetchAsync(source, Pref.DownloadTimeout, cts.Token);
            if (cts.IsCancellationRequested || pages.Count != 0 || operation != null || modal.IsVisible || session.Busy ||
                !Data.Subscriptions.Any(s => ReferenceEquals(s, item) && s.AutoUpdate))
                return;
            Commit(state => Subscriptions.Merge(state, source, input, automatic: true));
            Log("Узлы подписки обновлены." + (source.PendingPolicy != null ? " Настройки ожидают подтверждения." : ""));
            if (tab == 0 || tab == 3 && settingsIndex == 2)
                RenderBody();
            if (source.PendingPolicy != null)
                Toast("Есть предложения по DNS и маршрутам. Откройте раздел подписок.");
        }
        catch (Exception ex)
        {
            if (cts.IsCancellationRequested || !Data.Subscriptions.Contains(item))
                return;
            FailedRefresh(item, true, ex);
            Log("Сохранена предыдущая версия подписки. " + Feedback.Explain(ex));
            if (item.History.FirstOrDefault()?.Status is RefreshStatus.Denied or RefreshStatus.Gone)
                Toast("Доступ к подписке отклонён. Проверьте адрес и обновите её вручную.", true);
        }
        finally { backgroundSync = null; }
    }
    private FrameworkElement EditSource(Guid id)
    {
        var sub = Data.Copy(Data.Subscriptions.Single(s => s.Id == id));
        var title = Box(sub.DisplayName);
        var url = Secret(sub.Url, 8192);
        var auto = Switch("Автообновление", sub.AutoUpdate);
        var delay = Box(sub.RefreshHours.ToString(), 3);
        var filter = Box(sub.Filter);
        var agent = Box(sub.UserAgent);
        var fields = V(Field("Название", title), Field("Ссылка HTTPS", url, "Путь и токен скрыты. Замена адреса применяется при следующем обновлении."),
            Pair(ActionButton("Скопировать ссылку HTTPS", () => Safe(() => CopySubscription(url.Password)), "copy", "soft"),
                ActionButton("QR-код", () => Confirm("Показать QR-код?", "По этой ссылке можно загрузить все узлы подписки.",
                    "Показать", () => ShowQr("Подписка Xray", Subscriptions.CheckUrl(url.Password).AbsoluteUri)), "qr", "soft")), Gap(12),
            auto, Gap(13), Field("Период обновления, ч", delay, "Обновляется, когда открыт клиент и нет активного сеанса." +
                (sub.SuggestedRefreshHours is { } h ? $" Провайдер рекомендует интервал {h} ч." : "")),
            Field("Фильтр названий", filter), AgentChoice(agent),
            sub.Policy == null ? null : Row(sub.Policy.DisplayTitle ?? "Маршрутизация подписки",
                sub.PolicyEnabled ? "Правила и DNS · включено" : "Правила и DNS · выключено",
                () => Push(() => SourcePolicy(id)), "routes", "line"),
            sub.PendingPolicy == null ? null : Row("Рассмотреть изменения", "DNS и правила от поставщика", () => Push(() => ReviewPolicy(id)), "routes", "selected"),
            Row("История обновлений", "Последние попытки и изменения узлов", () => Push(() => RefreshLog(id)), "refresh", "line"),
            Caption("Управление"), ActionButton("Удалить подписку", () => RemoveSource(id), "remove", "danger"));
        void SaveSource(bool refresh)
        {
            if (title.Text != sub.DisplayName)
                sub.Name = Validate.Text(title.Text, "Название");
            string newUrl = Subscriptions.CheckUrl(url.Password).AbsoluteUri;
            if (Data.Subscriptions.Any(s => s.Id != id && s.Url == newUrl))
                throw new ClientException("Подписка с этой ссылкой уже есть.");
            if (newUrl != sub.Url)
            {
                sub.ReviewedDigest = null;
                sub.PendingPolicy = null;
                sub.Policy = null;
                sub.PolicyEnabled = true;
                sub.PolicyAccepted = null;
                sub.UsedBytes = null;
                sub.TotalBytes = null;
                sub.Expires = null;
                sub.LastSuccess = null;
                sub.SuggestedRefreshHours = null;
                sub.History.Clear();
            }
            sub.Url = newUrl;
            sub.AutoUpdate = auto.IsChecked == true;
            sub.RefreshHours = Validate.Number(delay.Text, "Интервал", 1, 168);
            sub.Filter = filter.Text.Trim();
            sub.UserAgent = Validate.Text(agent.Text, "User-Agent");
            if (refresh)
                Fetch(sub);
            else
            {
                Commit(state => state.Subscriptions[state.Subscriptions.FindIndex(x => x.Id == id)] = sub);
                Back();
                Toast("Подписка сохранена.");
            }
        }
        return Editor("Подписка", fields, Pair(ActionButton("Сохранить", () => Safe(() => SaveSource(false)), style: "soft"),
            ActionButton("Обновить", () => Safe(() => SaveSource(true)), "refresh")));
    }
    private void RemoveSource(Guid id)
    {
        if (Data.Profiles.Any(p => p.SubscriptionId == id && p.Id == session.ProfileId))
        {
            Toast("Сначала отключите профиль этой подписки.", true);
            return;
        }
        var remove = Switch("Удалить также полученные профили", false);
        PopUp(V(Caption("Удалить подписку?"), Detail("Автообновление прекратится. Сохранённые узлы можно оставить как отдельные профили."),
            Gap(12), remove, Gap(16), Pair(ActionButton("Отмена", Dismiss, style: "soft"), ActionButton("Удалить", () =>
            {
                Dismiss();
                Commit(state =>
                {
                    state.Subscriptions.RemoveAll(s => s.Id == id);
                    if (remove.IsChecked == true)
                        state.Profiles.RemoveAll(p => p.SubscriptionId == id);
                    else
                        foreach (var p in state.Profiles.Where(p => p.SubscriptionId == id))
                            p.SubscriptionId = null;
                });
                OpenSettings(2);
            }, style: "danger"))));
    }
    private FrameworkElement SourcePolicy(Guid id)
    {
        var source = Data.Subscriptions.Single(s => s.Id == id);
        if (source.Policy is not { } policy)
            return ReviewPolicy(id);
        bool enabled = source.PolicyEnabled;
        var fields = V(Caption(policy.DisplayTitle ?? "Маршрутизация подписки"),
            Detail(source.DisplayName + (enabled ? " · Включено" : " · Выключено") +
                (source.PolicyAccepted is { } time ? $" · Принято {time.ToLocalTime():dd.MM.yyyy HH:mm}" : "")),
            Gap(12), Note("Для всех узлов этой подписки. Личные правила и DNS профиля имеют приоритет.", "lock"),
            source.PendingPolicy == null ? null : Row("Рассмотреть изменения", "Есть обновление от поставщика",
                () => Push(() => ReviewPolicy(id)), "routes", "selected"),
            Gap(12), Card(Detail(policy.Summary())));
        void SetPolicy(bool remove)
        {
            Commit(state =>
            {
                var stored = state.Subscriptions.Single(x => x.Id == id);
                if (!remove)
                {
                    SubscriptionPolicy.SetEnabled(state, stored, !enabled);
                    return;
                }
                stored.PolicyEnabled = true;
                stored.Policy = null;
                stored.PolicyAccepted = null;
                stored.ReviewedDigest = null;
            });
            Back();
            if (session.RunningRequest?.PendingChanges(Data) == true)
                Toast("Изменения вступят в силу после переподключения.");
        }
        void Remove() => PopUp(V(Caption("Удалить правила и DNS подписки?"),
            Detail("Личные настройки и серверы сохранятся. При обновлении поставщик может предложить правила снова."),
            Gap(16), Pair(ActionButton("Отмена", Dismiss, style: "soft"),
                ActionButton("Удалить", () => { Dismiss(); Safe(() => SetPolicy(true)); }, style: "danger"))));
        return Editor("Правила и DNS", fields, Pair(ActionButton("Удалить", Remove, style: "soft"),
            ActionButton(enabled ? "Выключить" : "Включить", () => Safe(() => SetPolicy(false)))));
    }

    private sealed record PolicySelection(PolicyProposal Proposal, bool Dns, bool Routes, bool Direct);
    private sealed record ApprovalPane(Func<PolicySelection> Read, Action Refresh);

    private ApprovalPane PolicyChoices(StackPanel form, List<PolicyProposal> offers, Func<IEnumerable<Profile>> targets, bool subscription = false)
    {
        var option = Select(0, offers.Select((item, i) => item.DisplayTitle ?? "Предложение " + (i + 1)).ToArray());
        var summary = Detail("");
        var changes = Detail("", "Ink");
        var dns = Switch("Изменить обычные DNS-серверы", false);
        var routes = Switch("Добавить правила VPN и блокировки", false);
        var direct = Switch("Разрешить предложенные прямые маршруты", false);
        var warning = Note("Прямые маршруты разрешают доступ в обход VPN. При необходимости клиент включит режим с исключениями только у выбранных профилей.", "info", "Warn", "WarnTint");
        PolicyProposal Chosen() => offers[option.SelectedIndex];
        void Describe()
        {
            changes.Text = PolicyReview.Describe(Data, targets(), Chosen(), subscription);
        }
        void Changed()
        {
            var choice = Chosen();
            dns.IsChecked = routes.IsChecked = direct.IsChecked = false;
            bool bypass = choice.Items.Any(x => x.Action == PathChoice.Direct);
            summary.Text = choice.Summary();
            dns.Content = choice.DnsHttps == null ? "Изменить обычные DNS-серверы" : "Использовать предложенный DNS over HTTPS";
            dns.ShowIf(choice.Dns.Length != 0 || choice.DnsHttps != null);
            routes.ShowIf(choice.Items.Any(x => x.Action != PathChoice.Direct));
            direct.ShowIf(bypass);
            warning.ShowIf(bypass);
            Describe();
        }
        option.SelectionChanged += (_, _) => Changed();
        Changed();
        form.AddViews(Gap(14), Caption(offers.Count == 1 && offers[0].DisplayTitle is { } title ? title : "Предложенные настройки"),
            offers.Count > 1 ? option : null, Gap(8), Card(summary), Gap(12),
            Caption("Что изменится"), changes, Gap(10),
            Detail(subscription ? "Личные правила и DNS профиля имеют приоритет." : "Правила добавляются в конец списка профиля."), Gap(10),
            dns, routes, direct, Gap(9), warning);
        return new(() => new(Chosen(), dns.IsChecked == true, routes.IsChecked == true, direct.IsChecked == true), Describe);
    }

    private FrameworkElement ReviewPolicy(Guid id)
    {
        var source = Data.Subscriptions.Single(x => x.Id == id);
        if (source.PendingPolicy == null)
            return Editor("Проверка изменений", Note("Все предложения рассмотрены."));
        var offers = JsonSerializer.Deserialize<List<PolicyProposal>>(source.PendingPolicy)!;
        var affected = Data.Profiles.Where(x => x.SubscriptionId == id && !x.Archived).ToArray();
        var form = V(Note($"{source.DisplayName} · Узлов — {affected.Length}. Только для этой подписки, включая новые узлы.", "lock", "Accent", "Tint"),
            source.Policy == null ? null : Detail("При одобрении новый набор заменит прежние правила и DNS подписки."));
        var pane = PolicyChoices(form, offers, () => affected, subscription: true);
        void Apply(bool yes)
        {
            var selected = pane.Read();
            if (yes && !selected.Proposal.Disable && !selected.Routes && !selected.Dns && !selected.Direct)
            {
                Toast("Отметьте изменения или отклоните их.", true);
                return;
            }
            Commit(state => Subscriptions.Review(state, state.Subscriptions.Single(s => s.Id == id), yes ? selected.Proposal : null, selected.Dns, selected.Routes, selected.Direct));
            Go(0);
            Toast(!yes ? "Сохранены прежние правила и DNS." :
                session.RunningRequest?.PendingChanges(Data) == true ? "Сохранено. Изменения вступят в силу после переподключения." :
                "Выбранные настройки применены.");
        }
        return Editor("Проверка изменений", form, Pair(ActionButton("Отклонить", () => Safe(() => Apply(false)), style: "soft"),
            ActionButton("Применить", () => Safe(() => Apply(true)), "check")));
    }
}
