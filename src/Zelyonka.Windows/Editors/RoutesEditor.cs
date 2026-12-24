using System.Diagnostics;
using System.Net;
using System.Windows.Input;
using Microsoft.Win32;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] Kinds = ["Приложение .exe", "Только домен", "Домен и поддомены", "IP или сеть CIDR"];
    private static readonly string[] Destinations = ["Через VPN", "Напрямую", "Блокировать"];
    private static readonly string[] Protocols = ["", "tcp", "udp"];
    private static string RouteTone(PathChoice choice) => choice switch { PathChoice.Direct => "Muted", PathChoice.Block => "Danger", _ => "Accent" };
    private void OpenRules(Guid? id = null) => Keep(() => RoutesPage(id));

    private FrameworkElement RoutesPage(Guid? id)
    {
        Profile? profile = id.HasValue ? Data.Profiles.Single(p => p.Id == id.Value) : null;
        var policy = Data.Copy(profile?.CustomRules ?? Data.Rules);
        var library = new DomainLibrary(Data);
        bool individual = profile != null;
        var wire = profile?.Tab == 1 ? WireConfig.Parse(profile.Payload) : null;
        var networks = wire?.Allowed.ToArray();
        string? warning = profile != null ? RoutePreview.CoverageWarning(profile, Pref) : null;
        var active = individual ? Switch("Собственные правила профиля", profile!.CustomRules != null) : null;
        var mode = Select((int)policy.Mode, Modes);
        var guard = Select((int)policy.OnFailure, Protection);
        var explanation = Detail("");
        var fallback = Detail("");
        var rules = V();
        var count = Badge("0");
        var group = V();
        const int pageSize = 20;
        int page = 0;
        string filter = "";
        Grid? search = null;
        var navigation = new Border();
        var footerNavigation = new Border();
        var add = ActionButton("Добавить правило", () => RuleForm(null), "plus", "soft");
        Button PreviewButton() => ActionButton("Проверить маршрут", () => Safe(() =>
        {
            var draft = Data.Copy(active?.IsChecked == false ? Data.Rules : policy);
            draft.NormalizeLists();
            if (profile?.SubscriptionId != null)
            {
                var sample = Data.EffectiveProfile(profile);
                sample.CustomRules = draft;
                TestRoute(Data.Policy(sample), sample);
            }
            else TestRoute(draft, profile);
        }), "routes", "soft");
        var inherit = V(Note("Действует общий набор правил. Включите собственные правила, чтобы начать с его копии.", "routes"),
            Gap(10), PreviewButton());
        void Enable()
        {
            bool yes = active?.IsChecked != false;
            group.ShowIf(yes);
            inherit.ShowIf(!yes);
        }
        if (active != null)
            active.Click += (_, _) => Enable();
        void Move(int from, int to)
        {
            if (from == to || from < 0 || to < 0 || to >= policy.Items.Count)
                return;
            var moved = policy.Items[from];
            policy.Items.RemoveAt(from);
            policy.Items.Insert(to, moved);
            Draw(to);
        }
        void Draw(int? focus = null)
        {
            policy.Mode = (TrafficMode)mode.SelectedIndex;
            policy.OnFailure = (FailPolicy)guard.SelectedIndex;
            explanation.Text = policy.HasLists ? ListExplanation(policy) : policy.Mode switch
            {
                TrafficMode.All => "По умолчанию через VPN. Прямые исключения приостановлены, блокировки действуют.",
                TrafficMode.Except => "Несовпавший трафик идёт через VPN. Для исключений выберите «Напрямую».",
                _ => "Несовпавший трафик идёт напрямую. Добавьте приложения и адреса, которые нужно защитить."
            };
            fallback.Text = policy.OnFailure switch
            {
                FailPolicy.Selective => "При потере туннеля сохраняются только прямые исключения, которые можно подтвердить по приложению или IP. Неопределённый трафик блокируется.",
                FailPolicy.Strict => "Во время восстановления блокируется весь внешний трафик приложений. После ручного отключения блокировка снимается.",
                _ => "При обрыве соединение может пойти через обычную сеть."
            };
            rules.Children.Clear();
            count.Child = Txt(policy.Items.Count(policy.Active) + " / " + policy.Items.Count, 11.5, "Accent", true);
            search?.ShowIf(policy.Items.Count > 8 || filter.Length > 0);
            var matches = Enumerable.Range(0, policy.Items.Count).Where(i =>
            {
                if (filter.Length == 0)
                    return true;
                var rule = policy.Items[i];
                var keywords = $"{i + 1} {rule.Value} {Kinds[(int)rule.Kind]} {Destinations[(int)rule.Action]} {rule.Transport} {rule.PortRange}";
                return keywords.Contains(filter, StringComparison.OrdinalIgnoreCase);
            }).ToArray();
            int index = focus.HasValue ? Array.IndexOf(matches, focus.Value) : -1;
            if (index >= 0)
                page = index / pageSize;
            page = Math.Clamp(page, 0, Math.Max(0, (matches.Length - 1) / pageSize));
            FrameworkElement? Pages()
            {
                if (matches.Length <= pageSize)
                    return null;
                void Jump(int step)
                {
                    page += step;
                    Draw();
                    navigation.BringIntoView();
                }
                var previous = IconButton("back", "Предыдущие правила", () => Jump(-1));
                var next = IconButton("next", "Следующие правила", () => Jump(1));
                previous.IsEnabled = page > 0;
                next.IsEnabled = (page + 1) * pageSize < matches.Length;
                return Between(Detail($"{page * pageSize + 1}–{Math.Min(matches.Length, (page + 1) * pageSize)} из {matches.Length}").Centered(),
                    next, previous).MarginOf(0, 3, 0, 6);
            }
            navigation.Child = Pages();
            footerNavigation.Child = Pages();
            if (policy.Items.Count == 0)
                rules.AddViews(Note("Пока нет правил. Приоритет задаётся порядком сверху вниз. Первое совпадение определяет маршрут.", "routes"));
            else if (matches.Length == 0)
                rules.AddViews(Detail("Совпадений нет. Измените запрос или очистите поиск.").MarginOf(3, 10));
            foreach (int pos in matches.Skip(page * pageSize).Take(pageSize))
            {
                var r = policy.Items[pos];
                var shadow = policy.Items.Take(pos).FirstOrDefault(q => policy.Active(q) && q.Covers(r));
                var grip = Icon("drag", 18, "Hint");
                var start = Card(grip, "Clear", 6, 4).MarginOf(0, 0, 3, 0);
                start.Cursor = Cursors.SizeAll;
                start.ToolTip = "Перетащите для изменения приоритета";
                Point? from = null;
                start.PreviewMouseLeftButtonDown += (_, e) => from = e.GetPosition(start);
                start.PreviewMouseMove += (_, e) =>
                {
                    if (e.LeftButton != MouseButtonState.Pressed || from == null || (e.GetPosition(start) - from.Value).Length < 5)
                        return;
                    from = null;
                    DragDrop.DoDragDrop(start, new DataObject("Zelyonka.RouteId", r.Id.ToString()), DragDropEffects.Move);
                };
                var enabled = Switch("", r.Enabled, on => { r.Enabled = on; Draw(); }).Tip("Включить правило");
                var expand = Btn(V(Txt((pos + 1) + ".  " + (r.Kind == RuleKind.Application ? System.IO.Path.GetFileName(r.Value) : r.Value),
                    13.5, policy.Active(r) ? "Ink" : "Hint", true),
                    Txt(Destinations[(int)r.Action] + (r.Transport == "" ? "" : "  ·  " + r.Transport.ToUpperInvariant()) +
                        (r.PortRange == "" ? "" : "  ·  " + r.PortRange), 12, RouteTone(r.Action))),
                    () => RuleForm(r), "bare", r.Value);
                expand.Padding = new Thickness(3, 3, 3, 3);
                expand.HorizontalContentAlignment = HorizontalAlignment.Stretch;
                var up = IconButton("up", "Повысить приоритет", () => Move(pos, pos - 1), "Muted", 14);
                var down = IconButton("down", "Понизить приоритет", () => Move(pos, pos + 1), "Muted", 14);
                up.IsEnabled = pos != 0;
                down.IsEnabled = pos < policy.Items.Count - 1;
                var right = H(up, down, enabled.MarginOf(1, 0, 5, 0));
                var block = V(Between(expand, right, start));
                if (r.Enabled && !policy.Active(r))
                    block.AddViews(Detail("Прямое правило приостановлено выбранным режимом.").MarginOf(30, 2, 5, 6));
                else if (r.Enabled && shadow != null)
                    block.AddViews(Detail("Перекрыто правилом " + (policy.Items.IndexOf(shadow) + 1) + ".", "Warn").MarginOf(30, 2, 5, 6));
                if (networks != null && policy.Active(r) && r.Action == PathChoice.Tunnel && r.Kind == RuleKind.Network &&
                    !RoutePreview.Covers(networks, Networks.Parse(r.Value)))
                    block.AddViews(Detail("Часть адресов не входит в AllowedIPs. Проверьте сети пиров.", "Warn").MarginOf(30, 2, 5, 6));
                var row = Card(block, "Raised", 10, 5, "Line").MarginOf(0, 0, 0, 6);
                row.AllowDrop = true;
                row.DragOver += (_, e) =>
                {
                    e.Effects = e.Data.GetDataPresent("Zelyonka.RouteId", false) ? DragDropEffects.Move : DragDropEffects.None;
                    if (e.Effects == DragDropEffects.Move)
                        row.BorderBrush = Ink("Accent");
                    e.Handled = true;
                };
                row.DragLeave += (_, _) => row.BorderBrush = Ink("Line");
                row.Drop += (_, e) =>
                {
                    if (e.Data.GetData("Zelyonka.RouteId", false) is string s && Guid.TryParse(s, out var rid))
                        Move(policy.Items.FindIndex(x => x.Id == rid), pos);
                    e.Handled = true;
                };
                rules.AddViews(row);
            }
        }
        mode.SelectionChanged += (_, _) => Draw();
        guard.SelectionChanged += (_, _) => Draw();
        search = Search("Поиск по правилам", query => { filter = query; page = 0; Draw(); }).MarginOf(0, 0, 0, 7);
        group.AddViews(SplitLists(policy, library, id, () => Draw()), Gap(10), explanation, Gap(14), PreviewButton(),
            Gap(12), Field("Защита при обрыве", guard).MarginOf(0, 0, 0, 5), fallback,
            Gap(14), Line(), Gap(6), Between(Caption("Расширенные правила"), count),
            Detail("Проверяются до списков, сверху вниз. Первое совпадение определяет маршрут.").MarginOf(0, 0, 0, 10),
            Field("Режим расширенных правил", mode, "«Весь трафик через VPN» приостанавливает только прямые правила ниже. Когда оба списка выключены, этот режим также задаёт маршрут по умолчанию."),
            search, navigation, rules, footerNavigation, Gap(7), add);
        var form = V(active, active == null ? null : Gap(9), warning == null ? null : Note(warning, "info", "Warn", "WarnTint").MarginOf(0, 0, 0, 11),
            inherit, group, Gap(12),
            Note("Защита соединения доступна в режиме адаптера. В прокси-режимах правила применяются только к запросам внутри прокси.", "lock"));
        Enable();
        Draw();
        void RuleForm(RouteRule? old)
        {
            if (old == null && policy.Items.Count >= 1024)
            {
                Toast("Предел — 1024 правила.", true);
                return;
            }
            int current = old == null ? policy.Items.Count : policy.Items.IndexOf(old);
            EditRule(old, policy.Mode, (added, at) =>
            {
                if (old != null)
                    policy.Items.RemoveAt(current);
                if (policy.Mode == TrafficMode.All && added.Any(r => r.Action == PathChoice.Direct))
                {
                    // A new exception must not reactivate old exceptions.
                    foreach (var other in policy.Items.Where(r => r.Action == PathChoice.Direct))
                        other.Enabled = false;
                    mode.SelectedIndex = (int)TrafficMode.Except;
                }
                policy.Items.InsertRange(at, added);
                if (added.Count != 0 && filter.Length > 0)
                    search?.Children.OfType<TextBox>().First().Clear();
                Draw(at);
            }, current, policy.Items.Count);
        }
        void SavePolicy()
        {
            if (policy.Items.Count > 1024)
                throw new ClientException("Предел — 1024 правила.");
            foreach (var r in policy.Items)
                r.Normalize();
            bool inherited = individual && active!.IsChecked == false;
            if (!inherited) policy.NormalizeLists();
            int direct = policy.Effective().Count(r => r.Action == PathChoice.Direct);
            int shared = inherited ? 0 : library.SharedChanges(id);
            void Yes()
            {
                Commit(state =>
                {
                    if (inherited)
                        state.Profiles.Single(p => p.Id == id).CustomRules = null;
                    else
                        library.Publish(state, id, policy);
                });
                Back();
                Toast(session.Busy ? "Правила сохранены. Изменения вступят в силу при следующем подключении." : "Маршрутизация сохранена.");
            }
            bool bypass = direct > 0 || policy.Default == PathChoice.Direct || policy.OnFailure == FailPolicy.Off;
            if (!inherited && (shared != 0 || bypass))
            {
                Confirm(shared != 0 ? "Изменить общий список?" : "Проверить прямой выход",
                    (shared == 0 ? "" : $"Список обновится и в других наборах правил ({shared}). Для каждого сохранится его режим.\n\n") +
                    explanation.Text + "\nПрямых правил — " + direct + ".\n" + fallback.Text +
                    (individual ? "" : "\nПрофилей с общим набором — " + Data.Profiles.Count(p => VisibleProfile(p) && p.CustomRules == null) + "."), "Применить", Yes);
            }
            else
                Yes();
        }
        return Editor("Маршрутизация", form, ActionButton("Сохранить правила", () => Safe(SavePolicy), "check"),
            profile == null ? "Общие правила для профилей без собственного набора" : profile.Title);
    }
    private void EditRule(RouteRule? item, TrafficMode mode, Action<List<RouteRule>, int> save, int current = 0, int number = 0)
    {
        var type = Select((int)(item?.Kind ?? RuleKind.DomainTree), Kinds);
        var raw = Box(item?.Value ?? "", 65535, true);
        raw.Height = 70;
        var example = Detail("");
        var path = ActionButton("Выбрать .exe", () => PickExe(raw), "folder", "soft");
        var active = ActionButton("Из процессов", () => Processes(raw), "monitor", "soft");
        var chooser = Pair(path, active);
        var action = Select((int)(item?.Action ?? (mode == TrafficMode.Only ? PathChoice.Tunnel : PathChoice.Direct)), Destinations);
        var transport = Select(Array.IndexOf(Protocols, item?.Transport ?? ""), "TCP и UDP", "TCP", "UDP");
        var range = Box(item?.PortRange ?? "", 11);
        int max = number + (item == null ? 1 : 0);
        var order = Box((current + 1).ToString(), 4);
        void Change()
        {
            chooser.ShowIf(type.SelectedIndex == 0);
            example.Text = type.SelectedIndex switch
            {
                0 => "Полный путь к локальному .exe. Дочерние процессы добавляйте отдельно.",
                1 => "Например, mail.example.org. Можно несколько строк.",
                2 => "Например, example.org — сам домен и все его поддомены.",
                _ => "IP, подсети IPv4 и IPv6 через запятую или по строкам."
            };
        }
        type.SelectionChanged += (_, _) => Change();
        Change();
        var group = V(Caption(item == null ? "Новое правило" : "Правило"), Field("Условие", type),
            raw, Gap(4), example, Gap(7), chooser, Gap(9), Field("Действие", action),
            Pair(Field("Протокол", transport), Field("Порт или диапазон", range)),
            max > 1 ? Field("Позиция в списке", order, $"От 1 до {max}. У первого правила высший приоритет.") : null);
        void Apply()
        {
            int position = Validate.Number(order.Text.Trim(), "Позиция", 1, max) - 1;
            var values = type.SelectedIndex == 0 ? raw.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries) : Validate.List(raw.Text);
            if (values.Length is 0 or > 256)
                throw new ClientException("Укажите от 1 до 256 значений.");
            var list = new List<RouteRule>();
            foreach (string value in values.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var rule = new RouteRule
                {
                    Id = list.Count == 0 && item != null ? item.Id : Guid.NewGuid(),
                    Enabled = item?.Enabled ?? true,
                    Kind = (RuleKind)type.SelectedIndex,
                    Value = value,
                    Action = (PathChoice)action.SelectedIndex,
                    Transport = Protocols[transport.SelectedIndex],
                    PortRange = range.Text
                };
                rule.Normalize();
                list.Add(rule);
            }
            if (max - 1 + list.Count > 1024)
                throw new ClientException("Список превысит 1024 правила.");
            Dismiss();
            save(list, position);
        }
        if (item != null)
            group.AddViews(ActionButton("Удалить правило", () => { Dismiss(); save([], current); }, "remove", "danger").MarginOf(0, 0, 0, 9));
        group.AddViews(Pair(ActionButton("Отмена", Dismiss, style: "soft"), ActionButton("Готово", () => Safe(Apply), "check")));
        PopUp(group, 520);
    }
    private void Processes(TextBox target, Action<string>? append = null)
    {
        var previous = modal.Child;
        var paths = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        if (Previewing)
            paths.UnionWith([@"C:\Program Files\Example\Browser.exe", @"C:\Games\Sample\Game.exe"]);
        else
            foreach (var process in Process.GetProcesses())
            {
                using (process)
                {
                    try
                    {
                        if (process.MainModule?.FileName is { } path && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                            paths.Add(path);
                    }
                    catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException) { }
                }
            }
        var values = paths.OrderBy(System.IO.Path.GetFileName).ToArray();
        void Return()
        {
            modal.Child = previous;
        }
        var rows = V();
        void Draw(string filter)
        {
            rows.Children.Clear();
            foreach (var value in values.Where(x => x.Contains(filter, StringComparison.OrdinalIgnoreCase)))
                rows.AddViews(Row(System.IO.Path.GetFileName(value), value, () =>
                {
                    Return();
                    if (append == null) target.Text = value;
                    else append(value);
                }, "monitor"));
        }
        Draw("");
        PopUp(V(Caption("Запущенные программы"), Search("Имя или путь", Draw),
            Scroll(rows).Size(double.NaN, 275), ActionButton("Назад", Return, style: "soft")), 580);
    }
    private void PickExe(TextBox target)
    {
        if (Previewing)
        {
            target.Text = @"C:\Program Files\Example\Browser.exe";
            return;
        }
        var file = new OpenFileDialog { Title = "Выбрать программу", Filter = "Приложения Windows|*.exe", CheckFileExists = true };
        if (file.ShowDialog(this) == true)
            target.Text = file.FileName;
    }
    private void TestRoute(RoutingPolicy policy, Profile? p)
    {
        var app = Box("", 1024);
        var domain = Box();
        var address = Box();
        var protocol = Select(0, "TCP", "UDP");
        var port = Box("443", 5);
        var lost = Select(0, "Сеанс активен", "Сервер недоступен, ядро работает", "Ядро перезапускается");
        var result = new Border();
        void Test()
        {
            IPAddress? ip = null;
            if (address.Text.Trim() != "" && !IPAddress.TryParse(Validate.Host(address.Text), out ip))
                throw new ClientException("Проверьте IP.");
            string? host = domain.Text.Trim() != "" ? Validate.Host(domain.Text) : null;
            var traffic = new Traffic(app.Text.Trim(), host, ip, Protocols[protocol.SelectedIndex + 1], Validate.Port(port.Text));
            var answer = RoutePreview.Evaluate(Pref, policy, p, traffic, (PreviewStage)lost.SelectedIndex);
            result.Child = Card(V(Txt(Destinations[(int)answer.Route], 15, RouteTone(answer.Route), true), Gap(4), Detail(answer.Reason)),
                answer.Route == PathChoice.Block ? "DangerTint" : "Tint").MarginOf(0, 8);
        }
        PopUp(V(Caption("Проверить маршрут"), Detail("Локальная модель правил. Запросы в сеть не отправляются."), Gap(12),
            Field("Программа", Between(app, IconButton("folder", "Выбрать файл", () => PickExe(app), "Accent"))),
            Field("Домен", domain), Field("IP-адрес", address), Pair(Field("Протокол", protocol), Field("Порт", port)), Field("Состояние", lost), result, Gap(10),
            Pair(ActionButton("Закрыть", Dismiss, style: "soft"), ActionButton("Проверить", () => Safe(Test), "routes"))), 520);
    }
}
