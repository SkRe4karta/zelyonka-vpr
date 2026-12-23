using System.Windows.Automation;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] SplitChoices = ["Выключено", "Только выбранные", "Все кроме выбранных"];

    private static string ListExplanation(RoutingPolicy policy)
    {
        var mode = policy.Default == PathChoice.Direct
            ? "Остальной трафик идёт напрямую."
            : "Остальной трафик идёт через VPN.";
        if (policy.ApplicationMode == SplitListMode.Off || policy.DomainMode == SplitListMode.Off)
            return mode;
        if (policy.ApplicationMode == policy.DomainMode)
            return "Достаточно совпадения с любым списком. " + mode;
        return (policy.ApplicationsFirst ? "При совпадении обоих списков решает приложение. " :
            "При совпадении обоих списков решает домен. ") + mode;
    }

    private FrameworkElement SplitLists(RoutingPolicy policy, DomainLibrary library, Guid? owner, Action changed)
    {
        bool ready = false;
        var priority = Select(policy.ApplicationsFirst ? 1 : 0, "Сначала домены", "Сначала приложения");
        var order = Field("Если совпали оба списка", priority).MarginOf(0);
        priority.SelectionChanged += (_, _) =>
        {
            policy.ApplicationsFirst = priority.SelectedIndex == 1;
            changed();
        };
        void ShowPriority() => order.ShowIf(policy.DomainMode != SplitListMode.Off &&
            policy.ApplicationMode != SplitListMode.Off && policy.DomainMode != policy.ApplicationMode);
        FrameworkElement Section(bool apps)
        {
            string title = apps ? "Приложения" : "Домены";
            var select = Select((int)(apps ? policy.ApplicationMode : policy.DomainMode), SplitChoices);
            AutomationProperties.SetName(select, title + " · режим");
            var total = Badge("");
            var hint = Detail("");
            var selection = new WrapPanel();
            int visible = 8;
            var open = ActionButton("Список", () =>
            {
                if (apps) EditAppList(policy, select, Update);
                else EditDomainList(policy, library, owner, select, Update);
            }, "edit", "soft");
            AutomationProperties.SetName(open, apps ? "Список приложений" : "Список доменов");
            void Update()
            {
                var choice = (SplitListMode)select.SelectedIndex;
                if (apps) policy.ApplicationMode = choice;
                else policy.DomainMode = choice;
                var count = (apps ? policy.Applications : policy.Domains).Count;
                total.Child = Txt(count.ToString(), 12, "Accent", true);
                selection.Children.Clear();
                if (apps)
                {
                    foreach (string file in policy.Applications.Take(visible))
                    {
                        var name = System.IO.Path.GetFileName(file);
                        var item = Btn(H(Txt(name, 12, "Ink").Limit(154), Gap(7), Icon("cross", 12, "Muted")), () =>
                        {
                            policy.Applications.Remove(file);
                            if (policy.Applications.Count == 0 && select.SelectedIndex != 0) select.SelectedIndex = 0;
                            else Update();
                        }, "soft", file);
                        item.Padding = new Thickness(9, 4, 9, 4);
                        item.MinHeight = 28;
                        AutomationProperties.SetName(item, "Убрать " + name);
                        selection.Children.Add(item.MarginOf(0, 7, 6, 0));
                    }
                    if (count > visible)
                        selection.Children.Add(Btn($"+{count - visible}", () => { visible += 24; Update(); }, "text").MarginOf(0, 7, 0, 0));
                }
                else if (library.Find(policy.DomainListId) is { } bound)
                {
                    var item = Btn(H(Icon("globe", 13, "Accent"), Gap(6), Txt(bound.Name, 12, "Ink").Limit(205)),
                        () => EditDomainList(policy, library, owner, select, Update), "soft", bound.Name);
                    item.MinHeight = 28;
                    item.Padding = new Thickness(9, 4, 9, 4);
                    AutomationProperties.SetName(item, "Изменить список " + bound.Name);
                    selection.Children.Add(item.MarginOf(0, 7, 0, 0));
                }
                hint.Text = choice switch
                {
                    SplitListMode.Off => "Список не влияет на маршрутизацию.",
                    _ when count == 0 => apps ? "Добавьте приложение в список." : "Добавьте домен в список.",
                    SplitListMode.Only => apps ? "Приложения из списка идут через VPN." : "Указанные домены и поддомены идут через VPN.",
                    _ => apps ? "Приложения из списка идут напрямую." : "Указанные домены и поддомены идут напрямую."
                };
                ShowPriority();
                if (ready) changed();
            }
            select.SelectionChanged += (_, _) => Update();
            Update();
            var heading = H(Icon(apps ? "monitor" : "globe", 16, "Accent"), Gap(7), Txt(title, 14, "Ink", true), Gap(7), total);
            return Card(V(heading, Gap(8), Between(select, open.MarginOf(8, 0, 0, 0)), Gap(7), hint, selection),
                "Raised", 12, 12, "Line");
        }
        var lists = new AdaptiveGrid(368, gap: 12).AddViews(Section(true), Section(false));
        var sections = V(lists, Gap(10), order);
        ready = true;
        return sections;
    }

    private void EditAppList(RoutingPolicy policy, ComboBox select, Action changed)
    {
        var mode = Select(select.SelectedIndex, SplitChoices);
        var entries = Box(string.Join(Environment.NewLine, policy.Applications), 1024 * 1026, true);
        entries.Height = 170;
        AutomationProperties.SetName(entries, "Пути к программам");
        void Append(string path)
        {
            if (path.Length == 0) return;
            if (entries.Text.Length > 0 && !entries.Text.EndsWith('\n')) entries.AppendText(Environment.NewLine);
            entries.AppendText(path);
            entries.ScrollToEnd();
        }
        var pick = Pair(ActionButton("Выбрать .exe", () =>
        {
            var selection = Box("", 1024);
            PickExe(selection);
            Append(selection.Text);
        }, "folder", "soft"), ActionButton("Из процессов", () => Processes(entries, Append), "monitor", "soft"));
        void Apply()
        {
            var values = entries.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var normalized = RoutingPolicy.NormalizeList(values, true);
            if (normalized.Count == 0 && mode.SelectedIndex != (int)SplitListMode.Off)
                throw new ClientException("Добавьте хотя бы одну строку или выключите список.");
            if (normalized.Count + policy.Domains.Count + policy.Items.Count > 1024)
                throw new ClientException("Суммарный предел для списков и расширенных правил — 1024.");
            policy.Applications = normalized;
            Dismiss();
            if (select.SelectedIndex != mode.SelectedIndex) select.SelectedIndex = mode.SelectedIndex;
            else changed();
        }
        PopUp(V(Caption("Список приложений"), Field("Режим списка", mode),
            Detail("По одному полному пути к .exe в строке. Дочерние процессы добавляйте отдельно."),
            Gap(8), entries, Gap(9), pick, Gap(10), Detail("Изменения вступят в силу после сохранения правил."),
            Gap(13), Pair(ActionButton("Отмена", Dismiss, style: "soft"),
                ActionButton("Готово", () => Safe(Apply), "check"))), 530);
    }

    private void EditDomainList(RoutingPolicy policy, DomainLibrary library, Guid? owner, ComboBox select, Action changed)
    {
        var mode = Select(select.SelectedIndex, SplitChoices);
        var available = library.Lists.ToList();
        var picker = Select(available.FindIndex(l => l.Id == policy.DomainListId) + 1,
            ["＋ Новый список", .. available.Select(l => $"{l.Name} · {l.Domains.Count}")]);
        AutomationProperties.SetName(picker, "Библиотека доменов");
        var name = Box("", DomainLibrary.NameLimit);
        AutomationProperties.SetName(name, "Название списка");
        var entries = Box("", 1024 * 258, true);
        entries.Height = 145;
        AutomationProperties.SetName(entries, "Доменные имена");
        var usage = Detail("");
        var reset = Btn("Сбросить ввод", null, "text");
        var copy = IconButton("copy", "Создать копию списка", () =>
        {
            var text = entries.Text;
            picker.SelectedIndex = 0;
            entries.Text = text;
            name.SelectAll();
            name.Focus();
        });
        var confirmDelete = V();
        var remove = IconButton("remove", "Удалить список", () => confirmDelete.ShowIf(true), "Danger");
        NamedDomainList? Selected() => picker.SelectedIndex > 0 ? available[picker.SelectedIndex - 1] : null;
        string originalName = "", originalEntries = "";
        void ShowChanges()
        {
            bool editing = name.Text != originalName || entries.Text != originalEntries;
            picker.IsEnabled = !editing;
            reset.ShowIf(editing);
            confirmDelete.ShowIf(false);
        }
        void LoadList()
        {
            var list = Selected();
            name.Text = list?.Name ?? library.SuggestName();
            entries.Text = list == null ? "" : string.Join(Environment.NewLine, list.Domains);
            entries.ScrollToHome();
            originalName = name.Text;
            originalEntries = entries.Text;
            int others = list == null ? 0 : library.OtherBindings(list.Id, owner);
            copy.ShowIf(list != null);
            remove.ShowIf(list != null && others == 0);
            usage.Text = $"Других наборов с этим списком — {others}. Для независимых изменений создайте копию.";
            usage.ShowIf(others > 0);
            ShowChanges();
        }
        reset.Click += (_, _) => LoadList();
        picker.SelectionChanged += (_, _) => LoadList();
        name.TextChanged += (_, _) => ShowChanges();
        entries.TextChanged += (_, _) => ShowChanges();
        void Done(int selectedMode)
        {
            Dismiss();
            if (select.SelectedIndex != selectedMode) select.SelectedIndex = selectedMode;
            else changed();
        }
        void Apply()
        {
            library.Save(policy, Selected()?.Id, name.Text, Validate.List(entries.Text));
            Done(mode.SelectedIndex);
        }
        void Delete()
        {
            if (Selected() is not { } target) return;
            library.Remove(target.Id, owner, policy);
            Done((int)policy.DomainMode);
        }
        confirmDelete.AddViews(Detail("Удалить список из библиотеки при сохранении правил?"),
            Gap(6), Pair(ActionButton("Оставить", () => confirmDelete.ShowIf(false), style: "soft"),
                ActionButton("Удалить список", () => Safe(Delete), style: "danger")), Gap(8));
        LoadList();
        if (policy.DomainListId == null && policy.Domains.Count > 0)
            entries.Text = string.Join(Environment.NewLine, policy.Domains);
        var groups = Data.Subscriptions.SelectMany(Subscriptions.DomainSources).ToArray();
        var sources = V();
        if (groups.Length > 0)
        {
            var feeds = Select(0, groups.Select(g => $"{g.Label} · {g.Domains.Length}").ToArray());
            AutomationProperties.SetName(feeds, "Домены из подписки");
            void Merge()
            {
                var previous = RoutingPolicy.NormalizeList(Validate.List(entries.Text), false);
                var combined = RoutingPolicy.NormalizeList(previous.Concat(groups[feeds.SelectedIndex].Domains), false);
                entries.Text = string.Join(Environment.NewLine, combined);
                entries.ScrollToEnd();
                Toast($"Добавлено доменов — {combined.Count - previous.Count}");
            }
            sources.AddViews(Gap(8), Detail("Из подписки · только домены и поддомены"), Gap(5),
                Between(feeds, IconButton("plus", "Добавить домены из подписки",
                    () => Safe(Merge), "Accent").MarginOf(6, 0, 0, 0)));
        }
        var detach = Btn("Отвязать список", () =>
        {
            DomainLibrary.Detach(policy);
            Done((int)SplitListMode.Off);
        }, "text").ShowIf(policy.DomainListId.HasValue);
        PopUp(V(Between(Caption("Список доменов"), reset), Between(picker, H(copy, remove)),
            Gap(8), usage, confirmDelete, Field("Название списка", name), Field("Режим списка", mode),
            Detail("По одному домену в строке, без https://. Поддомены включены."),
            Gap(6), entries, sources, Gap(10), Between(Detail("Сохранится вместе с правилами."), detach),
            Gap(10), Pair(ActionButton("Отмена", Dismiss, style: "soft"),
                ActionButton("Готово", () => Safe(Apply), "check"))), 530);
    }
}
