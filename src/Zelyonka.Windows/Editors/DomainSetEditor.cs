using System.Windows.Automation;
using System.Windows.Input;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] DomainLabels = ["Direct", "Block", "Proxy"];
    private static readonly string[] DomainHints =
        ["Напрямую, минуя VPN", "Блокировать соединение", "Через выбранный VPN-сервер"];

    private FrameworkElement DomainSection(RoutingPolicy policy, DomainLibrary library, Guid? owner, Action changed)
    {
        var picker = Select(0, "Без набора");
        AutomationProperties.SetName(picker, "Набор доменов");
        var total = Badge("");
        var summary = new Border();
        bool updating = false;
        NamedDomainList? Current() => policy.HasDomains ? library.Find(policy.DomainListId) : null;
        void Open(NamedDomainList? entry, int? section = null) =>
            EditDomainSet(policy, library, owner, entry, Refresh, section);
        var edit = Btn(Icon("edit", 17, "Accent"), style: "ghost", tip: "Изменить набор");
        edit.Padding = new Thickness(5);
        edit.Click += (_, _) => Open(Current());
        var create = IconButton("plus", "Создать набор", () => Open(null), "Accent");
        foreach (var button in new[] { create, edit })
        {
            button.MinHeight = button.MinWidth = 39;
            button.Background = Ink("Soft");
            button.Margin = new Thickness(6, 0, 0, 0);
        }
        void Render()
        {
            var selected = Current();
            updating = true;
            try
            {
                var options = library.Lists.ToList();
                picker.ItemsSource = new[] { "Без набора" }.Concat(options.Select(l => l.Name)).ToArray();
                picker.SelectedIndex = selected == null ? 0 : options.IndexOf(selected) + 1;
            }
            finally { updating = false; }
            edit.ShowIf(selected != null);
            total.Child = Txt((selected?.Count ?? 0).ToString(), 12, "Accent", true);
            if (selected == null)
            {
                summary.Child = Detail(library.Lists.Count == 0 ? "Создайте набор для Direct, Block и Proxy." :
                    "Выберите набор или создайте новый.");
                return;
            }
            var groups = library.ForEdit(selected, policy);
            int[] counts = [groups.Direct.Count, groups.Block.Count, groups.Proxy.Count];
            var links = Even();
            for (int i = 0; i < counts.Length; i++)
            {
                int index = i;
                var label = DomainLabels[i];
                var button = Btn(H(Txt(label, 12, "Muted"), Gap(6),
                    Txt(counts[i].ToString(), 12, i == 1 ? "Danger" : "Accent", true)),
                    () => Open(selected, index), "ghost", DomainHints[i]);
                button.MinHeight = 30;
                button.Padding = new Thickness(2);
                AutomationProperties.SetName(button, $"Открыть {label}");
                links.Children.Add(button);
            }
            summary.Child = links;
        }
        void Refresh()
        {
            Render();
            changed();
        }
        picker.SelectionChanged += (_, _) =>
        {
            if (updating || picker.SelectedIndex < 0) return;
            int index = picker.SelectedIndex;
            try
            {
                if (index == 0) DomainLibrary.Detach(policy);
                else library.Select(policy, library.Lists[index - 1].Id);
            }
            catch (ClientException ex) { Toast(ex.Message, true); }
            Refresh();
        };
        Render();
        var heading = H(Icon("globe", 16, "Accent"), Gap(7), Txt("Домены", 14, "Ink", true), Gap(7), total);
        return Card(V(heading, Gap(8), Between(picker, H(edit, create)), Gap(7), summary), "Raised", 12, 12, "Line");
    }

    private void EditDomainSet(RoutingPolicy policy, DomainLibrary library, Guid? owner,
        NamedDomainList? saved, Action changed, int? section = null)
    {
        var groups = saved == null ? new DomainGroups() : library.ForEdit(saved, policy);
        int others = saved == null ? 0 : library.OtherBindings(saved.Id, owner);
        bool legacyCopy = saved is { Groups: null } && others > 0;
        Guid? target = legacyCopy ? null : saved?.Id;
        var name = Box(target.HasValue ? saved!.Name : library.SuggestName(saved?.Name ?? "Домены"), DomainLibrary.NameLimit);
        var title = Caption(target.HasValue ? "Набор доменов" : "Новый набор");
        var fallback = Select(groups.ProxyByDefault switch { false => 1, true => 2, _ => 0 },
            "По общим правилам", "Direct · напрямую", "Proxy · через VPN");
        var error = Detail("", "Danger");
        AutomationProperties.SetLiveSetting(error, AutomationLiveSetting.Assertive);
        var hint = Detail("");
        var body = new Border();
        var tabs = Even();
        List<string>[] lists = [groups.Direct, groups.Block, groups.Proxy];
        var editors = new TextBox[3];
        var buttons = new Button[3];
        int active = section ?? (saved == null ? 2 : Array.FindIndex(lists, x => x.Count > 0));
        if (active < 0) active = 2;
        void Show(int index)
        {
            active = index;
            body.Child = editors[index];
            hint.Text = DomainHints[index] + ". По одному домену в строке. Поддомены включены.";
            for (int i = 0; i < buttons.Length; i++)
            {
                bool selected = i == index;
                var button = buttons[i];
                button.Background = Ink(selected ? "Tint" : "Clear");
                button.Foreground = Ink(selected ? "Accent" : "Muted");
                button.FontWeight = selected ? FontWeights.SemiBold : FontWeights.Normal;
                button.BorderBrush = Ink(selected ? "Ring" : "Clear");
                AutomationProperties.SetItemStatus(button, selected ? "Выбрано" : "");
            }
        }
        for (int i = 0; i < lists.Length; i++)
        {
            int index = i;
            var editor = editors[i] = Box(string.Join(Environment.NewLine, lists[i]), 1024 * 258, true);
            editor.Height = 154;
            AutomationProperties.SetName(editor, "Домены " + DomainLabels[i]);
            var button = buttons[i] = Btn(DomainLabels[i], () => Show(index), "ghost", DomainHints[i]);
            button.Padding = new Thickness(3);
            button.MinHeight = 38;
            button.FontSize = 13;
            AutomationProperties.SetName(button, DomainLabels[i]);
            button.PreviewKeyDown += (_, e) =>
            {
                if (e.Key is not (Key.Left or Key.Right)) return;
                int next = (index + (e.Key == Key.Right ? 1 : 2)) % buttons.Length;
                Show(next);
                buttons[next].Focus();
                e.Handled = true;
            };
            tabs.Children.Add(button);
            editor.TextChanged += (_, _) => error.ShowIf(false);
        }
        Show(active);
        name.TextChanged += (_, _) => error.ShowIf(false);
        error.ShowIf(false);
        var usage = Detail(legacyCopy ? "Этот список используется в других профилях. Изменения сохранятся отдельным набором." :
            $"Других привязок к набору — {others}. Для независимых изменений создайте копию.");
        usage.ShowIf(others > 0);
        var confirmDelete = V().ShowIf(false);
        var commands = H();
        var copy = IconButton("copy", "Создать копию набора", () =>
        {
            target = null;
            title.Text = "Копия набора";
            name.Text = library.SuggestName(name.Text.Trim().Length == 0 ? "Домены" : name.Text.Trim());
            commands.ShowIf(false);
            usage.ShowIf(false);
            confirmDelete.ShowIf(false);
            name.Focus();
            name.SelectAll();
        });
        var remove = IconButton("remove", "Удалить набор", () => confirmDelete.ShowIf(true), "Danger");
        commands.AddViews(copy, remove.ShowIf(others == 0));
        commands.ShowIf(target.HasValue);
        void Done()
        {
            Dismiss();
            changed();
        }
        void Apply()
        {
            try
            {
                List<string> Values(int i)
                {
                    try { return RoutingPolicy.NormalizeList(Validate.List(editors[i].Text), false); }
                    catch (ClientException) { Show(i); editors[i].Focus(); throw; }
                }
                library.SaveGroups(policy, target, name.Text, new DomainGroups
                {
                    Direct = Values(0), Block = Values(1), Proxy = Values(2),
                    ProxyByDefault = fallback.SelectedIndex switch { 1 => false, 2 => true, _ => null }
                });
            }
            catch (ClientException ex)
            {
                error.Text = ex.Message;
                error.ShowIf(true);
                error.BringIntoView();
                return;
            }
            Done();
        }
        confirmDelete.AddViews(Detail("Удалить набор при сохранении правил?"), Gap(6),
            Pair(ActionButton("Оставить", () => confirmDelete.ShowIf(false), style: "soft"),
                ActionButton("Удалить", () => Safe(() =>
                {
                    if (target is not Guid id) return;
                    library.Remove(id, owner, policy);
                    Done();
                }), style: "danger")), Gap(8));
        var sources = DomainImport(() => editors[active]);
        var otherHint = policy.ApplicationMode == SplitListMode.Only
            ? "При режиме «Только выбранные» у приложений остальной трафик идёт напрямую." : null;
        PopUp(V(Between(title, commands), confirmDelete, Field("Название набора", name),
            Card(tabs, "Panel", 11, 4, "Line"), Gap(8), hint, Gap(7), body, sources, Gap(12),
            Field("Остальной трафик", fallback, otherHint), usage, error,
            Detail("Более точный домен имеет приоритет. Набор сохранится вместе с правилами."),
            Gap(12), Pair(ActionButton("Отмена", Dismiss, style: "soft"), ActionButton("Готово", Apply, "check"))), 540);
    }

    private FrameworkElement? DomainImport(Func<TextBox> current)
    {
        var groups = Data.Subscriptions.SelectMany(Subscriptions.DomainSources).ToArray();
        if (groups.Length == 0) return null;
        var feeds = Select(0, groups.Select(g => $"{g.Label} · {g.Domains.Length}").ToArray());
        AutomationProperties.SetName(feeds, "Домены из подписки");
        void Merge()
        {
            var entries = current();
            var previous = RoutingPolicy.NormalizeList(Validate.List(entries.Text), false);
            var combined = RoutingPolicy.NormalizeList(previous.Concat(groups[feeds.SelectedIndex].Domains), false);
            entries.Text = string.Join(Environment.NewLine, combined);
            entries.ScrollToEnd();
            Toast($"Добавлено доменов — {combined.Count - previous.Count}");
        }
        return V(Gap(8), Detail("Добавить из подписки в открытый раздел"), Gap(5),
            Between(feeds, IconButton("plus", "Добавить домены из подписки", () => Safe(Merge), "Accent").MarginOf(6, 0, 0, 0)));
    }
}
