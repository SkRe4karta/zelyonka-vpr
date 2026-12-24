using System.Windows.Automation;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static readonly string[] SplitChoices = ["Выключено", "Только выбранные", "Все кроме выбранных"];

    private static bool PriorityApplies(RoutingPolicy policy) =>
        policy.ApplicationMode != SplitListMode.Off && policy.HasDomains &&
        (policy.Groups != null || policy.ApplicationMode != policy.DomainMode);

    private static string ListExplanation(RoutingPolicy policy)
    {
        var mode = policy.Default == PathChoice.Direct
            ? "Остальной трафик идёт напрямую."
            : "Остальной трафик идёт через VPN.";
        if (!PriorityApplies(policy)) return mode;
        return (policy.ApplicationsFirst ? "При совпадении решает приложение. " :
            "При совпадении решает домен. ") + mode;
    }

    private FrameworkElement SplitLists(RoutingPolicy policy, DomainLibrary library, Guid? owner, Action changed)
    {
        var priority = Select(policy.ApplicationsFirst ? 1 : 0, "Сначала домены", "Сначала приложения");
        var order = Field("Приоритет при совпадении", priority).MarginOf(0);
        priority.SelectionChanged += (_, _) =>
        {
            policy.ApplicationsFirst = priority.SelectedIndex == 1;
            changed();
        };
        void Update()
        {
            order.ShowIf(PriorityApplies(policy));
            changed();
        }
        var lists = new AdaptiveGrid(368, gap: 12).AddViews(
            ApplicationSection(policy, Update), DomainSection(policy, library, owner, Update));
        order.ShowIf(PriorityApplies(policy));
        return V(lists, Gap(10), order);
    }

    private FrameworkElement ApplicationSection(RoutingPolicy policy, Action changed)
    {
        var select = Select((int)policy.ApplicationMode, SplitChoices);
        AutomationProperties.SetName(select, "Приложения · режим");
        var total = Badge("");
        var hint = Detail("");
        var selection = new WrapPanel();
        int visible = 8;
        var open = ActionButton("Список", () => EditAppList(policy, select, Update), "edit", "soft");
        AutomationProperties.SetName(open, "Список приложений");
        void Render()
        {
            int count = policy.Applications.Count;
            total.Child = Txt(count.ToString(), 12, "Accent", true);
            selection.Children.Clear();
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
            hint.Text = policy.ApplicationMode switch
            {
                SplitListMode.Off => "Список не влияет на маршрутизацию.",
                _ when count == 0 => "Добавьте приложение в список.",
                SplitListMode.Only => "Приложения из списка идут через VPN.",
                _ => "Приложения из списка идут напрямую."
            };
        }
        void Update()
        {
            policy.ApplicationMode = (SplitListMode)select.SelectedIndex;
            Render();
            changed();
        }
        select.SelectionChanged += (_, _) => Update();
        Render();
        var heading = H(Icon("monitor", 16, "Accent"), Gap(7), Txt("Приложения", 14, "Ink", true), Gap(7), total);
        return Card(V(heading, Gap(8), Between(select, open.MarginOf(8, 0, 0, 0)), Gap(7), hint, selection),
            "Raised", 12, 12, "Line");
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
            if (normalized.Count + policy.DomainCount + policy.Items.Count > 1024)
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
}
