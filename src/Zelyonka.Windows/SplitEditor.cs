using System.Windows.Automation;
using Microsoft.Win32;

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

    private FrameworkElement SplitLists(RoutingPolicy policy, Action changed)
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
            var open = ActionButton("Список", () => EditSplitList(policy, apps, select, Update), "edit", "soft");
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
                "Raised", 12, 12, "Line").MarginOf(0, 0, 0, 10);
        }
        var sections = V(Section(true), Section(false), order);
        ready = true;
        return sections;
    }

    private void EditSplitList(RoutingPolicy policy, bool apps, ComboBox select, Action changed)
    {
        var current = apps ? policy.Applications : policy.Domains;
        var mode = Select(select.SelectedIndex, SplitChoices);
        var entries = Box(string.Join(Environment.NewLine, current), 1024 * 1026, true);
        entries.Height = 170;
        AutomationProperties.SetName(entries, apps ? "Пути к программам" : "Доменные имена");
        void Append(string path)
        {
            if (path.Length == 0) return;
            if (entries.Text.Length > 0 && !entries.Text.EndsWith('\n')) entries.AppendText(Environment.NewLine);
            entries.AppendText(path);
            entries.ScrollToEnd();
        }
        FrameworkElement DomainTools()
        {
            void Merge(IEnumerable<string> extra)
            {
                var previous = RoutingPolicy.NormalizeList(Validate.List(entries.Text), false);
                var combined = RoutingPolicy.NormalizeList(previous.Concat(extra), false);
                entries.Text = string.Join(Environment.NewLine, combined);
                entries.ScrollToEnd();
                Toast($"Добавлено доменов — {combined.Count - previous.Count}");
            }
            void Import()
            {
                if (Previewing) { Toast("Импорт доступен в основном окне."); return; }
                var dialog = new OpenFileDialog { Filter = "Домены (*.txt, *.list)|*.txt;*.list|Все файлы|*.*", CheckFileExists = true };
                if (dialog.ShowDialog(this) != true) return;
                using var input = dialog.OpenFile();
                Merge(DomainListFile.Read(input));
            }
            void Export()
            {
                if (Previewing) { Toast("Экспорт доступен в основном окне."); return; }
                byte[] bytes = DomainListFile.Export(Validate.List(entries.Text));
                var dialog = new SaveFileDialog { Filter = "Список доменов (*.txt)|*.txt|Список (*.list)|*.list",
                    FileName = "domains.txt", OverwritePrompt = true, AddExtension = true };
                if (dialog.ShowDialog(this) != true) return;
                if (System.IO.Path.GetExtension(dialog.FileName).ToLowerInvariant() is not (".txt" or ".list"))
                    throw new ClientException("Выберите .txt или .list.");
                using (var output = dialog.OpenFile()) output.Write(bytes);
                Toast("Список сохранён.");
            }
            var panel = V(Pair(ActionButton("Из файла", () => Safe(Import), "folder", "soft"),
                ActionButton("Сохранить как", () => Safe(Export), "file", "soft")));
            var groups = Data.Subscriptions.SelectMany(Subscriptions.DomainSources).ToArray();
            if (groups.Length > 0)
            {
                var picker = Select(0, groups.Select(g => $"{g.Label} · {g.Domains.Length}").ToArray());
                AutomationProperties.SetName(picker, "Домены из подписки");
                panel.AddViews(Gap(10), Detail("Из подписки · копируются только домены"), Gap(5),
                    Between(picker, IconButton("plus", "Добавить домены из подписки",
                        () => Safe(() => Merge(groups[picker.SelectedIndex].Domains)), "Accent").MarginOf(6, 0, 0, 0)));
            }
            return panel;
        }
        FrameworkElement pick = apps ? Pair(ActionButton("Выбрать .exe", () =>
        {
            var selection = Box("", 1024);
            PickExe(selection);
            Append(selection.Text);
        }, "folder", "soft"), ActionButton("Из процессов", () => Processes(entries, Append), "monitor", "soft")) : DomainTools();
        void Apply()
        {
            var values = apps ? entries.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                : Validate.List(entries.Text);
            var normalized = RoutingPolicy.NormalizeList(values, apps);
            if (normalized.Count == 0 && mode.SelectedIndex != (int)SplitListMode.Off)
                throw new ClientException("Добавьте хотя бы одну строку или выключите список.");
            if (normalized.Count + (apps ? policy.Domains : policy.Applications).Count + policy.Items.Count > 1024)
                throw new ClientException("Суммарный предел для списков и расширенных правил — 1024.");
            if (apps) policy.Applications = normalized;
            else policy.Domains = normalized;
            Dismiss();
            if (select.SelectedIndex != mode.SelectedIndex) select.SelectedIndex = mode.SelectedIndex;
            else changed();
        }
        var help = apps ? "По одному полному пути к .exe в строке. Дочерние процессы добавляйте отдельно." :
            "По одному домену в строке, без https://. Например, example.org охватывает и его поддомены.";
        PopUp(V(Caption(apps ? "Список приложений" : "Список доменов"), Field("Режим списка", mode),
            Detail(help), Gap(8), entries, Gap(9), pick, Gap(10),
            Detail("Изменения вступят в силу после сохранения правил."),
            Gap(13), Pair(ActionButton("Отмена", Dismiss, style: "soft"),
                ActionButton("Готово", () => Safe(Apply), "check"))), 530);
    }
}
