using System.Windows.Automation;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private static FrameworkElement SubscriptionStatus(Subscription feed)
    {
        var details = new List<string>();
        FrameworkElement? meter = null;
        bool expired = feed.Expires < DateTimeOffset.UtcNow;
        bool exhausted = false;
        if (feed.UsedBytes is long used && feed.TotalBytes is > 0)
        {
            long total = feed.TotalBytes.Value;
            exhausted = used >= total;
            details.Add(used >= 1073741824 && total >= 1073741824
                ? $"{used / 1073741824d:0.#} из {total / 1073741824d:0.#} ГиБ"
                : $"{SizeText(used)} из {SizeText(total)}");
            meter = new ProgressBar
            {
                Minimum = 0, Maximum = 1, Value = Math.Clamp((double)used / total, 0, 1),
                BorderThickness = new Thickness(0), Background = Ink("Line"),
                Foreground = Ink(exhausted ? "Danger" : (double)used / total >= .9 ? "Warn" : "Solid")
            }.Size(52, 4).MarginOf(0, 0, 9, 0);
            AutomationProperties.SetName(meter, "Использовано · " + details[0]);
            if (exhausted) details.Add("Лимит исчерпан");
        }
        else if (feed.UsedBytes is long bytes) details.Add(SizeText(bytes));
        if (feed.Expires is { } expires) details.Add($"{(expired ? "Истекла" : "до")} {expires.LocalDateTime:dd.MM.yy}");
        if (details.Count == 0) details.Add(feed.LastSuccess is { } last ? $"Обновлено {last.LocalDateTime:dd.MM HH:mm}" : "Подписка");
        string label = string.Join("  ·  ", details);
        var summary = new DockPanel().AddViews(meter, Txt(label, 12.5,
            expired || exhausted ? "Danger" : "Muted", wrap: true).Tip(label));
        if (meter != null) summary.SizeChanged += (_, e) => meter.ShowIf(e.NewSize.Width >= 275);
        return summary;
    }

    private static Grid TableColumns(params FrameworkElement[] cells)
    {
        var grid = new Grid();
        double[] widths = [2.4, 1.25, 1.15, 1.4];
        for (int i = 0; i < cells.Length; i++)
        {
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(widths[i], GridUnitType.Star) });
            Grid.SetColumn(cells[i], i);
            grid.AddViews(cells[i]);
        }
        return grid;
    }

    private static FrameworkElement TableHeader() =>
        V(TableColumns(Txt("Профиль", 12, "Muted", true), Txt("Страна", 12, "Muted", true),
            Txt("Протокол", 12, "Muted", true), Txt("Проверки", 12, "Muted", true)).MarginOf(12, 4, 46, 8), Line());

    private Button TableRow(Profile profile, bool selected, Action choose)
    {
        string region = Region(profile);
        string name = Friendly(profile);
        var title = Between(Txt(name, 14, "Ink", true).Tip(name), H(
            profile.Managed ? Badge("VPS").MarginOf(3, 0) : null,
            profile.Favorite ? Icon("starOn", 14, "Accent").MarginOf(4, 0) : null,
            selected ? Icon("check", 16, "Accent").MarginOf(4, 0) : null, Gap(9)),
            Mark(profile, 25).MarginOf(0, 0, 10, 0));
        var row = TableColumns(title, Txt(region == "" ? "—" : Regions.GetValueOrDefault(region, region), 13, "Muted", wrap: true).MarginOf(0, 0, 8, 0),
            Txt(profile.TypeLabel, 13, "Muted", wrap: true).MarginOf(0, 0, 8, 0), ProbeResults(profile) ?? Txt("—", 13, "Hint"));
        var button = Btn(row, choose, selected ? "selected" : "bare");
        if (selected) button.BorderBrush = Ink("Ring");
        button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        button.MinHeight = 44;
        button.Padding = new Thickness(12, 6, 12, 6);
        string summary = Summary(profile);
        button.ToolTip = name + Environment.NewLine + summary;
        AutomationProperties.SetName(button, name);
        AutomationProperties.SetHelpText(button, summary);
        if (selected) AutomationProperties.SetItemStatus(button, "Выбрано");
        return button;
    }
}
