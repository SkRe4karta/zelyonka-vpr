using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using Zelyonka.Core;
using Zelyonka.Windows;

namespace Zelyonka.UiChecks;

internal static class ControlChecks
{
    internal static IEnumerable<FrameworkElement> Elements(DependencyObject root)
    {
        if (root is UIElement { Visibility: not Visibility.Visible }) yield break;
        if (root is FrameworkElement element) yield return element;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
            foreach (var child in Elements(VisualTreeHelper.GetChild(root, i)))
                yield return child;
    }

    internal static void VerifyControls(FrameworkElement root, string scene)
    {
        var views = Elements(root).ToArray();
        RenderChecks.VerifyLayout(root, views);
        if (scene is "proxy-system" or "proxy-local" or "running-short" or "stopping" or "setup" or "starting" or "repair")
        {
            var labels = views.OfType<TextBlock>().Select(t => t.Text).ToHashSet();
            bool good = scene switch
            {
                "proxy-system" or "proxy-local" => labels.Contains("127.0.0.1:9000") && !labels.Contains("127.0.0.1:8000") &&
                    !labels.Contains("Подключено") && !labels.Contains("Приём") && !labels.Contains("Отдача"),
                "running-short" => labels.Contains("Адаптер активен") && labels.Any(t => t.StartsWith("00:42:")) &&
                    views.OfType<TextBlock>().Count(t => AutomationProperties.GetHelpText(t).StartsWith("Скорость ")) == 2,
                "stopping" => labels.Contains("Отключение") && views.OfType<Button>().Any(b =>
                    AutomationProperties.GetName(b) == "Отключение" && !b.IsEnabled),
                "starting" => labels.Contains("Отменить") && labels.Contains("Настройка защиты Windows"),
                "repair" => labels.Contains(Broker.MediaRepair) && labels.Contains("Отключить"),
                "setup" => labels.Contains("Требуется настройка") && labels.Contains("Настроить"),
                _ => false
            };
            if (!good) throw new InvalidOperationException("The view does not reflect the supplied connection state.");
        }
        if (scene == "failure-details" && (!views.Any(v => KeyboardNavigation.GetTabNavigation(v) == KeyboardNavigationMode.Cycle) ||
            !views.OfType<Button>().Any(b => b.IsEnabled && AutomationProperties.GetName(b) == "Закрыть")))
            throw new InvalidOperationException("The problem dialog must have contained keyboard navigation and a close action.");
        if (scene.StartsWith("toast", StringComparison.Ordinal))
        {
            var live = scene == "toast" ? AutomationLiveSetting.Polite : AutomationLiveSetting.Assertive;
            if (!views.OfType<TextBlock>().Any(x => AutomationProperties.GetLiveSetting(x) == live) ||
                !views.OfType<Button>().Any(b => AutomationProperties.GetName(b) == "Закрыть уведомление" &&
                    AutomationProperties.GetAcceleratorKey(b) == "Esc"))
                throw new InvalidOperationException("Notifications must be announced and dismissible.");
        }
        if (scene == "startup-failure" && (!views.OfType<Button>().Any(b =>
                AutomationProperties.GetName(b) == "Автоподключение пропущено · Подробнее") ||
            views.OfType<TextBlock>().Any(x => x.Text.Contains("Подробности проверки"))))
            throw new InvalidOperationException("Hidden startup must retain the error without revealing details.");
        if (scene.StartsWith("many-feeds", StringComparison.Ordinal))
        {
            if (!views.OfType<Button>().Any(b => AutomationProperties.GetName(b) == "Следующие источники" && b.IsEnabled))
                throw new InvalidOperationException("No forward control for overflowing source strip.");
            if (!views.OfType<TextBlock>().Any(x => x.Text.Contains("Лимит исчерпан") && x.Text.Contains("Истекла")))
                throw new InvalidOperationException("Subscription state must be communicated by text.");
        }
        if (scene is "wire" or "amnezia" &&
            !views.OfType<Button>().Any(b => AutomationProperties.GetHelpText(b).Contains("UDP ") &&
                AutomationProperties.GetItemStatus(b) == "Выбрано"))
            throw new InvalidOperationException("The selected managed profile is missing its port.");
        if (scene is "first" or "first-wide" && views.OfType<Button>().Count(b =>
                AutomationProperties.GetName(b).StartsWith("Тип · ") && AutomationProperties.GetItemStatus(b) == "Выбрано") != 1)
            throw new InvalidOperationException("Exactly one connection type must be selected on first launch.");
        foreach (var item in views)
        {
            if (item is Button or CheckBox or TextBox or PasswordBox or ComboBox)
            {
                if (string.IsNullOrWhiteSpace(AutomationProperties.GetName(item)) &&
                    item is not ContentControl { Content: string { Length: > 0 } })
                    throw new InvalidOperationException($"{scene} {item.GetType().Name} has no accessible name.");

                if (LayoutInformation.GetLayoutClip(item) is { } clip &&
                    (item.RenderSize.Width - clip.Bounds.Width > 1 || item.RenderSize.Height - clip.Bounds.Height > 1))
                    throw new InvalidOperationException($"{scene} {item.GetType().Name} clipped {item.RenderSize} vs {clip.Bounds.Size}.");
            }
        }
    }

    internal static void VerifyStyle()
    {
        if (MainWindow.ProtocolSection(0, null) != 1 || MainWindow.ProtocolSection(2, null) != 0 ||
            MainWindow.ProtocolSection(1, Engine.WireGuard) != 3 || MainWindow.ProtocolSection(1, Engine.AmneziaWG) != 4)
            throw new InvalidOperationException("Protocol settings must match the current protocol filter.");
        if (MainWindow.SessionNoticeTitle(new SessionStatus(ConnectionStage.Failed, "Отключено")) == null ||
            MainWindow.SessionNoticeTitle(new SessionStatus(ConnectionStage.Repair, "Повтор", "Ошибка")) == null ||
            MainWindow.SessionNoticeTitle(new SessionStatus(ConnectionStage.Running, "Подключено")) != null)
            throw new InvalidOperationException("The failure indicator must track the session state.");
        foreach (var theme in new[] { Theme.Dark, Theme.Light })
        {
            Ui.ApplyTheme(theme);
            if (!SystemParameters.HighContrast)
            {
                foreach (string background in new[] { "Surface", "Panel", "Raised", "Soft", "Tint" })
                {
                    foreach (string foreground in new[] { "Ink", "Muted", "Hint", "Accent" })
                        Contrast(foreground, background, 4.5);
                    foreach (string control in new[] { "Disabled", "Toggle", "Ring", "InputLine" })
                        Contrast(control, background, 3);
                }
                Contrast("Danger", "DangerTint", 4.5);
                Contrast("Warn", "WarnTint", 4.5);
                Contrast("Over", "Solid", 4.5);
                Contrast("White", "Disabled", 3);
                Contrast("White", "Toggle", 3);
            }
            var icon = Elements(Ui.Icon("power")).OfType<System.Windows.Shapes.Path>().Single();
            var second = Elements(Ui.Icon("power", 30, "Accent")).OfType<System.Windows.Shapes.Path>().Single();
            if (!icon.Data.IsFrozen || !ReferenceEquals(icon.Data, second.Data) || icon.Stroke == second.Stroke && !SystemParameters.HighContrast)
                throw new InvalidOperationException("Icon geometry should be shared without retaining its theme or size.");

            const string label = "Настроить обновление и проверить соединение";
            var action = Ui.ActionButton(label, () => { }, "node");
            var button = Ui.Btn(label);
            var toggle = Ui.Switch(label, false);
            var chooser = Ui.Select(0, label);
            var field = Ui.Box();
            var items = Ui.V(action, button, toggle, chooser, Ui.Field("Подписка", field, "Подсказка"));
            items.Measure(new Size(164, double.PositiveInfinity));
            items.Arrange(new Rect(0, 0, 164, items.DesiredSize.Height));
            items.UpdateLayout();
            if (new Control[] { action, button, toggle, chooser }.Any(c => c.ActualHeight <= 40))
                throw new InvalidOperationException("Long captions need to wrap in constrained space.");
            if (button.FocusVisualStyle == null || toggle.FocusVisualStyle == null ||
                AutomationProperties.GetName(field) != "Подписка" || AutomationProperties.GetHelpText(field) != "Подсказка")
                throw new InvalidOperationException("Keyboard or accessible labelling styles are missing.");
        }
    }

    private static void Contrast(string text, string background, double minimum)
    {
        static double Linear(byte value)
        {
            double channel = value / 255d;
            return channel <= .04045 ? channel / 12.92 : Math.Pow((channel + .055) / 1.055, 2.4);
        }
        static double Luminance(Color color) => .2126 * Linear(color.R) + .7152 * Linear(color.G) + .0722 * Linear(color.B);
        double a = Luminance(Ui.Ink(text).Color), b = Luminance(Ui.Ink(background).Color);
        double ratio = (Math.Max(a, b) + .05) / (Math.Min(a, b) + .05);
        if (ratio < minimum)
            throw new InvalidOperationException($"Insufficient contrast for {text} on {background}, ratio {ratio:F2}.");
    }
}
