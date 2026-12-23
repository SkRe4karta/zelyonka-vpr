using System.Windows.Automation;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private Engine firstWire = Engine.AmneziaWG;
    private (Engine Engine, TextBox Input)? firstImport;

    private FrameworkElement FirstConnection(int index)
    {
        var selected = index == 0 ? Engine.Xray : index == 2 ? Engine.OlcRtc : firstWire;
        var choices = new System.Windows.Controls.Primitives.UniformGrid { Columns = DeveloperMode ? (Wide ? 4 : 2) : 3 };
        void Choice(Engine engine, string title, string hint, string icon)
        {
            bool current = selected == engine;
            var button = Btn(H(Icon(icon, 17, current ? "Accent" : "Muted"), Gap(7),
                Txt(engine == Engine.OlcRtc ? "olcRTC" : title, 13, current ? "Accent" : "Ink", current)), () =>
            {
                if (current) return;
                if (engine is Engine.AmneziaWG or Engine.WireGuard) firstWire = engine;
                Go(engine == Engine.Xray ? 0 : engine == Engine.OlcRtc ? 2 : 1);
            }, current ? "selected" : "bare", hint);
            if (current) button.BorderBrush = Ink("Ring");
            button.Padding = new Thickness(4);
            AutomationProperties.SetName(button, "Тип · " + title);
            AutomationProperties.SetHelpText(button, hint);
            if (current) AutomationProperties.SetItemStatus(button, "Выбрано");
            button.MinHeight = 38;
            choices.Children.Add(button.MarginOf(2, 2));
        }
        Choice(Engine.Xray, "Xray", "Подписка или отдельный узел", "xray");
        Choice(Engine.AmneziaWG, "AmneziaWG", "Конфигурация или установка на VPS", "awg");
        Choice(Engine.WireGuard, "WireGuard", "Конфигурация или установка на VPS", "wg");
        if (DeveloperMode)
            Choice(Engine.OlcRtc, "olcRTC / WebRTC", "Приглашение или встреча Телемоста", "rtc");

        var raw = Box("", index == 0 ? XrayImport.Limit : index == 1 ? 524288 : RtcShare.Limit, true);
        firstImport = (selected, raw);
        raw.Height = Wide ? 84 : 62;
        AutomationProperties.SetName(raw, "Данные первого подключения");
        void Continue()
        {
            string value = raw.Text.Trim();
            if (value.Length == 0)
            {
                if (index == 2) Keep(() => ImportMeeting());
                else AddProfile(index);
                return;
            }
            if (index == 0)
            {
                if (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    Keep(() => XrayInput(Subscriptions.CheckUrl(value).AbsoluteUri));
                else ReviewXray(XrayImport.Parse(value));
            }
            else if (index == 1)
            {
                var parsed = WireConfig.Parse(value);
                var item = parsed.CreateProfile(parsed.Amnezia ? "AmneziaWG" : "WireGuard");
                Push(() => ReviewProfiles([item]));
            }
            else if (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || value.All(char.IsAsciiDigit))
            {
                var room = RtcConfig.NormalizeRoom(ServiceKind.Telemost, value);
                Keep(() => MeetingForm(null, false, telemost: true, initialRoom: room));
            }
            else Keep(() => ImportMeeting(value));
        }
        string label = index switch
        {
            0 => "Ссылка подписки или конфигурация",
            1 => "Конфигурация .conf",
            _ => "Ссылка olcrtc:// или встреча Телемоста"
        };
        AutomationProperties.SetHelpText(raw, label);
        var paste = ActionButton("Вставить", () => Safe(() => PasteImport(raw)), "clipboard", "soft");
        var scan = ActionButton("QR-код", () => ScanQr(text => { raw.Text = text; Continue(); }), "qr", "soft");
        var proceed = ActionButton("Продолжить", () => Safe(Continue), "next");
        raw.TextChanged += (_, _) => proceed.IsEnabled = !string.IsNullOrWhiteSpace(raw.Text);
        proceed.IsEnabled = false;
        var actions = V(Caption(label), ProtectedImport(raw), Gap(9), Pair(paste, scan), Gap(11), proceed, Gap(16), Line(), Gap(9));
        if (index == 0)
            actions.AddViews(Row("Добавить подписку", "Настроить обновление и фильтр", () => AddProfile(0), "link"),
                Row("Открыть файл", null, () => ImportFile(0), "file"));
        else if (index == 1)
            actions.AddViews(Row("Установить на VPS", firstWire == Engine.AmneziaWG ? "AmneziaWG 3.1" : "WireGuard",
                () => NewWire(firstWire), "monitor"), Row("Открыть файл", ".conf или ZIP", () => ImportFile(1), "file"));
        else
            actions.AddViews(Row("Создать встречу", "Яндекс Телемост и установка на VPS",
                () => Keep(() => MeetingForm(null, false, telemost: true)), "rtc"),
                Row("Импорт olcRTC", "Ссылка, файл или текст", () => Keep(() => ImportMeeting()), "file"));
        var welcome = V(Icon("logo", Wide ? 36 : 24, "Accent").Centered(), Gap(6),
            Heading("Первое подключение", Wide ? 25 : 20, false).Centered());
        var intro = new Grid().AddViews(new WaveField(ribbon: true) { IsHitTestVisible = false },
            welcome.MarginOf(9, Wide ? 24 : 12));
        var form = V(Card(choices, "Panel", 12, 3, "Line"), Gap(9), actions);
        var content = V(intro, form.MarginOf(Wide ? 22 : 14, Wide ? 20 : 12));
        content.MaxWidth = 640;
        content.VerticalAlignment = VerticalAlignment.Center;
        var scroll = Scroll(content.MarginOf(Wide ? 32 : 16, Wide ? 24 : 14));
        scroll.VerticalContentAlignment = VerticalAlignment.Center;
        return scroll;
    }
}
