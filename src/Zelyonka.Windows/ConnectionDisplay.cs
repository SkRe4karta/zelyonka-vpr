using System.Windows.Media.Animation;
using System.Windows.Shapes;

namespace Zelyonka.Windows;

internal sealed partial class MainWindow
{
    private FrameworkElement ConnectionDisplay(int index, Profile? current, SessionStatus state)
    {
        bool table = Pref.TableLayout;
        bool here = state.Busy && state.ProfileId == current?.Id;
        bool ready = here && state.Stage == ConnectionStage.Running;
        bool repair = here && state.Stage == ConnectionStage.Repair;
        bool working = here && !ready && !repair;
        var active = ready ? session.RunningRequest : null;
        var shown = active?.Profile ?? current;
        string region = shown == null ? "" : Region(shown);
        string status = here ? ready && state.Access == AccessMode.Adapter ? "Подключено" : state.Caption :
            state.Busy ? "Активен другой профиль" : "Отключено";
        string color = ready ? "Accent" : repair ? "Warn" : "Muted";
        var caption = Txt(status, 13, color, true).Limit(ready ? 154 : table && !Wide ? 223 : 255);
        caption.ToolTip = here ? state.Caption : status;
        var top = H(Icon(ready ? state.Access == AccessMode.Adapter ? "secure" : "globe" : working || repair ? "refresh" : "idle", 17, color),
            Gap(6), caption);
        if (ready)
        {
            counters = Txt("00:00:00", 12.5, "Muted", true);
            top.AddViews(Line(true).Size(1, 13).MarginOf(10), counters);
        }
        var name = Txt(current == null ? "Нет профиля" : Friendly(current),
            table ? Wide ? 24 : 20 : Wide ? 31 : 26, "Ink", true);
        name.ToolTip = name.Text;
        var description = Txt(current == null ? "Добавьте подключение" : Summary(current), 13, "Muted");
        description.ToolTip = description.Text;

        string action = here ? working ? "Отменить" : "Отключить" :
            state.Busy ? "К сеансу" : current == null ? "Добавить" : demo ? "Проверить" : "Подключить";
        string tip = here ? "Остановить подключение" : state.Busy ? "К активному профилю" :
            current == null ? "Добавить профиль" : demo ? "Проверить без подключения" : "Подключить профиль";
        var button = PowerControl(action, tip, working, ready, table, () =>
        {
            if (state.Busy && !here) JumpToActive();
            else Power(index, current);
        });

        bool pending = active?.PendingChanges(Data) == true;
        var modes = current != null && (!state.Busy || ready)
            ? ConnectionModes(current, active, pending) : null;
        FrameworkElement? stats = null;
        if (shown != null && shown.Access == AccessMode.Adapter && (!state.Busy || ready))
        {
            var down = receiveRate = Txt("—", table ? 16 : 19, "Ink", true);
            var up = sendRate = Txt("—", table ? 16 : 19, "Ink", true);
            StackPanel Metric(string icon, string label, TextBlock value)
            {
                value.TextAlignment = TextAlignment.Center;
                return V(H(Icon(icon, 14, "Accent"), Gap(5), Txt(label, 12, "Muted")).Centered(), Gap(4), value);
            }
            if (table && !Wide)
            {
                down.FontSize = up.FontSize = 12;
                stats = H(Icon("receive", 13, "Accent"), Gap(4), down,
                    Gap(14), Icon("send", 13, "Accent"), Gap(4), up);
            }
            else stats = Even(Metric("receive", "Приём", down), Metric("send", "Отдача", up));
            stats.MaxWidth = table ? 280 : 355;
        }
        else if (ready)
        {
            stats = V(Txt("Адрес прокси", 12, "Muted").Centered(), Gap(4),
                Txt("127.0.0.1:" + state.Port, 16, "Ink", true).Centered());
        }
        var waves = new WaveField(region, ready, table) { IsHitTestVisible = false };
        if (table)
        {
            var identity = V(top, Gap(4), name, Gap(3), description);
            identity.VerticalAlignment = VerticalAlignment.Center;
            var tools = new Grid();
            if (modes != null) tools.AddViews(modes);
            tools.VerticalAlignment = VerticalAlignment.Center;
            if (!Wide)
            {
                identity.AddViews(tools);
                description.ShowIf(modes == null);
                if (ready && shown?.Access == AccessMode.Adapter) identity.AddViews(Gap(3), stats);
            }
            var side = Wide ? H(tools, stats?.Size(218, 58).MarginOf(14, 0, 0, 0)) : H();
            var head = Between(identity, side, button.MarginOf(0, 0, Wide ? 19 : 12, 0));
            if (Wide && stats != null)
                head.SizeChanged += (_, e) =>
                {
                    bool stacked = e.NewSize.Width < 805;
                    stats.ShowIf(!stacked || ready && shown?.Access == AccessMode.Adapter);
                    side.Orientation = stacked ? Orientation.Vertical : Orientation.Horizontal;
                    stats.Margin = new Thickness(stacked ? 0 : 14, stacked ? 5 : 0, 0, 0);
                };
            return V(new Grid().AddViews(waves, head.MarginOf(Wide ? 22 : 12, Wide ? 13 : 7)), Line());
        }
        name.TextAlignment = description.TextAlignment = TextAlignment.Center;
        var title = V(top.Centered(), Gap(Wide ? 10 : 6), name, Gap(4), description).MarginOf(14, Wide ? 34 : 18, 14, 0);
        var orb = new Viewbox
        {
            StretchDirection = StretchDirection.DownOnly, Stretch = Stretch.Uniform,
            Child = button, Margin = new Thickness(5, 6, 5, 6)
        };
        var lower = V(stats, Gap(Wide ? 24 : 13));
        if (modes != null) lower.AddViews(Line(), new Border { Background = Ink("Panel"), Child = modes.Centered().MarginOf(6, 9) });
        var field = new Grid { ClipToBounds = true }.AddViews(waves, Frame(orb, title, lower));
        // Preserve a legible action and its label even at the minimum window height.
        field.SizeChanged += (_, e) =>
        {
            bool shortView = e.NewSize.Height < 354;
            stats?.ShowIf(!shortView);
            description.ShowIf(!shortView);
            title.Margin = new Thickness(14, shortView ? 7 : Wide ? 34 : 18, 14, 0);
            name.FontSize = shortView ? 19 : Wide ? 31 : 26;
        };
        return field;
    }

    private FrameworkElement ConnectionModes(Profile current, SessionRequest? active, bool pending)
    {
        var p = active?.Profile ?? current;
        var rules = active?.Rules ?? Data.Policy(current);
        string route = rules.HasLists || rules.Mode != TrafficMode.All ? "По правилам" : "Весь трафик";
        string hint = p.Access != AccessMode.Adapter ? "127.0.0.1:" + (active?.Settings.LocalPort ?? Pref.LocalPort) :
            rules.OnFailure == FailPolicy.Off ? "Без защиты при обрыве" : Protection[(int)rules.OnFailure];
        string method = p.Engine == Engine.OlcRtc ? "olcRTC" : p.Access switch
        {
            AccessMode.LocalProxy => "SOCKS5 + HTTP",
            AccessMode.SystemProxy => "Прокси Windows",
            _ => ConnectionLabel(p)
        };
        Button Menu(string icon, string text, string tip, Action act)
        {
            var b = Btn(H(Icon(icon, 15, "Accent"), Gap(5), Txt(text, 13, "Ink", true),
                Gap(5), Icon("down", 12, "Muted")), () => Safe(act), "bare", tip);
            b.Padding = new Thickness(4, 4, 4, 4);
            b.MinHeight = 31;
            return b;
        }
        var driver = Menu("monitor", method, "Режим подключения", () =>
        {
            if (current.Engine == Engine.OlcRtc) EditProfile(current);
            else PickTunnel(current);
        });
        var routing = Menu("routes", route, "Маршрутизация", () => OpenRules(current.CustomRules == null ? null : current.Id));
        var buttons = H(driver, Line(true).Size(1, 16).MarginOf(5), routing);
        var note = Txt(pending ? "Изменения после переподключения" : hint, 12,
            pending || p.Access == AccessMode.Adapter && rules.OnFailure == FailPolicy.Off ? "Warn" : "Muted");
        if (Pref.TableLayout)
        {
            buttons.HorizontalAlignment = Wide ? HorizontalAlignment.Center : HorizontalAlignment.Left;
            if (Wide) note.TextAlignment = TextAlignment.Center;
            else buttons.Margin = new Thickness(-6, 0, 0, 0);
        }
        else
        {
            buttons.Centered();
            note.TextAlignment = TextAlignment.Center;
        }
        return V(buttons, note);
    }

    private static Button PowerControl(string caption, string tip, bool working, bool ready, bool table, Action click)
    {
        double diameter = table ? 102 : 154;
        string ink = ready ? "Over" : "Accent";
        var glyph = Icon(working ? "refresh" : "power", table ? 28 : 43, ink).Centered();
        var label = Txt(caption, table ? 11 : 13, ink, true).Centered();
        var ring = new Ellipse { Fill = Ink("Tint"), Stroke = Ink("Ring"), StrokeThickness = 1, Opacity = .8 };
        var orb = new Ellipse
        {
            Fill = ready ? Ink("Solid") : new LinearGradientBrush(Ink("Surface").Color, Ink("Raised").Color, 70),
            Stroke = Ink(ready ? "Solid" : "Ring"), StrokeThickness = 1, Margin = new Thickness(table ? 6 : 9)
        };
        var face = new Grid().Size(diameter, diameter).AddViews(ring, orb, V(glyph, Gap(5), label).Centered());
        var button = Btn(face, click, "ghost", tip).Centered();
        button.Template = RoundButtonTemplate();
        button.Padding = new Thickness(0);
        button.MinHeight = 0;
        button.GotKeyboardFocus += (_, _) => { ring.Stroke = Ink("Ink"); ring.StrokeThickness = 2; };
        button.LostKeyboardFocus += (_, _) => { ring.Stroke = Ink("Ring"); ring.StrokeThickness = 1; };
        face.RenderTransformOrigin = new Point(.5, .5);
        var zoom = new ScaleTransform();
        face.RenderTransform = zoom;
        void Scale(double to)
        {
            if (!SystemParameters.ClientAreaAnimation) return;
            var anim = new DoubleAnimation(to, TimeSpan.FromMilliseconds(130))
                { EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut } };
            zoom.BeginAnimation(ScaleTransform.ScaleXProperty, anim);
            zoom.BeginAnimation(ScaleTransform.ScaleYProperty, anim);
        }
        button.MouseEnter += (_, _) => Scale(1.04);
        button.MouseLeave += (_, _) => Scale(1);
        button.PreviewMouseLeftButtonDown += (_, _) => Scale(.96);
        button.PreviewMouseLeftButtonUp += (_, _) => Scale(1.04);
        return button;
    }
}
