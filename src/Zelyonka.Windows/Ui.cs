using System.Windows.Automation;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using Microsoft.Win32;

namespace Zelyonka.Windows;

internal static class Ui
{
    internal static bool Dark
    {
        get; private set;
    }
    internal static SolidColorBrush Paint(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }
    internal static SolidColorBrush Ink(string name = "Ink") => (SolidColorBrush)Application.Current.Resources[name];

    internal static void ApplyTheme(Theme theme)
    {
        bool systemDark = false;
        if (theme == Theme.System)
        {
            try
            {
                systemDark = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException) { }
        }
        Dark = theme == Theme.Dark || theme == Theme.System && systemDark;
        void Set(string key, string day, string night) => Application.Current.Resources[key] = Paint(Dark ? night : day);
        Set("Ink", "#172428", "#F1F6F7");
        Set("Muted", "#526269", "#A9B6BF");
        Set("Hint", "#5B6A72", "#9BABB6");
        Set("Surface", "#FFFFFF", "#14191E");
        Set("Panel", "#F6F9FA", "#10161B");
        Set("Line", "#DEE6E8", "#2B353D");
        Set("InputLine", "#7D8D94", "#71828D");
        Set("Soft", "#F0F4F5", "#202830");
        Set("Raised", "#FAFCFC", "#192127");
        Set("Tint", "#E6F7F1", "#16332E");
        Set("Accent", "#007354", "#70EBC0");
        Set("Toggle", "#00815E", "#16876A");
        Set("Solid", "#007858", "#70EABC");
        Set("Over", "#FFFFFF", "#092C24");
        Set("Disabled", "#727D83", "#71828D");
        Set("Hover", "#008462", "#91F9D8");
        Set("Ring", "#4C8976", "#448F7B");
        Set("Danger", "#AF293B", "#FF989C");
        Set("DangerTint", "#FFF0F1", "#432326");
        Set("Warn", "#875A10", "#F2CF88");
        Set("WarnTint", "#FFF7E4", "#332B1F");
        Set("Overlay", "#65082019", "#A0000805");
        Set("Clear", "#00FFFFFF", "#00000000");
        Set("White", "#FFFFFF", "#FFFFFF");
        if (SystemParameters.HighContrast)
        {
            void Use(SolidColorBrush brush, params string[] roles)
            {
                foreach (string role in roles) Application.Current.Resources[role] = brush;
            }
            Use(SystemColors.WindowBrush, "Panel", "Surface", "Soft", "Raised", "Tint", "WarnTint", "DangerTint", "White");
            Use(SystemColors.WindowTextBrush, "Ink", "Muted", "Hint", "Accent", "Line", "InputLine", "Warn", "Danger",
                "Ring", "Disabled", "Toggle");
            Use(SystemColors.HighlightBrush, "Solid", "Hover");
            Use(SystemColors.HighlightTextBrush, "Over");
        }
    }

    internal static T MarginOf<T>(this T view, double x, double y = 0, double? r = null, double? b = null) where T : FrameworkElement
    {
        view.Margin = new Thickness(x, y, r ?? x, b ?? y);
        return view;
    }
    internal static T Tip<T>(this T view, string tip) where T : FrameworkElement
    {
        view.ToolTip = tip;
        AutomationProperties.SetName(view, tip);
        return view;
    }
    internal static T Centered<T>(this T view) where T : FrameworkElement
    {
        view.HorizontalAlignment = HorizontalAlignment.Center;
        view.VerticalAlignment = VerticalAlignment.Center;
        return view;
    }
    internal static T ShowIf<T>(this T view, bool visible) where T : FrameworkElement
    {
        view.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        return view;
    }
    internal static T AddViews<T>(this T panel, params UIElement?[] children) where T : Panel
    {
        foreach (var child in children)
            if (child != null)
                panel.Children.Add(child);
        return panel;
    }
    internal static StackPanel V(params UIElement?[] children) => new StackPanel().AddViews(children);
    internal static StackPanel H(params UIElement?[] children) => new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center }.AddViews(children);
    internal static FrameworkElement Gap(double height = 10) => new Border { Height = height, Width = height, IsHitTestVisible = false };
    internal static Border Line(bool vertical = false) => new() { Height = vertical ? double.NaN : 1, Width = vertical ? 1 : double.NaN, Background = Ink("Line") };
    internal static DockPanel Between(UIElement content, UIElement right, UIElement? left = null)
    {
        DockPanel.SetDock(right, Dock.Right);
        if (left != null)
            DockPanel.SetDock(left, Dock.Left);
        return new DockPanel().AddViews(right, left, content);
    }
    internal static DockPanel Frame(UIElement content, UIElement? top = null, UIElement? bottom = null)
    {
        if (top != null)
            DockPanel.SetDock(top, Dock.Top);
        if (bottom != null)
            DockPanel.SetDock(bottom, Dock.Bottom);
        return new DockPanel().AddViews(top, bottom, content);
    }
    internal static UniformGrid Even(params UIElement?[] elements) => new UniformGrid { Rows = 1 }.AddViews(elements);
    internal static Grid Columns(UIElement left, UIElement right, double leftSize = 0, double rightSize = 0)
    {
        var g = new Grid();
        static GridLength Size(double n) => n == 0 ? new GridLength(1, GridUnitType.Star) : new GridLength(n);
        g.ColumnDefinitions.Add(new()
        {
            Width = Size(leftSize)
        });
        g.ColumnDefinitions.Add(new()
        {
            Width = Size(rightSize)
        });
        Grid.SetColumn(right, 1);
        return g.AddViews(left, right);
    }
    internal static ScrollViewer Scroll(UIElement view) => new()
    {
        Content = view,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        PanningMode = PanningMode.VerticalOnly,
        Focusable = false
    };
    internal static Border Card(UIElement? inside = null, string fill = "Soft", double radius = 12, double pad = 12, string? outline = null) => new()
    {
        Child = inside,
        CornerRadius = new CornerRadius(radius),
        Padding = new Thickness(pad),
        Background = Ink(fill),
        BorderBrush = outline == null ? null : Ink(outline),
        BorderThickness = new Thickness(outline == null ? 0 : 1)
    };
    internal static Border FormGroup(string title, string icon, params UIElement?[] children)
    {
        var heading = H(Icon(icon, 19, "Accent"), Gap(9), Txt(title, 16, "Ink", true));
        return Card(V(heading, Gap(16)).AddViews(children), "Raised", 14, 16, "Line");
    }
    internal static TextBlock Txt(string text, double size = 14, string tone = "Ink", bool bold = false, bool wrap = false) => new()
    {
        Text = text,
        FontSize = size,
        Foreground = Ink(tone),
        FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
        VerticalAlignment = VerticalAlignment.Center,
        TextTrimming = wrap ? TextTrimming.None : TextTrimming.CharacterEllipsis,
        TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
        LineHeight = wrap ? Math.Round(size * 1.48) : double.NaN
    };
    internal static TextBlock Detail(string text, string tone = "Muted") => Txt(text, 12.5, tone, false, true);
    internal static Border Badge(string text, string tone = "Accent", string fill = "Tint")
    {
        var b = Card(Txt(text, 11.5, tone, true), fill, 6, 0);
        b.Padding = new Thickness(8, 3, 8, 3);
        b.VerticalAlignment = VerticalAlignment.Center;
        return b;
    }
    internal static Border Note(string text, string icon = "info", string tone = "Muted", string fill = "Soft")
    {
        var glyph = Icon(icon, 17, tone).MarginOf(0, 1, 9, 0);
        glyph.VerticalAlignment = VerticalAlignment.Top;
        return Card(new DockPanel().AddViews(glyph, Detail(text, tone)), fill, 10, 12);
    }

    internal static Button Btn(object content, Action? click = null, string style = "soft", string? tip = null)
    {
        var (bg, fg) = style switch
        {
            "primary" => ("Solid", "Over"),
            "ghost" => ("Clear", "Muted"),
            "text" => ("Clear", "Accent"),
            "line" => ("Surface", "Ink"),
            "danger" => ("DangerTint", "Danger"),
            "selected" => ("Tint", "Accent"),
            "bare" => ("Clear", "Ink"),
            _ => ("Soft", "Accent")
        };
        var b = new Button { Content = content, Style = (Style)Application.Current.Resources["Button"], Background = Ink(bg), Foreground = Ink(fg) };
        if (style == "line" || SystemParameters.HighContrast && style is "danger" or "selected")
            b.BorderBrush = Ink("Line");
        if (content is TextBlock text) AutomationProperties.SetName(b, text.Text);
        if (tip != null)
            b.Tip(tip);
        if (click != null)
            b.Click += (_, _) => click();
        return b;
    }
    internal static Button ActionButton(string caption, Action action, string icon = "", string style = "primary")
    {
        string fg = style switch
        {
            "primary" => "Over",
            "danger" => "Danger",
            "line" => "Ink",
            "bare" => "Ink",
            "ghost" => "Muted",
            _ => "Accent"
        };
        var b = Btn(icon.Length == 0 ? caption :
            new DockPanel().AddViews(Icon(icon, 17, fg).MarginOf(0, 0, 8, 0), Txt(caption, 13.4, fg, true, true)),
            action, style);
        AutomationProperties.SetName(b, caption);
        b.MinHeight = 40;
        return b;
    }
    internal static Button IconButton(string glyph, string tip, Action action, string tone = "Muted", double size = 17)
    {
        var b = Btn(Icon(glyph, size, tone), action, "ghost", tip);
        b.Padding = new Thickness(5);
        b.MinHeight = 30;
        b.MinWidth = 30;
        return b;
    }
    internal static Button Row(string title, string? desc, Action action, string icon = "", string style = "bare", string tail = "next")
    {
        var label = V(Txt(title, 14, style == "danger" ? "Danger" : "Ink", true, true),
            !string.IsNullOrEmpty(desc) ? Detail(desc).MarginOf(0, 3, 0, 0) : null);
        var b = Btn(Between(label, Icon(tail, 16, "Muted").MarginOf(9, 0, 0, 0),
            icon.Length > 0 ? Icon(icon, 19, style == "danger" ? "Danger" : "Accent").MarginOf(0, 0, 12, 0) : null), action, style);
        b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        b.Padding = new Thickness(11, 10, 11, 10);
        AutomationProperties.SetName(b, title);
        if (!string.IsNullOrEmpty(desc)) AutomationProperties.SetHelpText(b, desc);
        return b;
    }
    internal static TextBox Box(string text = "", int max = 255, bool multiline = false)
    {
        var box = new TextBox { MaxLength = max, Text = text, AcceptsReturn = multiline, SpellCheck = { IsEnabled = false } };
        if (multiline)
        {
            box.Height = 122;
            box.VerticalContentAlignment = VerticalAlignment.Top;
            box.TextWrapping = TextWrapping.Wrap;
            box.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
            box.FontFamily = new FontFamily("Cascadia Mono, Consolas");
            box.FontSize = 12;
        }
        return box;
    }
    internal static PasswordBox Secret(string value = "", int max = 4096) => new() { MaxLength = max, Password = value };
    internal static ComboBox Select(int selected, params string[] items)
    {
        var picker = new ComboBox { ItemsSource = items, SelectedIndex = Math.Clamp(selected, 0, items.Length - 1) };
        picker.PreviewMouseWheel += (_, e) =>
        {
            if (picker.IsDropDownOpen)
                return;
            e.Handled = true;
            if (picker.Parent is UIElement parent)
                parent.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta)
                {
                    RoutedEvent = UIElement.MouseWheelEvent,
                    Source = parent
                });
        };
        return picker;
    }
    internal static CheckBox Switch(string label, bool value, Action<bool>? change = null)
    {
        var c = new CheckBox { Content = Txt(label, 13.5, "Ink", false, true), IsChecked = value };
        if (change != null)
            c.Click += (_, _) => change(c.IsChecked == true);
        AutomationProperties.SetName(c, label);
        return c;
    }
    internal static StackPanel Field(string title, FrameworkElement view, string? hint = null)
    {
        // Privacy covers and the trailing browse / regenerate buttons wrap the actual editor.
        // Label the focusable field, never the outer panel or the current input value.
        static FrameworkElement? Editor(UIElement element)
        {
            if (element is TextBox or PasswordBox or ComboBox) return (FrameworkElement)element;
            if (element is Panel panel)
                foreach (UIElement child in panel.Children)
                    if (Editor(child) is { } editor) return editor;
            if (element is Border { Child: { } inner }) return Editor(inner);
            return null;
        }
        var target = Editor(view) ?? view;
        var label = Txt(title, 13.5, "Ink", true, true);
        AutomationProperties.SetName(target, title);
        AutomationProperties.SetLabeledBy(target, label);
        if (!string.IsNullOrEmpty(hint)) AutomationProperties.SetHelpText(target, hint);
        return V(label, Gap(6), view, hint == null ? null : Detail(hint).MarginOf(1, 5, 0, 0)).MarginOf(0, 0, 0, 14);
    }
    internal static Border Segments(string[] names, int selected, Action<int> change)
    {
        var group = new UniformGrid { Rows = 1 };
        for (int i = 0; i < names.Length; i++)
        {
            int k = i;
            var b = Btn(names[i], () => change(k), i == selected ? "selected" : "ghost");
            b.FontSize = 12.8;
            b.Padding = new Thickness(4);
            b.MinHeight = 34;
            b.FontWeight = i == selected ? FontWeights.SemiBold : FontWeights.Normal;
            if (i == selected)
            {
                b.BorderBrush = Ink("Ring");
                AutomationProperties.SetItemStatus(b, "Выбрано");
            }
            AutomationProperties.SetName(b, names[i]);
            group.Children.Add(b);
        }
        return Card(group, "Panel", 11, 4, "Line");
    }
    internal static TextBlock Heading(string text, double size, bool wrap = true)
    {
        var title = Txt(text, size, "Ink", true, wrap);
        AutomationProperties.SetHeadingLevel(title, AutomationHeadingLevel.Level1);
        return title;
    }
    internal static TextBlock Caption(string s)
    {
        var caption = Txt(s, 16, "Ink", true, true).MarginOf(0, 7, 0, 10);
        AutomationProperties.SetHeadingLevel(caption, AutomationHeadingLevel.Level2);
        return caption;
    }
    // Key by the built-in path data, never by a user-supplied label or an unknown icon name.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Geometry> IconPaths = new();
    internal static Viewbox Icon(string name, double size = 20, string tone = "Muted")
    {
        if (!Glyphs.TryGetValue(name, out var shape))
            shape = Glyphs["info"];
        var canvas = new Canvas { Width = 24, Height = 24 };
        var p = new System.Windows.Shapes.Path
        {
            Data = IconPaths.GetOrAdd(shape, static data =>
            {
                var path = Geometry.Parse(data);
                path.Freeze();
                return path;
            }),
            Stroke = Ink(tone),
            StrokeThickness = name == "power" ? 1.94 : 1.75,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            StrokeLineJoin = PenLineJoin.Round
        };
        if (name is "logo" or "starOn")
        {
            p.Fill = Ink(tone);
            p.Stroke = null;
        }
        canvas.Children.Add(p);
        return new Viewbox { Child = canvas, Height = size, Width = size, VerticalAlignment = VerticalAlignment.Center, IsHitTestVisible = false };
    }
    private static readonly Dictionary<string, string> Glyphs = new()
    {
        ["sun"] = "M12,2 V4 M12,20 V22 M2,12 H4 M20,12 H22 M5,5 L6.5,6.5 M17.5,17.5 L19,19 M5,19 L6.5,17.5 M17.5,6.5 L19,5 M12,7 a5,5 0 1 0 .01,0",
        ["moon"] = "M20.5,14 A9,9 0 0 1 10,3.5 A9,9 0 1 0 20.5,14 Z",
        ["secure"] = "M12,2 L3.5,5.5 V11 Q3.5,18 12,22 Q20.5,18 20.5,11 V5.5 Z M8.5,12 L11,14.5 16,9",
        ["idle"] = "M12,2 L3.5,5.5 V11 Q3.5,18 12,22 Q20.5,18 20.5,11 V5.5 Z M9,12 H15",
        ["receive"] = "M12,3 V21 M5,14 L12,21 19,14",
        ["send"] = "M12,21 V3 M5,10 L12,3 19,10",
        ["logo"] = "M3,2 H23 L18.8,7.4 H1 Z M9.3,9 H16 L6,22 H0 Z M13,16.7 H24 L22,22 H8.7 Z",
        ["power"] = "M12,2 L12,12 M6.25,5.25 A9,9 0 1 0 17.75,5.25",
        ["xray"] = "M5,5 L19,19 M5,19 L19,5 M5,3 a2,2 0 1 0 .01,0 M19,3 a2,2 0 1 0 .01,0 M5,17 a2,2 0 1 0 .01,0 M19,17 a2,2 0 1 0 .01,0",
        ["wg"] = "M12,2 L21,6 V11 C21,16 17,20 12,22 C7,20 3,16 3,11 V6 Z M14,7 L9,12 H15 L10,17",
        ["awg"] = "M12,2 L21,6 V11 C21,16 17,20 12,22 C7,20 3,16 3,11 V6 Z M8.7,15 L12,7 15.3,15 M10,13 H14",
        ["rtc"] = "M2,10 V14 M7,6 V18 M12,2 V22 M17,7 V17 M22,10 V14",
        ["settings"] = "M10,2 H14 L14.7,4.7 17,6 19.8,5.5 22,9 20,11 V13 L22,15 19.8,18.5 17,18 14.7,19.3 14,22 H10 L9.3,19.3 7,18 4.2,18.5 2,15 4,13 V11 L2,9 4.2,5.5 7,6 9.3,4.7 Z M12,8.5 a3.5,3.5 0 1 0 .01,0",
        ["check"] = "M4,12 L9,17 20,6",
        ["plus"] = "M4,12 H20 M12,4 V20",
        ["cross"] = "M5,5 L19,19 M5,19 L19,5",
        ["back"] = "M20,12 H4 M11,5 L4,12 11,19",
        ["next"] = "M9,5 L16,12 9,19",
        ["previous"] = "M15,5 L8,12 15,19",
        ["down"] = "M5,9 L12,16 19,9",
        ["up"] = "M5,15 L12,8 19,15",
        ["min"] = "M4,12 H20",
        ["max"] = "M5,5 H19 V19 H5 Z",
        ["restore"] = "M4,8 H16 V20 H4 Z M8,8 V4 H20 V16 H16",
        ["panel"] = "M4,3.5 H20 Q22,3.5 22,5.5 V18.5 Q22,20.5 20,20.5 H4 Q2,20.5 2,18.5 V5.5 Q2,3.5 4,3.5 Z M13,3.5 V20.5",
        ["search"] = "M10,3 a7,7 0 1 0 .01,0 M15,15 L21,21",
        ["link"] = "M9,15 L15,9 M7,12 L4,15 A4.2,4.2 0 0 0 10,21 L14,17 M17,12 L20,9 A4.2,4.2 0 0 0 14,3 L10,7",
        ["node"] = "M4,3 H20 Q22,3 22,5 V9 Q22,11 20,11 H4 Q2,11 2,9 V5 Q2,3 4,3 Z M4,14 H20 Q22,14 22,16 V19 Q22,21 20,21 H4 Q2,21 2,19 V16 Q2,14 4,14 Z M6,7 H7 M6,17.5 H7",
        ["monitor"] = "M2,4 H22 V17 H2 Z M12,17 V21 M8,21 H16",
        ["routes"] = "M5,3 a2,2 0 1 0 .01,0 M7,5 H16 a3.5,3.5 0 0 1 0,7 H8 a3.5,3.5 0 0 0 0,7 H17 M19,17 a2,2 0 1 0 .01,0",
        ["lock"] = "M5,10 H19 Q21,10 21,12 V20 Q21,22 19,22 H5 Q3,22 3,20 V12 Q3,10 5,10 Z M7,10 V7 A5,5 0 1 1 17,7 V10 M12,15 V17",
        ["globe"] = "M12,2 a10,10 0 1 0 .01,0 M2,12 H22 M12,2 C6,7 6,17 12,22 C18,17 18,7 12,2",
        ["file"] = "M5,2 H14 L20,8 V22 H5 Z M14,2 V8 H20 M9,13 H16 M9,17 H14",
        ["edit"] = "M3,21 L4,15 16,3 Q17,2 18,3 L21,6 Q22,7 21,8 L9,20 Z M14,5 L19,10",
        ["more"] = "M5,11 a1,1 0 1 0 .01,0 M12,11 a1,1 0 1 0 .01,0 M19,11 a1,1 0 1 0 .01,0",
        ["refresh"] = "M21,10 A9,9 0 0 0 5,6 L3,9 M3,4 V9 H8 M3,14 A9,9 0 0 0 19,18 L21,15 M21,20 V15 H16",
        ["info"] = "M12,2 a10,10 0 1 0 .01,0 M12,11 V17 M12,7 V7.5",
        ["alert"] = "M10.25,4 Q12,1 13.75,4 L22,18 Q23.5,21 20,21 H4 Q.5,21 2,18 Z M12,9 V13 M12,17 V17.25",
        ["remove"] = "M3,6 H21 M9,6 V3 H15 V6 M6,6 L7,21 H17 L18,6 M10,10 V17 M14,10 V17",
        ["star"] = "M12,2 L15,8.5 22,9.5 17,14.4 18.2,21.5 12,18 5.8,21.5 7,14.4 2,9.5 9,8.5 Z",
        ["starOn"] = "M12,1 L15.6,8.1 23.2,9.3 17.6,14.8 19,22.2 12,18.6 5,22.2 6.4,14.8 0.8,9.3 8.4,8.1 Z",
        ["copy"] = "M8,8 H21 V21 H8 Z M3,16 V3 H16",
        ["drag"] = "M6,8 H18 M6,12 H18 M6,16 H18",
        ["folder"] = "M2,5 H10 L12,8 H22 V20 H2 Z M2,11 H22",
        ["arrow"] = "M6,18 L18,6 M6,6 H18 V18",
        ["code"] = "M7,6 L1,12 7,18 M17,6 L23,12 17,18 M14,4 L10,20",
        ["key"] = "M9,2 a7,7 0 1 0 6.9,8 L22,16 19,19 17,17 15,19 12,16 M6,7 a1.6,1.6 0 1 0 .01,0",
        ["speed"] = "M3,17 A10,10 0 1 1 21,17 M12,15 L17,9 M12,13 a2,2 0 1 0 .01,0",
        ["eye"] = "M2,12 Q12,-4 22,12 Q12,28 2,12 Z M12,8.5 a3.5,3.5 0 1 0 .01,0",
        ["clipboard"] = "M8,5 H4 V22 H20 V5 H16 M8,3 H16 V8 H8 Z M8,13 H16 M8,17 H14",
        ["qr"] = "M3 3 H9 V9 H3 Z M15 3 H21 V9 H15 Z M3 15 H9 V21 H3 Z M6 6 h.1 M18 6 h.1 M6 18 h.1 M14 13 H17 V17 H14 V21 M21 13 V16 M18 21 H21 V19",
    };
}
