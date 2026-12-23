namespace Zelyonka.Windows;

// Vector artwork, never a network lookup. Only the two-letter region and theme affect the palette.
internal sealed class WaveField(string region = "", bool running = false, bool ribbon = false) : FrameworkElement
{
    internal static int Phase(string code) =>
        code.Length == 2 ? (code[0] - 'A') * 26 + code[1] - 'A' + 1 : 0;

    private static Color Hue(string code) => Paint(code switch
    {
        "FI" => Dark ? "#50BAFF" : "#0977C8",
        "DE" => Dark ? "#FFBA67" : "#CB771B",
        "NL" => Dark ? "#FF8561" : "#E9613B",
        "SE" => Dark ? "#7F95FF" : "#4D63CB",
        "FR" => Dark ? "#9C99FF" : "#6850D9",
        "JP" => Dark ? "#FFA3D3" : "#D14489",
        "PL" or "AT" or "CH" or "CA" => Dark ? "#FC8095" : "#C53256",
        "ES" or "LT" or "UA" => Dark ? "#F6D368" : "#CC8D16",
        "RU" or "EE" or "US" or "GB" => Dark ? "#879EFF" : "#3C67DA",
        "LV" or "CZ" or "TR" => Dark ? "#FF97A4" : "#BA425C",
        "KZ" or "IT" => Dark ? "#37E3EB" : "#118298",
        "" => Dark ? "#45DBC7" : "#168A90",
        _ => (Phase(code) % 4) switch
        {
            0 => Dark ? "#95A9FF" : "#4D63CB",
            1 => Dark ? "#91E7CB" : "#147B82",
            2 => Dark ? "#CD9DF8" : "#845BDC",
            _ => Dark ? "#FFAF80" : "#C66A2D"
        }
    }).Color;

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w < 1 || h < 1) return;
        var bounds = new Rect(0, 0, w, h);
        if (SystemParameters.HighContrast)
        {
            dc.DrawRectangle(Ink("Panel"), null, bounds);
            return;
        }
        var mint = Ink("Solid").Color;
        var local = Hue(region);
        double phase = Phase(region) * 2.39996323;
        double shift = Math.Sin(phase), bend = Math.Cos(phase);
        double glow = (running ? 1.25 : 1) * (ribbon ? .48 : 1);
        static Color Fade(Color c, double a) => Color.FromArgb((byte)Math.Clamp(a, 0, 255), c.R, c.G, c.B);
        void Light(Color c, double x, double y, double radius, double amount)
        {
            var brush = new RadialGradientBrush(Fade(c, amount * glow), Fade(c, 0))
            {
                Center = new(x, y), GradientOrigin = new(x, y), RadiusX = radius, RadiusY = radius * 1.15
            };
            brush.Freeze();
            dc.DrawRectangle(brush, null, bounds);
        }
        dc.PushClip(new RectangleGeometry(bounds));
        dc.DrawRectangle(Ink("Panel"), null, bounds);
        Light(local, ribbon ? .83 : .12, .48 + .1 * shift, .72, Dark ? 65 : 52);
        Light(mint, ribbon ? .54 : .87, .59, .66, Dark ? 54 : 46);
        if (!ribbon) Light(mint, .5, .47, .31, Dark ? 41 : 31);
        Point P(double x, double y) => new(x * w, y * h);
        for (int band = 0; band < 2; band++)
        {
            bool front = band == 0;
            double alpha = (Dark ? 106 : 82) * (running ? 1.18 : 1) * (front ? 1 : .65) * (ribbon ? .72 : 1);
            var brush = new LinearGradientBrush { StartPoint = new(0, 0), EndPoint = new(1, 0) };
            if (ribbon)
            {
                brush.GradientStops.Add(new(Fade(mint, 0), .06));
                brush.GradientStops.Add(new(Fade(mint, alpha * .24), .56));
                brush.GradientStops.Add(new(Fade(local, alpha * .8), 1));
            }
            else
            {
                var a = front ? local : mint;
                var b = front ? mint : local;
                brush.GradientStops.Add(new(Fade(a, alpha), 0));
                brush.GradientStops.Add(new(Fade(a, alpha * .65), .22));
                brush.GradientStops.Add(new(Fade(a, alpha * .18), .48));
                brush.GradientStops.Add(new(Fade(b, alpha * .48), .72));
                brush.GradientStops.Add(new(Fade(b, alpha), 1));
            }
            var pen = new Pen(brush, ribbon ? .85 : 1);
            pen.Freeze();
            int lines = ribbon ? 14 : front ? 30 : 19;
            for (int i = 0; i < lines; i++)
            {
                double t = (double)i / (lines - 1);
                var line = new StreamGeometry();
                using (var g = line.Open())
                {
                    if (ribbon)
                    {
                        double u = front ? t : 1 - t;
                        g.BeginFigure(P(-.02, .82 + t * .6), false, false);
                        g.BezierTo(P(.38, 1.7), P(.49, -.62 + u * .94), P(.72, .57 + .35 * u), true, true);
                        g.BezierTo(P(.86, 1.26 + shift * .25), P(.9, .06 + t * .9), P(1.02, .12 + t * .45), true, true);
                    }
                    else
                    {
                        double x = .5 + .075 * shift + .075 * (t - .5);
                        double y = front ? .60 + .13 * t + .025 * bend : .69 - .12 * t;
                        g.BeginFigure(P(-.04, front ? .21 + .45 * t + .07 * shift : .68 - .36 * t), false, false);
                        g.BezierTo(P(.16, front ? .16 + .34 * t : .86 - .34 * t),
                            P(x - .23, y + (front ? .12 * t : -.19)), P(x, y), true, true);
                        g.BezierTo(P(x + .22, y + (front ? -.12 * t : .19)),
                            P(.83, front ? .18 + .16 * bend + .62 * t : .09 + .24 * t),
                            P(1.04, front ? .32 + .39 * t - .08 * shift : .57 - .16 * t), true, true);
                    }
                }
                line.Freeze();
                dc.DrawGeometry(null, pen, line);
            }
        }
        dc.Pop();
    }
}
