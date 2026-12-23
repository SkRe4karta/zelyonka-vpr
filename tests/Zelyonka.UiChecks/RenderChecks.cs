using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Zelyonka.UiChecks;

internal static class RenderChecks
{
    // Sample the bitmap produced by WPF itself. A successfully measured but blank tree
    // should not count as a successful render. No desktop or screen APIs are used.
    internal static void VerifyPixels(BitmapSource image)
    {
        var line = new int[image.PixelWidth];
        int stride = image.PixelWidth * sizeof(int);
        for (int y = 0; y < image.PixelHeight; y += Math.Max(1, image.PixelHeight / 20))
        {
            image.CopyPixels(new Int32Rect(0, y, image.PixelWidth, 1), line, stride, 0);
            if (line.Any(pixel => (pixel >>> 24) == 255 && pixel != line[0])) return;
        }
        throw new InvalidOperationException("The view produced a blank bitmap.");
    }

    internal static void VerifyLayout(FrameworkElement root, FrameworkElement[] views)
    {
        foreach (var panel in views.OfType<Panel>())
        {
            var peers = panel.Children.OfType<Button>().Where(b => b.Visibility == Visibility.Visible).ToArray();
            for (int i = 0; i < peers.Length; i++)
                for (int j = i + 1; j < peers.Length; j++)
                {
                    var area = Rect.Intersect(Bounds(peers[i], panel), Bounds(peers[j], panel));
                    if (area.Width > 1 && area.Height > 1)
                        throw new InvalidOperationException($"Sibling buttons overlap by {area.Size}.");
                }
        }
        foreach (var button in views.OfType<Button>())
        {
            foreach (var label in ControlChecks.Elements(button).OfType<TextBlock>())
            {
                var area = Bounds(label, button);
                if (area.Left < -1 || area.Top < -1 ||
                    area.Right > button.ActualWidth + 1 || area.Bottom > button.ActualHeight + 1)
                    throw new InvalidOperationException($"Text exceeds button bounds at {Bounds(button, root).Location}.");
            }
        }
        foreach (var label in views.OfType<TextBlock>())
        {
            if (label.TextWrapping != TextWrapping.NoWrap || string.IsNullOrWhiteSpace(label.Text) ||
                HasDisclosure(label)) continue;
            var font = new Typeface(label.FontFamily, label.FontStyle, label.FontWeight, label.FontStretch);
            var text = new FormattedText(label.Text, CultureInfo.CurrentUICulture, label.FlowDirection, font,
                label.FontSize, label.Foreground, null, TextOptions.GetTextFormattingMode(label),
                VisualTreeHelper.GetDpi(label).PixelsPerDip);
            // Account for WPF's integral layout rounding and antialias overhang.
            if (text.Width > label.ActualWidth + 2)
                throw new InvalidOperationException($"Missing room for a label at {Bounds(label, root).Location} " +
                    $"({text.Width:F1} DIP in {label.ActualWidth:F1}).");
        }
    }

    private static Rect Bounds(FrameworkElement item, Visual parent) =>
        item.TransformToAncestor(parent).TransformBounds(new Rect(item.RenderSize));

    // Long names supplied by a user may use ellipsis when the same full text is available.
    private static bool HasDisclosure(TextBlock label)
    {
        for (DependencyObject? node = label; node != null; node = VisualTreeHelper.GetParent(node))
            if (node is FrameworkElement { ToolTip: string text } && text.Contains(label.Text, StringComparison.Ordinal))
                return true;
        return false;
    }
}
