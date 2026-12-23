namespace Zelyonka.Windows;

// Reflow the existing controls inside a vertically scrolling page. Inputs stay
// attached to the same visual tree, including focused fields and password boxes.
internal sealed class AdaptiveGrid(double minimum = 354, int maximum = 2, double gap = 16) : Panel
{
    private int columns = 1;
    internal bool MultipleColumns => columns > 1;
    internal bool Stack
    {
        get;
        set
        {
            if (field == value) return;
            field = value;
            InvalidateMeasure();
        }
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        if (InternalChildren.Count == 0) return default;
        double width = availableSize.Width;
        int fit = double.IsFinite(width) ? (int)((width + gap) / (minimum + gap)) : 1;
        columns = Stack ? 1 : Math.Clamp(fit, 1, Math.Min(maximum, InternalChildren.Count));
        double cell = (width - gap * (columns - 1)) / columns;
        double desired = 0;
        foreach (UIElement child in InternalChildren)
        {
            child.Measure(new Size(cell, double.PositiveInfinity));
            desired = Math.Max(desired, child.DesiredSize.Width);
        }
        return new Size(desired * columns + gap * (columns - 1), Rows(cell, false));
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        Rows(Math.Max(0, finalSize.Width - gap * (columns - 1)) / columns, true);
        return finalSize;
    }

    private double Rows(double cell, bool arrange)
    {
        double top = 0;
        for (int first = 0; first < InternalChildren.Count; first += columns)
        {
            if (first > 0) top += gap;
            int end = Math.Min(InternalChildren.Count, first + columns);
            double height = 0;
            for (int i = first; i < end; i++)
                height = Math.Max(height, InternalChildren[i].DesiredSize.Height);
            if (arrange)
                for (int i = first; i < end; i++)
                    InternalChildren[i].Arrange(new Rect((i - first) * (cell + gap), top, cell, height));
            top += height;
        }
        return top;
    }
}
