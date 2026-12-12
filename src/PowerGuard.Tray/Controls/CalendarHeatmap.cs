using System.Globalization;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using PowerGuard.Core.Usage;

namespace PowerGuard.Tray.Controls;

/// <summary>Calendar heatmap: one column per week (Monday first), one square per day, shaded by usage.</summary>
public sealed class CalendarHeatmap : FrameworkElement
{
    private const double Cell = 14, Gap = 3, Left = 30, Top = 18;

    public static readonly DependencyProperty CellsProperty = DependencyProperty.Register(nameof(Cells),
        typeof(IReadOnlyList<HeatmapCell>), typeof(CalendarHeatmap),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<HeatmapCell>? Cells
    {
        get => (IReadOnlyList<HeatmapCell>?)GetValue(CellsProperty);
        set => SetValue(CellsProperty, value);
    }

    public CalendarHeatmap() => ToolTip = "";

    private DateOnly FirstWeek => UsageDashboard.WeekStart(Cells is { Count: > 0 } c ? c[0].Day : DateOnly.FromDateTime(DateTime.Today));

    private int Weeks => Cells is { Count: > 0 } c ? (c[^1].Day.DayNumber - FirstWeek.DayNumber) / 7 + 1 : 1;

    protected override Size MeasureOverride(Size availableSize) => new(Left + Weeks * (Cell + Gap) + 4, Top + 7 * (Cell + Gap) + 4);

    private Rect CellRect(DateOnly day)
    {
        var offset = day.DayNumber - FirstWeek.DayNumber;
        return new Rect(Left + offset / 7 * (Cell + Gap), Top + offset % 7 * (Cell + Gap), Cell, Cell);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var secondary = TryFindResource("SecondaryForeground") as Brush ?? Brushes.Gray;
        var empty = TryFindResource("Border") as Brush ?? Brushes.LightGray;
        var accent = (TryFindResource("Active") as SolidColorBrush)?.Color ?? Colors.Green;
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var tf = new Typeface("Segoe UI");
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));

        foreach (var (row, name) in new[] { (0, "Mon"), (2, "Wed"), (4, "Fri") })
            dc.DrawText(new FormattedText(name, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, tf, 9, secondary, dpi),
                new Point(0, Top + row * (Cell + Gap) + 1));

        var lastMonth = -1;
        foreach (var c in Cells ?? Array.Empty<HeatmapCell>())
        {
            var r = CellRect(c.Day);
            if (c.Day.Month != lastMonth && c.Day.Day <= 7)
            {
                dc.DrawText(new FormattedText(c.Day.ToString("MMM", CultureInfo.CurrentCulture), CultureInfo.CurrentCulture,
                    FlowDirection.LeftToRight, tf, 9, secondary, dpi), new Point(r.X, 2));
                lastMonth = c.Day.Month;
            }
            Brush fill = c.Minutes <= 0 ? empty
                : new SolidColorBrush(Color.FromArgb((byte)(60 + 195 * c.Intensity), accent.R, accent.G, accent.B));
            dc.DrawRoundedRectangle(fill, null, r, 2, 2);
        }
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        var p = e.GetPosition(this);
        var tip = Cells?.FirstOrDefault(c => CellRect(c.Day).Contains(p))?.Tooltip ?? "";
        if (!Equals(ToolTip, tip)) ToolTip = tip;
    }
}
