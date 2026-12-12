using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using PowerGuard.Core.Usage;

namespace PowerGuard.Tray.Controls;

/// <summary>
/// Day-by-day timeline: one lane per user per day, 0–24 h across. <see cref="Zoom"/> stretches the hour axis
/// (Ctrl+wheel also zooms); place it in a horizontal ScrollViewer to pan.
/// </summary>
public sealed class UsageTimeline : FrameworkElement
{
    private const double LabelWidth = 190, LaneHeight = 22, AxisHeight = 20, BasePixelsPerHour = 28;

    public static readonly DependencyProperty LanesProperty = DependencyProperty.Register(nameof(Lanes),
        typeof(IReadOnlyList<TimelineLane>), typeof(UsageTimeline),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));

    public static readonly DependencyProperty ZoomProperty = DependencyProperty.Register(nameof(Zoom), typeof(double), typeof(UsageTimeline),
        new FrameworkPropertyMetadata(1.0, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender | FrameworkPropertyMetadataOptions.BindsTwoWayByDefault));

    public IReadOnlyList<TimelineLane>? Lanes
    {
        get => (IReadOnlyList<TimelineLane>?)GetValue(LanesProperty);
        set => SetValue(LanesProperty, value);
    }

    public double Zoom
    {
        get => (double)GetValue(ZoomProperty);
        set => SetValue(ZoomProperty, value);
    }

    private double PixelsPerHour => BasePixelsPerHour * Math.Clamp(Zoom, 0.5, 12);

    public UsageTimeline()
    {
        ToolTipService.SetInitialShowDelay(this, 100);
        ToolTip = "";
    }

    protected override Size MeasureOverride(Size availableSize) =>
        new(LabelWidth + 24 * PixelsPerHour + 8, AxisHeight + Math.Max(1, Lanes?.Count ?? 0) * LaneHeight + 4);

    protected override void OnRender(DrawingContext dc)
    {
        var fg = Brush("Foreground", Brushes.Black);
        var secondary = Brush("SecondaryForeground", Brushes.Gray);
        var grid = new Pen(Brush("Border", Brushes.LightGray), 1);
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var typeface = new Typeface("Segoe UI");
        var pph = PixelsPerHour;
        var lanes = Lanes ?? Array.Empty<TimelineLane>();
        var height = AxisHeight + Math.Max(1, lanes.Count) * LaneHeight;

        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));
        var step = pph < 20 ? 3 : 1;
        for (var h = 0; h <= 24; h += step)
        {
            var x = LabelWidth + h * pph;
            dc.DrawLine(grid, new Point(x, AxisHeight - 4), new Point(x, height));
            var t = new FormattedText($"{h:00}", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, typeface, 10, secondary, dpi);
            dc.DrawText(t, new Point(x - t.Width / 2, 2));
        }

        if (lanes.Count == 0)
        {
            var t = new FormattedText("No sessions in this range.", CultureInfo.CurrentCulture, FlowDirection.LeftToRight, typeface, 12, secondary, dpi);
            dc.DrawText(t, new Point(LabelWidth + 8, AxisHeight + 3));
            return;
        }

        for (var i = 0; i < lanes.Count; i++)
        {
            var y = AxisHeight + i * LaneHeight;
            var label = new FormattedText(lanes[i].Label, CultureInfo.CurrentCulture, FlowDirection.LeftToRight, typeface, 11, fg, dpi)
            {
                MaxTextWidth = LabelWidth - 8, Trimming = TextTrimming.CharacterEllipsis, MaxLineCount = 1,
            };
            dc.DrawText(label, new Point(4, y + 4));
            foreach (var b in lanes[i].Blocks)
            {
                var rect = new Rect(LabelWidth + b.StartHour * pph, y + 4, Math.Max(1, (b.EndHour - b.StartHour) * pph), LaneHeight - 8);
                dc.DrawRoundedRectangle(StateBrush(b.State), null, rect, 2, 2);
            }
        }
    }

    public Brush StateBrush(SegmentState state) => state switch
    {
        SegmentState.Active => Brush("Active", Brushes.Green),
        SegmentState.Idle => Brush("Idle", Brushes.Orange),
        SegmentState.Locked => Brush("Locked", Brushes.Gray),
        _ => Brush("Border", Brushes.LightGray),
    };

    private Brush Brush(string key, Brush fallback) => TryFindResource(key) as Brush ?? fallback;

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        var p = e.GetPosition(this);
        var lanes = Lanes;
        string tip = "";
        var i = (int)((p.Y - AxisHeight) / LaneHeight);
        if (lanes is not null && p.Y >= AxisHeight && i >= 0 && i < lanes.Count && p.X >= LabelWidth)
        {
            var hour = (p.X - LabelWidth) / PixelsPerHour;
            tip = lanes[i].Blocks.FirstOrDefault(b => hour >= b.StartHour && hour <= b.EndHour)?.Tooltip ?? "";
        }
        if (!Equals(ToolTip, tip)) ToolTip = tip;
    }

    protected override void OnMouseWheel(MouseWheelEventArgs e)
    {
        if (Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
        {
            Zoom = Math.Clamp(Zoom * (e.Delta > 0 ? 1.25 : 0.8), 0.5, 12);
            e.Handled = true;
        }
        base.OnMouseWheel(e);
    }
}
