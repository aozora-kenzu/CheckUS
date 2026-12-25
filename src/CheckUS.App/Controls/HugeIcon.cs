using System.Collections.Concurrent;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;
using Avalonia.Platform;

namespace CheckUS.App.Controls;

/// <summary>
/// Kontrol vektor ringan yang memuat file SVG Hugeicons lokal dari AvaloniaResource
/// (Assets/Icons/{IconName}.svg) dan me-rendernya secara tajam mengikuti Foreground &amp; DPI.
/// </summary>
public sealed class HugeIcon : Control
{
    private static readonly ConcurrentDictionary<string, IReadOnlyList<Geometry>> GeometryCache = new(StringComparer.OrdinalIgnoreCase);

    public static readonly StyledProperty<string> IconNameProperty =
        AvaloniaProperty.Register<HugeIcon, string>(nameof(IconName), defaultValue: "mail-validation-01");

    public static readonly StyledProperty<IBrush?> ForegroundProperty =
        TextElement.ForegroundProperty.AddOwner<HugeIcon>();

    public static readonly StyledProperty<double> StrokeThicknessProperty =
        AvaloniaProperty.Register<HugeIcon, double>(nameof(StrokeThickness), defaultValue: 1.6);

    public string IconName
    {
        get => GetValue(IconNameProperty);
        set => SetValue(IconNameProperty, value);
    }

    public IBrush? Foreground
    {
        get => GetValue(ForegroundProperty);
        set => SetValue(ForegroundProperty, value);
    }

    public double StrokeThickness
    {
        get => GetValue(StrokeThicknessProperty);
        set => SetValue(StrokeThicknessProperty, value);
    }

    static HugeIcon()
    {
        AffectsRender<HugeIcon>(IconNameProperty, ForegroundProperty, StrokeThicknessProperty);
        WidthProperty.OverrideDefaultValue<HugeIcon>(15);
        HeightProperty.OverrideDefaultValue<HugeIcon>(15);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);

        if (string.IsNullOrWhiteSpace(IconName) || Bounds.Width <= 0 || Bounds.Height <= 0)
        {
            return;
        }

        var geometries = GeometryCache.GetOrAdd(IconName.Trim(), LoadIconGeometries);
        if (geometries.Count == 0)
        {
            return;
        }

        var brush = Foreground ?? Brushes.White;
        var scaleX = Bounds.Width / 24.0;
        var scaleY = Bounds.Height / 24.0;
        var scale = Math.Min(scaleX, scaleY);
        var offsetX = (Bounds.Width - 24.0 * scale) / 2.0;
        var offsetY = (Bounds.Height - 24.0 * scale) / 2.0;

        var matrix = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(offsetX, offsetY);
        var pen = new Pen(brush, StrokeThickness, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);

        using (context.PushTransform(matrix))
        {
            foreach (var geo in geometries)
            {
                context.DrawGeometry(null, pen, geo);
            }
        }
    }

    private static IReadOnlyList<Geometry> LoadIconGeometries(string iconName)
    {
        var list = new List<Geometry>();
        var uri = new Uri($"avares://CheckUS/Assets/Icons/{iconName}.svg");

        try
        {
            if (!AssetLoader.Exists(uri))
            {
                return list;
            }

            using var stream = AssetLoader.Open(uri);
            var doc = XDocument.Load(stream);
            if (doc.Root is null)
            {
                return list;
            }

            foreach (var el in doc.Root.Descendants())
            {
                var local = el.Name.LocalName;
                if (local.Equals("path", StringComparison.OrdinalIgnoreCase))
                {
                    var d = el.Attribute("d")?.Value;
                    if (!string.IsNullOrWhiteSpace(d))
                    {
                        if (d.Replace(" ", "").Equals("M00h24v24H0z", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        list.Add(Geometry.Parse(d));
                    }
                }
                else if (local.Equals("circle", StringComparison.OrdinalIgnoreCase))
                {
                    var cx = ParseDouble(el.Attribute("cx")?.Value);
                    var cy = ParseDouble(el.Attribute("cy")?.Value);
                    var r = ParseDouble(el.Attribute("r")?.Value);
                    if (r > 0)
                    {
                        list.Add(new EllipseGeometry(new Rect(cx - r, cy - r, r * 2, r * 2)));
                    }
                }
                else if (local.Equals("ellipse", StringComparison.OrdinalIgnoreCase))
                {
                    var ecx = ParseDouble(el.Attribute("cx")?.Value);
                    var ecy = ParseDouble(el.Attribute("cy")?.Value);
                    var rx = ParseDouble(el.Attribute("rx")?.Value);
                    var ry = ParseDouble(el.Attribute("ry")?.Value);
                    if (rx > 0 && ry > 0)
                    {
                        list.Add(new EllipseGeometry(new Rect(ecx - rx, ecy - ry, rx * 2, ry * 2)));
                    }
                }
                else if (local.Equals("line", StringComparison.OrdinalIgnoreCase))
                {
                    var x1 = ParseDouble(el.Attribute("x1")?.Value);
                    var y1 = ParseDouble(el.Attribute("y1")?.Value);
                    var x2 = ParseDouble(el.Attribute("x2")?.Value);
                    var y2 = ParseDouble(el.Attribute("y2")?.Value);
                    list.Add(new LineGeometry(new Point(x1, y1), new Point(x2, y2)));
                }
                else if (local.Equals("rect", StringComparison.OrdinalIgnoreCase))
                {
                    var x = ParseDouble(el.Attribute("x")?.Value);
                    var y = ParseDouble(el.Attribute("y")?.Value);
                    var w = ParseDouble(el.Attribute("width")?.Value);
                    var h = ParseDouble(el.Attribute("height")?.Value);
                    var rx = ParseDouble(el.Attribute("rx")?.Value);
                    if (w > 0 && h > 0)
                    {
                        list.Add(new RectangleGeometry(new Rect(x, y, w, h), rx, rx));
                    }
                }
            }
        }
        catch
        {
            // Hindari crash apabila salah satu SVG bermasalah
        }

        return list;
    }

    private static double ParseDouble(string? val)
        => double.TryParse(val, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var d) ? d : 0;
}
