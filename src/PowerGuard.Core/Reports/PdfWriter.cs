using System.Globalization;
using System.Text;

namespace PowerGuard.Core.Reports;

/// <summary>
/// Minimal dependency-free PDF 1.4 writer: A4 pages, Helvetica/Helvetica-Bold text, filled
/// rectangles and lines. Enough for PowerGuard's usage reports; text outside Windows-1252 is
/// replaced with '?'.
/// </summary>
public sealed class PdfWriter
{
    public const double PageWidth = 595.28, PageHeight = 841.89; // A4 in points
    private readonly List<StringBuilder> _pages = new();
    private StringBuilder _page = null!;

    public PdfWriter() => NewPage();

    public int PageCount => _pages.Count;

    public void NewPage()
    {
        _page = new StringBuilder();
        _pages.Add(_page);
    }

    /// <summary>Text with its baseline at (x, y) measured from the TOP-left of the page.</summary>
    public void Text(double x, double y, string text, double size = 10, bool bold = false, (double R, double G, double B)? color = null)
    {
        var (r, g, b) = color ?? (0, 0, 0);
        _page.Append(Inv($"BT {r:0.###} {g:0.###} {b:0.###} rg /{(bold ? "F2" : "F1")} {size:0.##} Tf {x:0.##} {PageHeight - y:0.##} Td ("))
             .Append(Escape(text)).Append(") Tj ET\n");
    }

    /// <summary>Filled rectangle; (x, y) is the top-left corner measured from the top of the page.</summary>
    public void Rect(double x, double y, double w, double h, (double R, double G, double B) fill)
    {
        _page.Append(Inv($"{fill.R:0.###} {fill.G:0.###} {fill.B:0.###} rg {x:0.##} {PageHeight - y - h:0.##} {w:0.##} {h:0.##} re f\n"));
    }

    public void Line(double x1, double y1, double x2, double y2, double width = 0.5, (double R, double G, double B)? color = null)
    {
        var (r, g, b) = color ?? (0.75, 0.75, 0.75);
        _page.Append(Inv($"{r:0.###} {g:0.###} {b:0.###} RG {width:0.##} w {x1:0.##} {PageHeight - y1:0.##} m {x2:0.##} {PageHeight - y2:0.##} l S\n"));
    }

    /// <summary>Approximate Helvetica width (average glyph 0.5 em) for simple layout.</summary>
    public static double TextWidth(string text, double size) => text.Length * size * 0.5;

    public byte[] ToBytes()
    {
        var latin = Encoding.Latin1;
        var objects = new List<byte[]>();
        int fontRegular = 3, fontBold = 4;
        int firstPageObj = 5;
        var kids = new StringBuilder();
        for (int i = 0; i < _pages.Count; i++) kids.Append(firstPageObj + i * 2).Append(" 0 R ");

        objects.Add(latin.GetBytes("<< /Type /Catalog /Pages 2 0 R >>"));
        objects.Add(latin.GetBytes($"<< /Type /Pages /Kids [{kids}] /Count {_pages.Count} >>"));
        objects.Add(latin.GetBytes("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));
        objects.Add(latin.GetBytes("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"));
        for (int i = 0; i < _pages.Count; i++)
        {
            int contentObj = firstPageObj + i * 2 + 1;
            objects.Add(latin.GetBytes(Inv($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PageWidth:0.##} {PageHeight:0.##}] ") +
                $"/Resources << /Font << /F1 {fontRegular} 0 R /F2 {fontBold} 0 R >> >> /Contents {contentObj} 0 R >>"));
            var content = Encoding.GetEncoding(1252, EncoderFallback.ReplacementFallback, DecoderFallback.ReplacementFallback)
                .GetBytes(_pages[i].ToString());
            var stream = new List<byte>();
            stream.AddRange(latin.GetBytes($"<< /Length {content.Length} >>\nstream\n"));
            stream.AddRange(content);
            stream.AddRange(latin.GetBytes("\nendstream"));
            objects.Add(stream.ToArray());
        }

        using var ms = new MemoryStream();
        void W(string s) { var b = latin.GetBytes(s); ms.Write(b, 0, b.Length); }
        W("%PDF-1.4\n%âãÏÓ\n");
        var offsets = new List<long>();
        for (int i = 0; i < objects.Count; i++)
        {
            offsets.Add(ms.Position);
            W($"{i + 1} 0 obj\n");
            ms.Write(objects[i], 0, objects[i].Length);
            W("\nendobj\n");
        }
        var xref = ms.Position;
        W($"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        foreach (var o in offsets) W(o.ToString("D10", CultureInfo.InvariantCulture) + " 00000 n \n");
        W($"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        return ms.ToArray();
    }

    static PdfWriter()
    {
        // Windows-1252 for WinAnsiEncoding text.
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    private static string Escape(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
        {
            if (c is '(' or ')' or '\\') sb.Append('\\').Append(c);
            else if (c < 32) sb.Append(' ');
            else sb.Append(c);
        }
        return sb.ToString();
    }

    private static string Inv(FormattableString f) => f.ToString(CultureInfo.InvariantCulture);
}
