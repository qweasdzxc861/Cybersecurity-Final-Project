using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;

namespace Imms.Core;

/// <summary>展示用的固定資料。</summary>
public static class Sample
{
    public static readonly (string Name, string Alg)[] Roster =
        [("Alice", "RSA-3072-PSS"), ("Bob", "DSA-3072"), ("Carol", "ECDSA-P256"), ("Dave", "Ed25519")];
    public static readonly string[] Colors = ["#c62828", "#1565c0", "#2e7d32", "#6a1b9a"];
    public static readonly (int[] Box, string Text)[] Markups =
        [([570, 65, 1650, 190], "標題與年份已確認"), ([760, 265, 1180, 440], "圈選欄大小適中"),
         ([1800, 1610, 2040, 1720], "政黨欄無誤"), ([540, 1780, 1700, 1860], "聲明文字需保留")];

    /// <summary>範例圖 (趣味模擬選票)，內嵌於程式中。</summary>
    public static Bitmap Image()
    {
        using var s = typeof(Sample).Assembly.GetManifestResourceStream("sample.png")!;
        using var b = new Bitmap(s);
        return Pixels.Normalize(b);
    }

    public static MarkupDocument Document(Bitmap img, List<Identity> ids)
    {
        var doc = ImmsSigner.NewDocument(img, ids[0].KeyId);
        for (int i = 0; i < Markups.Length; i++)
            ImmsSigner.AddMarkup(doc, ids[i], Markups[i].Box, Markups[i].Text, Colors[i]);
        ImmsSigner.Seal(doc, ids[0]);
        return doc;
    }
}

/// <summary>繪圖：實驗用平面圖、markup 疊圖、圖層分解圖。</summary>
public static class Render
{
    private static readonly Color Ink = ColorTranslator.FromHtml("#2b3a4a");
    private static Font Font(float px) => new("Microsoft JhengHei", px, FontStyle.Regular, GraphicsUnit.Pixel);

    /// <summary>markup 的顏色來自檔案，屬不可信任輸入，格式不對時改用紅色。</summary>
    private static Color Parse(string s)
    {
        try { return ColorTranslator.FromHtml(s); }
        catch (Exception e) when (e is ArgumentException or FormatException or OverflowException) { return Color.Red; }
    }

    private static Graphics Canvas(Image img)
    {
        var g = Graphics.FromImage(img);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        return g;
    }

    public static Bitmap Plan(int w = 1200, int h = 800)
    {
        var img = new Bitmap(w, h);
        using var g = Canvas(img);
        g.Clear(ColorTranslator.FromHtml("#f7f9fb"));
        using var grid = new Pen(ColorTranslator.FromHtml("#e6ebf0"));
        for (int x = 0; x < w; x += 40) g.DrawLine(grid, x, 0, x, h);
        for (int y = 0; y < h; y += 40) g.DrawLine(grid, 0, y, w, y);
        using var wall = new Pen(Ink, 11);
        using var thin = new Pen(Ink, 3);
        using var fill = new SolidBrush(Ink);
        g.DrawRectangle(wall, 120, 100, 960, 580);
        int[][] walls = [[520, 100, 520, 300], [520, 380, 520, 680], [120, 400, 360, 400],
                         [440, 400, 520, 400], [520, 440, 760, 440], [840, 440, 1080, 440]];
        foreach (var s in walls) g.DrawLine(wall, s[0], s[1], s[2], s[3]);
        using (var gap = new Pen(ColorTranslator.FromHtml("#f7f9fb"), 14)) g.DrawLine(gap, 620, 680, 740, 680);
        g.DrawArc(thin, 620, 560, 240, 240, 180, 90);
        foreach (int x in new[] { 120, 520, 1080 })
            foreach (int y in new[] { 100, 680 }) g.FillRectangle(fill, x - 16, y - 16, 33, 33);
        for (int x = 620; x < 1000; x += 90) g.DrawRectangle(thin, x, 320, 60, 80);
        using var big = Font(34);
        using var small = Font(24);
        using var center = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
        foreach (var (x, y, t) in new[] { (320, 240, "會議室 A"), (320, 540, "辦公室"), (800, 260, "機房"), (900, 560, "大廳") })
            g.DrawString(t, big, fill, x, y, center);
        g.DrawString("一樓平面圖  圖號 A-101  比例 1:100", small, fill, 116, 722);
        return img;
    }

    private static Rectangle Box(MarkupBody b) => Rectangle.FromLTRB(
        Math.Min(b.Bbox[0], b.Bbox[2]), Math.Min(b.Bbox[1], b.Bbox[3]),
        Math.Max(b.Bbox[0], b.Bbox[2]), Math.Max(b.Bbox[1], b.Bbox[3]));

    public static Bitmap Overlay(Bitmap img, MarkupDocument? doc)
    {
        var result = Pixels.Normalize(img);
        if (doc is null || !doc.IsWellFormed()) return result;
        using var g = Canvas(result);
        float unit = Math.Max(1f, img.Width / 1200f);        // 大圖的線條與文字等比例放大
        using var font = Font(24 * unit);
        foreach (var b in doc.Layers.Select(l => l.Body))
        {
            using var pen = new Pen(Parse(b.Color), 5 * unit);
            using var thin = new Pen(pen.Color, 2 * unit);
            using var brush = new SolidBrush(pen.Color);
            var r = Box(b);
            if (b.Shape == "ellipse") g.DrawEllipse(pen, r); else g.DrawRectangle(pen, r);
            string text = $"{b.Signer}: {b.Text}";
            var size = g.MeasureString(text, font);
            g.FillRectangle(Brushes.White, r.Left, r.Bottom + 6 * unit, size.Width, size.Height);
            g.DrawRectangle(thin, r.Left, r.Bottom + 6 * unit, size.Width, size.Height);
            g.DrawString(text, font, brush, r.Left, r.Bottom + 6 * unit);
        }
        return result;
    }

    /// <summary>圖層分解：原圖在最下，每個 markup 一層往上疊。</summary>
    public static Bitmap Exploded(Bitmap img, MarkupDocument doc)
    {
        const double angle = 38 * Math.PI / 180, squash = 0.42;
        const float planeWidth = 620, gap = 150;
        float s = planeWidth / img.Width, w = planeWidth, h = img.Height * s;
        double cos = Math.Cos(angle), sin = Math.Sin(angle);
        int pw = (int)(w * cos + h * sin), ph = (int)((w * sin + h * cos) * squash);
        var result = new Bitmap(pw + 440, (int)(ph + gap * doc.Layers.Count + 20));
        using var g = Canvas(result);
        g.Clear(Color.White);
        using var font = Font(24);
        for (int i = 0; i <= doc.Layers.Count; i++)
        {
            float top = result.Height - ph - 10 - gap * i;
            var body = i == 0 ? null : doc.Layers[i - 1].Body;
            var color = body is null ? Ink : Parse(body.Color);
            // 縮放 -> 逆時針旋轉 38 度 -> 垂直壓扁
            using (var m = new Matrix((float)(s * cos), (float)(-s * sin * squash), (float)(s * sin),
                                      (float)(s * cos * squash), 10, (float)(top + w * sin * squash)))
                g.Transform = m;
            if (body is null) g.DrawImage(img, 0, 0, img.Width, img.Height);
            else
            {
                using var sheet = new SolidBrush(Color.FromArgb(70, 120, 175, 230));
                using var edge = new Pen(ColorTranslator.FromHtml("#4a7fb5"), 4 / s);
                using var pen = new Pen(color, 6 / s);
                using var inside = new SolidBrush(Color.FromArgb(85, color));
                g.FillRectangle(sheet, 0, 0, img.Width, img.Height);
                g.DrawRectangle(edge, 0, 0, img.Width, img.Height);
                var r = Box(body);
                if (body.Shape == "ellipse") { g.FillEllipse(inside, r); g.DrawEllipse(pen, r); }
                else { g.FillRectangle(inside, r); g.DrawRectangle(pen, r); }
            }
            g.ResetTransform();
            using var line = new Pen(color, 3);
            using var brush = new SolidBrush(color);
            float y = top + ph / 2f;
            g.DrawLine(line, pw - 40, y, pw + 20, y);
            g.DrawString(body is null ? "原圖 (不修改)" : $"Markup {i}  {body.Signer}  {body.Alg}", font, brush, pw + 28, y - 17);
        }
        return result;
    }
}
