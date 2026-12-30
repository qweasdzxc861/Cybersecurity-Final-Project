using System.Drawing;
using System.Drawing.Imaging;
using Imms.Core;
using Imms.Demo;
using Xunit;

namespace Imms.Tests;

public sealed class Fixture
{
    public Bitmap Image { get; } = Render.Plan(300, 200);
    public List<Identity> Ids { get; } = Scheme.Main.Select((a, i) => Identity.Create($"U{i}", a)).ToList();
    public TrustStore Trust { get; }
    public Fixture() => Trust = new(Ids);

    public MarkupDocument Document(bool seal = true)
    {
        var d = ImmsSigner.NewDocument(Image, Ids[0].KeyId);
        foreach (var id in Ids) ImmsSigner.AddMarkup(d, id, [10, 10, 50, 50], "意見 \"引號\" \\ \n 換行 😀");
        if (seal) ImmsSigner.Seal(d, Ids[0]);
        return d;
    }
}

public class CoreTests(Fixture fx) : IClassFixture<Fixture>
{
    [Theory]
    [InlineData("RSA-3072-PSS")]
    [InlineData("DSA-3072")]
    [InlineData("ECDSA-P256")]
    [InlineData("Ed25519")]
    public void AttackMatrix(string alg)
    {
        foreach (var (config, row) in Attacks.RunMatrix(alg))
            foreach (var (name, detected) in row)
            {
                bool? want = true;
                if (Attacks.Controls.Any(c => c.Name == name)) want = false;
                else if (name is "刪除中間圖層" or "調換圖層順序") want = config != "independent";
                else if (name.StartsWith("刪除最後一層")) want = config == "chain+seal";
                else if (name == Attacks.Malleability)
                    want = alg switch { "ECDSA-P256" => config != "independent", "DSA-3072" => true, _ => null };
                Assert.True(want == detected, $"{alg} / {config} / {name}: {detected}");
            }
    }

    [Theory]
    [InlineData("ECDSA-P256")]
    [InlineData("DSA-3072")]
    public void NonceReuseLeaksKey(string alg) => Assert.Equal((true, true), NonceReuse.Run(alg));

    [Fact]
    public void PngRoundTripKeepsEveryPixelAndLayer()
    {
        // 含半透明與全透明像素的雜訊圖，確認存取沒有改變任何像素
        using var noise = new Bitmap(64, 64, PixelFormat.Format32bppArgb);
        var rnd = new Random(1);
        for (int i = 0; i < 64 * 64; i++) noise.SetPixel(i % 64, i / 64, Color.FromArgb(rnd.Next()  << 1 ^ rnd.Next()));
        var doc = ImmsSigner.NewDocument(noise, fx.Ids[0].KeyId);
        foreach (var id in fx.Ids) ImmsSigner.AddMarkup(doc, id, [1, 1, 9, 9], "測試");
        ImmsSigner.Seal(doc, fx.Ids[0]);
        string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".png");
        try
        {
            PngStore.Save(path, noise, doc);
            var (img, back) = PngStore.Load(path);
            Assert.Equal(Pixels.ToRgba(noise), Pixels.ToRgba(img));
            Assert.Equal(CanonicalJson.Text(doc), CanonicalJson.Text(back));
            Assert.True(ImmsSigner.Verify(img, back, fx.Trust, true).Ok);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void OnlyOwnerCanSeal()
    {
        var doc = fx.Document(seal: false);
        Assert.Throws<InvalidOperationException>(() => ImmsSigner.Seal(doc, fx.Ids[1]));
        // 受信任但非擁有者的內部人員截斷後自行封存
        var evil = doc.Clone();
        evil.Layers.RemoveAt(evil.Layers.Count - 1);
        evil.Owner = fx.Ids[1].KeyId;
        ImmsSigner.Seal(evil, fx.Ids[1]);
        Assert.False(ImmsSigner.Verify(fx.Image, evil, fx.Trust, true).Ok);
        evil.Owner = fx.Ids[0].KeyId;
        Assert.False(ImmsSigner.Verify(fx.Image, evil, fx.Trust, true).Ok);
        ImmsSigner.Seal(doc, fx.Ids[0]);
        Assert.Throws<InvalidOperationException>(() => ImmsSigner.AddMarkup(doc, fx.Ids[0], [0, 0, 1, 1], "x"));
    }

    [Fact]
    public void MalformedDataIsRejected()
    {
        bool Ok(MarkupDocument? d) => ImmsSigner.Verify(fx.Image, d, fx.Trust, true).Ok;
        Assert.True(Ok(fx.Document()));
        Assert.False(Ok(null));
        Action<MarkupDocument>[] breakIt =
        [
            d => d.Layers = null!, d => d.Layers[0] = null!, d => d.Layers[0].Body = null!, d => d.Layers[0].Body.Bbox = [1],
            d => d.Layers[0].Sig = "!!", d => d.Layers[0].Sig = "", d => d.Mode = "x", d => d.Version = "x",
            d => d.Seal!.Body = null!, d => d.Seal!.Body.KeyId = null!, d => d.Layers.Clear(),
        ];
        foreach (var f in breakIt)
        {
            var d = fx.Document();
            f(d);
            Assert.False(Ok(d));
        }
        string json = CanonicalJson.Text(fx.Document());
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => CanonicalJson.Parse(json.Replace("\"version\"", "\"extra\"")));
    }
}

public class GuiTests
{
    /// <summary>實際操作主視窗；設定 IMMS_SHOTS 時會輸出報告用截圖。</summary>
    [Fact]
    public void DemoFlow()
    {
        Exception? error = null;
        var t = new Thread(() => { try { Flow(); } catch (Exception e) { error = e; } });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        Assert.Null(error);
    }

    private static void Flow()
    {
        System.Windows.Forms.Application.EnableVisualStyles();
        string keys = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            using var f = new MainForm(keys);
            f.Show();
            void Fill()
            {
                for (int i = 0; i < Sample.Markups.Length; i++)
                {
                    var (b, text) = Sample.Markups[i];
                    f.Who.SelectedIndex = i;
                    f.Comment.Text = text;
                    f.Selection = Rectangle.FromLTRB(b[0], b[1], b[2], b[3]);
                    f.SignNow();
                }
            }
            Fill();
            f.DoSeal();
            Assert.True(f.VerifyNow().Ok);
            Shot(f, "gui_ok.png");
            for (int i = 0; i < f.AttackList.Items.Count; i++)
            {
                f.AttackList.SelectedIndex = i;
                f.RunAttack();
                Assert.Contains("驗證失敗", f.Status.Text);
                if ((string)f.AttackList.Items[i]! == "刪除中間圖層") Shot(f, "gui_attack.png");
                f.Restore();
                Assert.True(f.VerifyNow().Ok);
            }
            // 對照組：獨立模式下刪除圖層不會被發現
            f.UseIndependentMode();
            Assert.False(f.RequireSeal.Checked);
            Fill();
            f.AttackList.SelectedItem = "刪除中間圖層";
            f.RunAttack();
            Assert.Contains("驗證通過", f.Status.Text);
        }
        finally { Directory.Delete(keys, true); }
    }

    private static void Shot(System.Windows.Forms.Form f, string name)
    {
        if (Environment.GetEnvironmentVariable("IMMS_SHOTS") is not { Length: > 0 } dir) return;
        System.Windows.Forms.Application.DoEvents();
        using var b = new Bitmap(f.Width, f.Height);
        f.DrawToBitmap(b, new(0, 0, f.Width, f.Height));
        var origin = f.PointToScreen(Point.Empty);
        using var client = b.Clone(new Rectangle(origin.X - f.Left, origin.Y - f.Top, f.ClientSize.Width, f.ClientSize.Height), b.PixelFormat);
        client.Save(Path.Combine(dir, name), ImageFormat.Png);
    }
}
