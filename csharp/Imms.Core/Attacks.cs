using System.Drawing;
using System.Drawing.Imaging;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;

namespace Imms.Core;

/// <summary>攻擊者能任意修改檔案，但沒有受信任的私鑰。攻擊會就地修改 doc 並回傳影像；null 代表不適用。</summary>
public delegate Bitmap? Attack(Bitmap img, MarkupDocument doc, IReadOnlyList<Identity> ids, Identity mallory);

public static class Attacks
{
    public const string Malleability = "簽章延展 (r, q-s)";
    public static readonly string[] Configs = ["independent", "chain", "chain+seal"];

    public static readonly IReadOnlyList<(string Name, Attack Run)> Controls =
    [
        ("未修改", (img, _, _, _) => img),
        ("PNG 無失真重新編碼", (img, _, _, _) => Reencode(img, ImageFormat.Png)),
    ];

    public static readonly IReadOnlyList<(string Name, Attack Run)> All =
    [
        ("竄改原圖 1 個像素的最低位元", (img, _, _, _) =>
        {
            var copy = Pixels.Normalize(img);
            var c = copy.GetPixel(5, 5);
            copy.SetPixel(5, 5, Color.FromArgb(c.A, c.R ^ 1, c.G, c.B));
            return copy;
        }),
        ("修改 markup 文字", (img, d, _, _) => { d.Layers[1].Body.Text = "同意"; return img; }),
        ("markup 位置移動 1 px", (img, d, _, _) => { d.Layers[1].Body.Bbox[0]++; return img; }),
        ("更改簽署者姓名", (img, d, _, _) => { d.Layers[1].Body.Signer = "User0"; return img; }),
        ("更改演算法欄位", (img, d, _, _) =>
        {
            var b = d.Layers[1].Body;
            b.Alg = Scheme.Main.First(a => a != b.Alg);
            return img;
        }),
        ("翻轉簽章 1 個位元", (img, d, _, _) =>
        {
            var s = Convert.FromBase64String(d.Layers[1].Sig);
            s[s.Length / 2] ^= 1;
            d.Layers[1].Sig = Convert.ToBase64String(s);
            return img;
        }),
        ("把整組 markup 移植到另一張圖", (img, d, _, _) =>
        {
            var other = Pixels.Normalize(img);
            other.RotateFlip(RotateFlipType.RotateNoneFlipX);
            d.Image = ImmsSigner.ImageHash(other);
            return other;
        }),
        ("以未受信任金鑰冒名重簽", (img, d, _, mallory) =>
        {
            var b = d.Layers[1].Body;
            b.Text = "偽造的意見";
            b.KeyId = mallory.KeyId;
            d.Layers[1] = ImmsSigner.SignBody(b, mallory);
            return img;
        }),
        ("刪除中間圖層", (img, d, _, _) => { d.Layers.RemoveAt(1); return img; }),
        ("調換圖層順序", (img, d, _, _) => { (d.Layers[0], d.Layers[1]) = (d.Layers[1], d.Layers[0]); return img; }),
        ("刪除最後一層 (並移除封存)", (img, d, _, _) => { d.Layers.RemoveAt(d.Layers.Count - 1); d.Seal = null; return img; }),
        (Malleability, Malleate),
        ("JPEG 有損壓縮 (品質 95)", (img, _, _, _) => Reencode(img, ImageFormat.Jpeg)),
    ];

    /// <summary>(r, s) -> (r, q-s)：不需私鑰即可產生另一個有效的 ECDSA 簽章。
    /// 成因是點 P 與 -P 的 x 座標相同；DSA 沒有此性質，仍實測作為對照。</summary>
    private static Bitmap? Malleate(Bitmap img, MarkupDocument d, IReadOnlyList<Identity> ids, Identity _)
    {
        var layer = d.Layers[1];
        BigInteger q;
        if (layer.Body.Alg.StartsWith("ECDSA")) q = EcdsaKey.Order;
        else if (layer.Body.Alg.StartsWith("DSA")) q = Numbers.FromBytes(((DsaKey)ids[1].Key).Parameters(false).Q!);
        else return null;
        var (r, s) = Der.Decode(Convert.FromBase64String(layer.Sig));
        layer.Sig = Convert.ToBase64String(Der.Encode(r, q - s));
        return img;
    }

    private static Bitmap Reencode(Bitmap img, ImageFormat format)
    {
        using var ms = new MemoryStream();
        if (format.Equals(ImageFormat.Jpeg))
        {
            using var p = new EncoderParameters(1);
            p.Param[0] = new EncoderParameter(Encoder.Quality, 95L);
            img.Save(ms, ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == format.Guid), p);
        }
        else img.Save(ms, format);
        using var back = new Bitmap(ms);
        return Pixels.Normalize(back);
    }

    /// <summary>回傳 [組態][攻擊] = 是否被偵測 (null 為不適用)。</summary>
    public static Dictionary<string, Dictionary<string, bool?>> RunMatrix(string alg)
    {
        using var img = Render.Plan(600, 400);
        var ids = Enumerable.Range(0, 3).Select(i => Identity.Create($"User{i}", alg)).ToList();
        var mallory = Identity.Create("User1", alg);
        var trust = new TrustStore(ids);
        return Configs.ToDictionary(c => c, config =>
        {
            var doc = ImmsSigner.NewDocument(img, ids[0].KeyId, config.Split('+')[0]);
            for (int i = 0; i < 3; i++)
                ImmsSigner.AddMarkup(doc, ids[i], [100 * i, 100, 100 * i + 80, 180], $"意見 {i + 1}");
            bool seal = config.EndsWith("seal");
            if (seal) ImmsSigner.Seal(doc, ids[0]);
            return Controls.Concat(All).ToDictionary(a => a.Name, a =>
            {
                var copy = doc.Clone();
                var result = a.Run(img, copy, ids, mallory);
                return result is null ? (bool?)null : !ImmsSigner.Verify(result, copy, trust, seal).Ok;
            });
        });
    }
}

/// <summary>DSA / ECDSA 簽章的 ASN.1 DER 編碼：SEQUENCE { r INTEGER, s INTEGER }。</summary>
public static class Der
{
    public static byte[] Encode(BigInteger r, BigInteger s)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence()) { w.WriteInteger(r); w.WriteInteger(s); }
        return w.Encode();
    }

    public static (BigInteger R, BigInteger S) Decode(byte[] der)
    {
        var seq = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        return (seq.ReadInteger(), seq.ReadInteger());
    }
}

/// <summary>
/// nonce 重複使用攻擊：由兩個公開簽章算出私鑰，再偽造 markup。
/// s1 = k^-1 (h1 + r d)，s2 = k^-1 (h2 + r d)  (mod q)
/// 所以 k = (h1 - h2)/(s1 - s2)，d = (s1 k - h1)/r
/// </summary>
public static class NonceReuse
{
    public static BigInteger Recover(BigInteger r, BigInteger s1, BigInteger s2, BigInteger h1, BigInteger h2, BigInteger q)
    {
        var k = Numbers.Mod((h1 - h2) * Numbers.Inverse(s1 - s2, q), q);
        return Numbers.Mod((s1 * k - h1) * Numbers.Inverse(r, q), q);
    }

    public static (bool KeyRecovered, bool ForgeryAccepted) Run(string alg)
    {
        var victim = Identity.Create("Victim", alg);
        BigInteger q, d;
        Func<BigInteger, BigInteger> rOf;
        Func<BigInteger, ISigner> rebuild;
        if (victim.Key is EcdsaKey ec)
        {
            (q, d) = (EcdsaKey.Order, Numbers.FromBytes(ec.Parameters(true).D!));
            rOf = k => Numbers.FromBytes(EcdsaKey.FromPrivate(k).Parameters(false).Q.X!) % EcdsaKey.Order;
            rebuild = EcdsaKey.FromPrivate;
        }
        else if (victim.Key is DsaKey dsa)
        {
            var p = dsa.Parameters(true);
            (q, d) = (Numbers.FromBytes(p.Q!), Numbers.FromBytes(p.X!));
            var order = q;
            rOf = k => BigInteger.ModPow(Numbers.FromBytes(p.G!), k, Numbers.FromBytes(p.P!)) % order;
            rebuild = x => DsaKey.FromPrivate(p, x);
        }
        else throw new ArgumentException("只適用於 DSA 與 ECDSA", nameof(alg));

        // 有缺陷的簽署端：兩個 markup 使用同一個 k
        using var img = Render.Plan(600, 400);
        var trust = new TrustStore([victim]);
        var doc = ImmsSigner.NewDocument(img, victim.KeyId, ImmsSigner.Independent);
        var nonce = Numbers.RandomScalar(q);
        var r = rOf(nonce);
        var seen = new List<(BigInteger H, BigInteger S)>();
        foreach (string text in new[] { "意見 A", "意見 B" })
        {
            ImmsSigner.AddMarkup(doc, victim, [10, 10, 90, 90], text);
            var layer = doc.Layers[^1];
            var h = Numbers.FromBytes(SHA256.HashData(ImmsSigner.Message(layer.Body)));   // q 為 256-bit，不需截斷
            var s = Numbers.Mod(Numbers.Inverse(nonce, q) * (h + r * d), q);
            layer.Sig = Convert.ToBase64String(Der.Encode(r, s));
            seen.Add((h, s));
        }
        if (!ImmsSigner.Verify(img, doc, trust).Ok) throw new InvalidOperationException("前提不成立：缺陷簽章應能通過驗證");

        // 攻擊者只使用公開資訊
        var stolen = Recover(r, seen[0].S, seen[1].S, seen[0].H, seen[1].H, q);
        ImmsSigner.AddMarkup(doc, new Identity("Victim", alg, rebuild(stolen)), [200, 200, 300, 300], "偽造：同意付款");
        return (stolen == d, ImmsSigner.Verify(img, doc, trust).Ok);
    }
}
