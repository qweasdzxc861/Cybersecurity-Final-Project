using System.Buffers.Binary;
using System.Drawing;
using System.Security.Cryptography;
using System.Text;

namespace Imms.Core;

/// <summary>驗證結果。Layers 每層一個錯誤清單，空清單代表通過。</summary>
public sealed record Report(List<List<string>> Layers, List<string> Problems, bool Sealed)
{
    public bool Ok => Problems.Count == 0 && Layers.All(l => l.Count == 0);
}

/// <summary>
/// IMMS 簽章與驗證。
/// independent：每層只綁定原圖雜湊 (對照組)。
/// chain：每層另外綁定前一層 (內容+簽章) 的雜湊，完成後由擁有者封存。
/// </summary>
public static class ImmsSigner
{
    public const string Version = "IMMS-v1", Chain = "chain", Independent = "independent";

    // ------------------------------------------------------------ 雜湊
    public static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    /// <summary>對解碼後的 RGBA 像素取雜湊，因此無失真重新編碼不影響驗證。</summary>
    public static string ImageHash(Bitmap img)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(Prefix("image"));
        Span<byte> size = stackalloc byte[8];
        BinaryPrimitives.WriteInt32BigEndian(size, img.Width);
        BinaryPrimitives.WriteInt32BigEndian(size[4..], img.Height);
        h.AppendData(size);
        h.AppendData(Pixels.ToRgba(img));
        return Hex(h.GetHashAndReset());
    }

    public static string LayerHash(Signed<MarkupBody> layer) =>
        Hex(SHA256.HashData([.. Prefix("link"), .. CanonicalJson.Bytes(layer)]));

    // 前綴做 domain separation：圖層簽章不能被當成封存簽章使用
    private static byte[] Prefix(string kind) => Encoding.UTF8.GetBytes($"{Version}|{kind}\0");

    public static byte[] Message<T>(T body) where T : ISignedBody =>
        [.. Prefix(body is SealBody ? "seal" : "layer"), .. CanonicalJson.Bytes(body)];

    // ------------------------------------------------------------ 簽署
    public static Signed<T> SignBody<T>(T body, Identity id) where T : ISignedBody =>
        new() { Body = body, Sig = Convert.ToBase64String(id.Key.Sign(Message(body))) };

    private static string Now() => DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:sszzz",
        System.Globalization.CultureInfo.InvariantCulture);

    public static MarkupDocument NewDocument(Bitmap img, string ownerKeyId, string mode = Chain)
    {
        if (mode is not (Chain or Independent)) throw new ArgumentException("未知的模式", nameof(mode));
        return new() { Version = Version, Mode = mode, Owner = ownerKeyId, Image = ImageHash(img), Layers = [], Seal = null };
    }

    /// <summary>新增一層 markup 並簽章。</summary>
    public static void AddMarkup(MarkupDocument doc, Identity id, int[] bbox, string text,
                                 string color = "#d62728", string shape = "ellipse")
    {
        if (doc.Seal is not null) throw new InvalidOperationException("文件已封存，不能再新增 markup");
        var body = new MarkupBody
        {
            Mode = doc.Mode, Image = doc.Image, Owner = doc.Owner, Shape = shape, Bbox = bbox, Text = text,
            Color = color, Signer = id.Name, Alg = id.Alg, KeyId = id.KeyId, Time = Now()
        };
        if (doc.Mode == Chain)
        {
            body.Index = doc.Layers.Count;
            body.Prev = doc.Layers.Count > 0 ? LayerHash(doc.Layers[^1]) : doc.Image;
        }
        doc.Layers.Add(SignBody(body, id));
    }

    /// <summary>擁有者對圖層總數與鏈的末端簽章，防止尾端圖層被刪除。</summary>
    public static void Seal(MarkupDocument doc, Identity owner)
    {
        if (doc.Mode != Chain || doc.Layers.Count == 0)
            throw new InvalidOperationException("只有含圖層的雜湊鏈模式可以封存");
        if (owner.KeyId != doc.Owner) throw new InvalidOperationException("只有文件擁有者可以封存");
        doc.Seal = SignBody(new SealBody
        {
            Image = doc.Image, Count = doc.Layers.Count, Head = LayerHash(doc.Layers[^1]),
            Signer = owner.Name, Alg = owner.Alg, KeyId = owner.KeyId, Time = Now()
        }, owner);
    }

    // ------------------------------------------------------------ 驗證
    private static string? CheckSignature<T>(Signed<T> signed, TrustStore trust) where T : ISignedBody
    {
        if (!trust.TryGet(signed.Body.KeyId, out var entry)) return "公鑰不在信任名冊";
        if (signed.Body.Signer != entry.Name || signed.Body.Alg != entry.Alg) return "宣稱的身分或演算法與名冊不符";
        try
        {
            return entry.Key.Verify(Message(signed.Body), Convert.FromBase64String(signed.Sig)) ? null : "簽章無效";
        }
        catch (Exception e) when (e is FormatException or CryptographicException or EncoderFallbackException)
        {
            return "簽章無效";
        }
    }

    public static Report Verify(Bitmap img, MarkupDocument? doc, TrustStore trust, bool requireSeal = false)
    {
        if (doc is null || !doc.IsWellFormed()) return new([], ["檔案格式錯誤"], false);
        string actual = ImageHash(img), prev = actual;
        bool chain = doc.Mode == Chain;
        var layers = new List<List<string>>();
        var problems = new List<string>();
        if (doc.Version != Version || doc.Mode is not (Chain or Independent)) problems.Add("不支援的版本或模式");

        for (int i = 0; i < doc.Layers.Count; i++)
        {
            var (layer, errors) = (doc.Layers[i], new List<string>());
            var body = layer.Body;
            if (CheckSignature(layer, trust) is { } err) errors.Add(err);
            if (body.Image != actual) errors.Add("原圖雜湊不符");
            if (body.Mode != doc.Mode || body.Owner != doc.Owner) errors.Add("模式或擁有者與文件不符");
            if (chain)
            {
                if (body.Index != i || body.Prev != prev) errors.Add("雜湊鏈中斷");
                prev = LayerHash(layer);
            }
            layers.Add(errors);
        }

        if (doc.Seal is { } seal)
        {
            if (CheckSignature(seal, trust) is { } err) problems.Add("封存" + err);
            if (seal.Body.KeyId != doc.Owner) problems.Add("封存者不是文件擁有者");
            if (seal.Body.Count != doc.Layers.Count || seal.Body.Head != prev || seal.Body.Image != actual)
                problems.Add("封存內容與圖層不符");
        }
        else if (requireSeal) problems.Add("缺少封存簽章");
        return new(layers, problems, doc.Seal is not null);
    }
}
