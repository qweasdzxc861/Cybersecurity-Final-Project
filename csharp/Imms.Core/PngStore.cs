using System.Buffers.Binary;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;

namespace Imms.Core;

public static class Pixels
{
    /// <summary>轉為獨立的 32-bit ARGB 點陣圖，不經過繪圖，像素值不變。</summary>
    public static Bitmap Normalize(Bitmap src) =>
        src.Clone(new Rectangle(0, 0, src.Width, src.Height), PixelFormat.Format32bppArgb);

    public static byte[] ToRgba(Bitmap img)
    {
        var data = img.LockBits(new Rectangle(0, 0, img.Width, img.Height), ImageLockMode.ReadOnly,
                                PixelFormat.Format32bppArgb);
        try
        {
            var buf = new byte[img.Width * img.Height * 4];
            for (int y = 0; y < img.Height; y++)
                Marshal.Copy(data.Scan0 + y * data.Stride, buf, y * img.Width * 4, img.Width * 4);
            for (int i = 0; i < buf.Length; i += 4)          // GDI+ 的記憶體順序是 BGRA
                (buf[i], buf[i + 2]) = (buf[i + 2], buf[i]);
            return buf;
        }
        finally { img.UnlockBits(data); }
    }
}

/// <summary>把圖層與簽章放在 PNG 的 iTXt 區塊 (關鍵字 IMMS)，單一檔案即可傳遞。</summary>
public static class PngStore
{
    private const string Keyword = "IMMS";
    private const int MaxText = 64 * 1024 * 1024;            // 避免惡意檔案解壓縮後耗盡記憶體
    private static readonly byte[] Magic = [0x89, (byte)'P', (byte)'N', (byte)'G', 13, 10, 26, 10];
    private static readonly uint[] CrcTable = Enumerable.Range(0, 256).Select(n =>
    {
        uint c = (uint)n;
        for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        return c;
    }).ToArray();

    public static void Save(string path, Bitmap img, MarkupDocument doc)
    {
        using var ms = new MemoryStream();
        using (var copy = Pixels.Normalize(img)) copy.Save(ms, ImageFormat.Png);
        byte[] png = ms.ToArray();
        // iTXt: 關鍵字\0 壓縮旗標 壓縮法 語言\0 譯名\0 文字
        byte[] data = [.. Encoding.ASCII.GetBytes(Keyword), 0, 0, 0, 0, 0, .. CanonicalJson.Bytes(doc)];
        const int afterHeader = 8 + 12 + 13;                 // 插在 IHDR 之後
        using var f = File.Create(path);
        f.Write(png.AsSpan(0, afterHeader));
        WriteChunk(f, "iTXt", data);
        f.Write(png.AsSpan(afterHeader));
    }

    public static (Bitmap Image, MarkupDocument? Document) Load(string path)
    {
        byte[] raw = File.ReadAllBytes(path);
        using var ms = new MemoryStream(raw);
        using var bmp = new Bitmap(ms);
        string? json = ReadText(raw);
        return (Pixels.Normalize(bmp), json is null ? null : CanonicalJson.Parse(json));
    }

    private static void WriteChunk(Stream s, string type, byte[] data)
    {
        Span<byte> n = stackalloc byte[4];
        byte[] body = [.. Encoding.ASCII.GetBytes(type), .. data];
        BinaryPrimitives.WriteInt32BigEndian(n, data.Length);
        s.Write(n);
        s.Write(body);
        uint crc = 0xFFFFFFFF;
        foreach (byte b in body) crc = CrcTable[(crc ^ b) & 0xFF] ^ (crc >> 8);
        BinaryPrimitives.WriteUInt32BigEndian(n, ~crc);
        s.Write(n);
    }

    private static string? ReadText(byte[] f)
    {
        if (!f.AsSpan().StartsWith(Magic)) return null;
        for (int pos = 8; pos + 12 <= f.Length;)
        {
            int len = BinaryPrimitives.ReadInt32BigEndian(f.AsSpan(pos));
            if (len < 0 || len > f.Length - pos - 12) throw new InvalidDataException("PNG 區塊長度錯誤");
            if (Encoding.ASCII.GetString(f, pos + 4, 4) == "iTXt" && ParseText(f.AsSpan(pos + 8, len)) is { } t) return t;
            pos += len + 12;
        }
        return null;
    }

    private static string? ParseText(ReadOnlySpan<byte> d)
    {
        int k = d.IndexOf((byte)0);
        if (k < 0 || k + 3 > d.Length || Encoding.ASCII.GetString(d[..k]) != Keyword) return null;
        bool compressed = d[k + 1] == 1;
        d = d[(k + 3)..];
        for (int i = 0; i < 2; i++)                          // 略過語言與譯名
        {
            int z = d.IndexOf((byte)0);
            if (z < 0) throw new InvalidDataException("iTXt 格式錯誤");
            d = d[(z + 1)..];
        }
        if (!compressed) return Encoding.UTF8.GetString(d);
        using var zs = new ZLibStream(new MemoryStream(d.ToArray()), CompressionMode.Decompress);
        using var o = new MemoryStream();
        var buf = new byte[81920];
        for (int n; (n = zs.Read(buf)) > 0;)
        {
            o.Write(buf, 0, n);
            if (o.Length > MaxText) throw new InvalidDataException("圖層資料過大");
        }
        return Encoding.UTF8.GetString(o.ToArray());
    }
}
