using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Imms.Core;

/// <summary>圖層與封存共有的簽署者資訊。</summary>
public interface ISignedBody
{
    string Signer { get; }
    string Alg { get; }
    string KeyId { get; }
}

/// <summary>一個 markup 圖層的內容，全部欄位都在簽章範圍內。</summary>
public sealed class MarkupBody : ISignedBody
{
    public required string Mode { get; set; }
    public required string Image { get; set; }       // 原圖雜湊
    public required string Owner { get; set; }       // 擁有者的 key_id
    public required string Shape { get; set; }
    public required int[] Bbox { get; set; }         // x0, y0, x1, y1
    public required string Text { get; set; }
    public required string Color { get; set; }
    public required string Signer { get; set; }
    public required string Alg { get; set; }
    public required string KeyId { get; set; }
    public required string Time { get; set; }
    // 只有 chain 模式才有
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? Index { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Prev { get; set; }
}

public sealed class SealBody : ISignedBody
{
    public required string Image { get; set; }
    public required int Count { get; set; }
    public required string Head { get; set; }        // 最後一層的雜湊
    public required string Signer { get; set; }
    public required string Alg { get; set; }
    public required string KeyId { get; set; }
    public required string Time { get; set; }
}

public sealed class Signed<T> where T : ISignedBody
{
    public required T Body { get; set; }
    public required string Sig { get; set; }         // base64
}

public sealed class MarkupDocument
{
    public required string Version { get; set; }
    public required string Mode { get; set; }
    public required string Owner { get; set; }
    public required string Image { get; set; }
    public required List<Signed<MarkupBody>> Layers { get; set; }
    public required Signed<SealBody>? Seal { get; set; }

    public MarkupDocument Clone() => CanonicalJson.Parse(CanonicalJson.Text(this));

    /// <summary>檢查不可信任的檔案內容是否有缺漏 (JSON 可以把必填欄位設為 null)。</summary>
    public bool IsWellFormed() =>
        this is { Version: not null, Mode: not null, Owner: not null, Image: not null, Layers: not null }
        && Layers.All(l => l is { Sig: not null, Body: { Mode: not null, Image: not null, Owner: not null,
            Shape: not null, Bbox.Length: 4, Text: not null, Color: not null, Signer: not null,
            Alg: not null, KeyId: not null, Time: not null } })
        && Seal is null or { Sig: not null, Body: { Image: not null, Head: not null, Signer: not null,
            Alg: not null, KeyId: not null, Time: not null } };
}

/// <summary>固定的位元組表示法：鍵值排序、無空白、UTF-8，確保簽署與驗證看到相同內容。</summary>
public static class CanonicalJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };
    private static readonly UTF8Encoding Utf8 = new(false, throwOnInvalidBytes: true);

    public static MarkupDocument Parse(string json) =>
        JsonSerializer.Deserialize<MarkupDocument>(json, Options) ?? throw new JsonException("空的文件");

    public static byte[] Bytes<T>(T value) => Utf8.GetBytes(Text(value));

    public static string Text<T>(T value)
    {
        var sb = new StringBuilder();
        Write(sb, JsonSerializer.SerializeToNode(value, Options));
        return sb.ToString();
    }

    private static void Write(StringBuilder sb, JsonNode? node)
    {
        switch (node)
        {
            case null:
                sb.Append("null");
                break;
            case JsonObject o:
                sb.Append('{');
                foreach (var (i, kv) in o.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select((kv, i) => (i, kv)))
                {
                    if (i > 0) sb.Append(',');
                    WriteString(sb, kv.Key);
                    sb.Append(':');
                    Write(sb, kv.Value);
                }
                sb.Append('}');
                break;
            case JsonArray a:
                sb.Append('[');
                for (int i = 0; i < a.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    Write(sb, a[i]);
                }
                sb.Append(']');
                break;
            default:
                if (node.GetValueKind() == JsonValueKind.String) WriteString(sb, node.GetValue<string>());
                else sb.Append(node.GetValue<int>().ToString(CultureInfo.InvariantCulture));   // 格式中只有整數
                break;
        }
    }

    private static void WriteString(StringBuilder sb, string s)
    {
        sb.Append('"');
        foreach (char c in s)
            sb.Append(c switch
            {
                '"' => "\\\"", '\\' => "\\\\", '\n' => "\\n", '\r' => "\\r", '\t' => "\\t",
                '\b' => "\\b", '\f' => "\\f",
                < ' ' => $"\\u{(int)c:x4}",
                _ => c.ToString()
            });
        sb.Append('"');
    }
}

public sealed class Identity(string name, string alg, ISigner key)
{
    public string Name { get; } = name;
    public string Alg { get; } = alg;
    public ISigner Key { get; } = key;
    public string KeyId { get; } = ImmsSigner.Hex(SHA256.HashData(key.PublicKeyDer));

    public static Identity Create(string name, string alg) => new(name, alg, Scheme.All[alg].Generate());

    /// <summary>展示用金鑰。正式環境的私鑰應加密或放在 HSM / 智慧卡。</summary>
    public static List<Identity> LoadOrCreate(string folder, IEnumerable<(string Name, string Alg)> roster)
    {
        Directory.CreateDirectory(folder);
        return roster.Select(r =>
        {
            string file = Path.Combine(folder, $"{r.Name}_{r.Alg}.pem");
            if (File.Exists(file))
                return new Identity(r.Name, r.Alg, Scheme.All[r.Alg].FromPem(File.ReadAllText(file)));
            var id = Create(r.Name, r.Alg);
            File.WriteAllText(file, id.Key.ExportPem());
            return id;
        }).ToList();
    }
}

/// <summary>已信任的公鑰名冊 (簡化版 PKI)。只保存公鑰；演算法與公鑰一律由此取得，不採信檔案的宣稱。</summary>
public sealed class TrustStore
{
    private readonly Dictionary<string, (string Name, string Alg, IVerifier Key)> _entries = [];

    public TrustStore(IEnumerable<Identity> identities)
    {
        foreach (var id in identities)
            _entries[id.KeyId] = (id.Name, id.Alg, Scheme.All[id.Alg].FromPublicKey(id.Key.PublicKeyDer));
    }

    public bool TryGet(string keyId, out (string Name, string Alg, IVerifier Key) entry) =>
        _entries.TryGetValue(keyId, out entry);
}
