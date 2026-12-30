using System.Numerics;
using System.Security.Cryptography;
using NSec.Cryptography;

namespace Imms.Core;

/// <summary>只有公鑰即可使用的驗證功能。</summary>
public interface IVerifier : IDisposable
{
    byte[] PublicKeyDer { get; }                 // X.509 SubjectPublicKeyInfo
    bool Verify(byte[] data, byte[] signature);
}

public interface ISigner : IVerifier
{
    byte[] Sign(byte[] data);
    string ExportPem();                          // PKCS#8，未加密，僅供展示
}

/// <param name="Bits">約略等效的傳統安全強度 (NIST SP 800-57)</param>
public sealed record Scheme(string Name, int Bits, Func<ISigner> Generate,
                            Func<string, ISigner> FromPem, Func<byte[], IVerifier> FromPublicKey)
{
    public static readonly IReadOnlyDictionary<string, Scheme> All = new[]
    {
        Rsa(2048, 112), Rsa(3072, 128), Dsa(2048, 112), Dsa(3072, 128),
        new Scheme("ECDSA-P256", 128,
            () => new EcdsaKey(ECDsa.Create(ECCurve.NamedCurves.nistP256)),
            pem => { var k = ECDsa.Create(); k.ImportFromPem(pem); return new EcdsaKey(k); },
            der => { var k = ECDsa.Create(); k.ImportSubjectPublicKeyInfo(der, out _); return new EcdsaKey(k); }),
        new Scheme("Ed25519", 128, Ed25519Key.Generate, Ed25519Key.FromPem, Ed25519Key.FromPublicKey),
    }.ToDictionary(s => s.Name);

    /// <summary>同為 128-bit 等級的四種演算法，用於公平比較。</summary>
    public static readonly string[] Main = ["RSA-3072-PSS", "DSA-3072", "ECDSA-P256", "Ed25519"];

    private static Scheme Rsa(int bits, int level) => new($"RSA-{bits}-PSS", level,
        () => new RsaKey(RSA.Create(bits)),
        pem => { var k = RSA.Create(); k.ImportFromPem(pem); return new RsaKey(k); },
        der => { var k = RSA.Create(); k.ImportSubjectPublicKeyInfo(der, out _); return new RsaKey(k); });

    private static Scheme Dsa(int bits, int level) => new($"DSA-{bits}", level,
        () => new DsaKey(DSA.Create(bits)),
        pem => { var k = DSA.Create(); k.ImportFromPem(pem); return new DsaKey(k); },
        der => { var k = DSA.Create(); k.ImportSubjectPublicKeyInfo(der, out _); return new DsaKey(k); });
}

public sealed class RsaKey(RSA key) : ISigner
{
    // .NET 的 Pss 填充：MGF1 與雜湊相同，salt 長度等於雜湊長度 (32 bytes)
    public byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    public bool Verify(byte[] data, byte[] sig) =>
        key.VerifyData(data, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    public byte[] PublicKeyDer { get; } = key.ExportSubjectPublicKeyInfo();
    public string ExportPem() => key.ExportPkcs8PrivateKeyPem();
    public void Dispose() => key.Dispose();
}

public sealed class DsaKey(DSA key) : ISigner
{
    private const DSASignatureFormat Der = DSASignatureFormat.Rfc3279DerSequence;

    public byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256, Der);
    public bool Verify(byte[] data, byte[] sig) => key.VerifyData(data, sig, HashAlgorithmName.SHA256, Der);
    public byte[] PublicKeyDer { get; } = key.ExportSubjectPublicKeyInfo();
    public string ExportPem() => key.ExportPkcs8PrivateKeyPem();
    public DSAParameters Parameters(bool includePrivate) => key.ExportParameters(includePrivate);
    public void Dispose() => key.Dispose();

    /// <summary>由參數 (p, q, g) 與私鑰 x 重建金鑰，供 nonce 攻擊示範使用。</summary>
    public static DsaKey FromPrivate(DSAParameters shared, BigInteger x)
    {
        BigInteger p = Numbers.FromBytes(shared.P!), g = Numbers.FromBytes(shared.G!);
        shared.X = Numbers.ToBytes(x, shared.Q!.Length);
        shared.Y = Numbers.ToBytes(BigInteger.ModPow(g, x, p), shared.P!.Length);
        var k = DSA.Create();
        k.ImportParameters(shared);
        return new DsaKey(k);
    }
}

public sealed class EcdsaKey(ECDsa key) : ISigner
{
    private const DSASignatureFormat Der = DSASignatureFormat.Rfc3279DerSequence;

    public static readonly BigInteger Order = Numbers.FromBytes(Convert.FromHexString(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));

    public byte[] Sign(byte[] data) => key.SignData(data, HashAlgorithmName.SHA256, Der);
    public bool Verify(byte[] data, byte[] sig) => key.VerifyData(data, sig, HashAlgorithmName.SHA256, Der);
    public byte[] PublicKeyDer { get; } = key.ExportSubjectPublicKeyInfo();
    public string ExportPem() => key.ExportPkcs8PrivateKeyPem();
    public ECParameters Parameters(bool includePrivate) => key.ExportParameters(includePrivate);
    public void Dispose() => key.Dispose();

    public static EcdsaKey FromPrivate(BigInteger d) => new(ECDsa.Create(new ECParameters
    {
        Curve = ECCurve.NamedCurves.nistP256, D = Numbers.ToBytes(d, 32)   // Q 由系統計算
    }));
}

/// <summary>.NET 8 沒有內建 Ed25519，使用 NSec (底層為 libsodium)。</summary>
public sealed class Ed25519Key : ISigner
{
    private static readonly SignatureAlgorithm Alg = SignatureAlgorithm.Ed25519;
    private static KeyCreationParameters Exportable =>
        new() { ExportPolicy = KeyExportPolicies.AllowPlaintextExport };
    private readonly Key? _private;
    private readonly PublicKey _public;

    private Ed25519Key(Key? key, PublicKey pub)
    {
        (_private, _public) = (key, pub);
        PublicKeyDer = pub.Export(KeyBlobFormat.PkixPublicKey);
    }

    private static Ed25519Key From(Key k) => new(k, k.PublicKey);
    public static ISigner Generate() => From(Key.Create(Alg, Exportable));
    public static ISigner FromPem(string pem) => From(Key.Import(Alg,
        System.Text.Encoding.ASCII.GetBytes(pem), KeyBlobFormat.PkixPrivateKeyText, Exportable));
    public static IVerifier FromPublicKey(byte[] der) =>
        new Ed25519Key(null, PublicKey.Import(Alg, der, KeyBlobFormat.PkixPublicKey));

    public byte[] Sign(byte[] data) =>
        Alg.Sign(_private ?? throw new InvalidOperationException("只有公鑰，無法簽章"), data);
    public bool Verify(byte[] data, byte[] sig) => Alg.Verify(_public, data, sig);
    public byte[] PublicKeyDer { get; }
    public string ExportPem() => System.Text.Encoding.ASCII.GetString(
        (_private ?? throw new InvalidOperationException("只有公鑰")).Export(KeyBlobFormat.PkixPrivateKeyText));
    public void Dispose() => _private?.Dispose();
}

/// <summary>大整數輔助函式 (big-endian、無號)。</summary>
public static class Numbers
{
    public static BigInteger FromBytes(ReadOnlySpan<byte> b) => new(b, isUnsigned: true, isBigEndian: true);

    public static byte[] ToBytes(BigInteger v, int length)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        var result = new byte[length];
        raw.CopyTo(result, length - raw.Length);
        return result;
    }

    public static BigInteger Mod(BigInteger a, BigInteger m) => ((a % m) + m) % m;
    public static BigInteger Inverse(BigInteger a, BigInteger prime) => BigInteger.ModPow(Mod(a, prime), prime - 2, prime);

    /// <summary>[1, q-1] 的均勻亂數；多取 64 bits 使取模偏差可忽略 (FIPS 186-5 A.2.1)。</summary>
    public static BigInteger RandomScalar(BigInteger q) =>
        FromBytes(RandomNumberGenerator.GetBytes(q.GetByteCount(true) + 8)) % (q - 1) + 1;
}
