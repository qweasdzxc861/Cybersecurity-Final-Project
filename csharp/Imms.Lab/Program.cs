using System.Diagnostics;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Imms.Core;

// 用法: Imms.Lab attacks | nonce | benchmark | figures <圖檔資料夾> <金鑰資料夾> | verify <png> <金鑰資料夾>
Console.OutputEncoding = Encoding.UTF8;
var json = new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
Directory.CreateDirectory("output");

switch (args.FirstOrDefault())
{
    case "attacks": RunAttacks(); break;
    case "nonce":
        foreach (string a in new[] { "ECDSA-P256", "DSA-3072" })
        {
            var (recovered, accepted) = NonceReuse.Run(a);
            Console.WriteLine($"{a}: 還原私鑰 = {recovered}，偽造的 markup 通過驗證 = {accepted}");
        }
        break;
    case "benchmark": RunBenchmark(); break;
    case "figures" when args.Length == 3:
    {
        Directory.CreateDirectory(args[1]);
        var ids = Identity.LoadOrCreate(args[2], Sample.Roster);
        using var img = Sample.Image();
        var doc = Sample.Document(img, ids);
        PngStore.Save(Path.Combine("output", "signed_demo.png"), img, doc);
        using var o = Render.Overlay(img, doc);
        o.Save(Path.Combine(args[1], "overlay.png"), ImageFormat.Png);
        using var e = Render.Exploded(img, doc);
        e.Save(Path.Combine(args[1], "exploded.png"), ImageFormat.Png);
        break;
    }
    case "verify" when args.Length == 3:
    {
        var trust = new TrustStore(Identity.LoadOrCreate(args[2], Sample.Roster));
        var (img, doc) = PngStore.Load(args[1]);
        var r = ImmsSigner.Verify(img, doc, trust, requireSeal: true);
        Console.WriteLine(r.Ok ? $"驗證通過，{r.Layers.Count} 層" : "驗證失敗：" + string.Join("；", r.Problems.Concat(r.Layers.SelectMany(l => l))));
        return r.Ok ? 0 : 1;
    }
    default:
        Console.Error.WriteLine("用法: attacks | nonce | benchmark | figures <圖檔資料夾> <金鑰資料夾> | verify <png> <金鑰資料夾>");
        return 2;
}
return 0;

void RunAttacks()
{
    var all = Scheme.Main.ToDictionary(a => a, Attacks.RunMatrix);
    File.WriteAllText(Path.Combine("output", "security.json"), JsonSerializer.Serialize(all, json));
    string Mark(bool? v) => v switch { true => "偵測到", false => "通過驗證", null => "不適用" };
    foreach (var (alg, configs) in all)
    {
        Console.WriteLine($"\n== {alg}   [{string.Join(" | ", Attacks.Configs)}]");
        foreach (string name in configs["chain"].Keys)
            Console.WriteLine("   " + string.Join(" | ", Attacks.Configs.Select(c => Mark(configs[c][name]))) + "   " + name);
    }
}

// 各項取中位數；先暖機讓 JIT 完成最佳化
static Dictionary<string, double> Timed(Action f, int reps, int warmup)
{
    for (int i = 0; i < warmup; i++) f();
    var t = new double[reps];
    for (int i = 0; i < reps; i++)
    {
        long t0 = Stopwatch.GetTimestamp();
        f();
        t[i] = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
    }
    Array.Sort(t);
    double median = reps % 2 == 1 ? t[reps / 2] : (t[reps / 2 - 1] + t[reps / 2]) / 2;
    return new() { ["median"] = median, ["p95"] = t[(int)(0.95 * (reps - 1))], ["n"] = reps };
}

void RunBenchmark()
{
    var clock = Stopwatch.StartNew();
    var algorithms = new Dictionary<string, object>();
    foreach (var s in Scheme.All.Values)
    {
        using var key = s.Generate();
        using var pub = s.FromPublicKey(key.PublicKeyDer);
        byte[] msg = RandomNumberGenerator.GetBytes(600);      // 約等於一層 body 的大小
        byte[] sig = key.Sign(msg);
        // DSA 含產生 domain parameters，一次需 1 秒以上，因此次數較少
        int reps = s.Name.StartsWith("DSA") ? 5 : s.Name.StartsWith("RSA") ? 30 : 200;
        var keygen = Timed(() => s.Generate().Dispose(), reps, 1);
        var sign = Timed(() => key.Sign(msg), 1000, 200);
        var verify = Timed(() => { if (!pub.Verify(msg, sig)) throw new CryptographicException(); }, 1000, 200);
        int size = Enumerable.Range(0, 50).Max(_ => key.Sign(msg).Length);
        algorithms[s.Name] = new { bits = s.Bits, keygen, sign, verify, sig_bytes = size, pub_bytes = key.PublicKeyDer.Length };
        Console.WriteLine($"{s.Name,-14} keygen {keygen["median"],8:F3}  sign {sign["median"],7:F4}  verify {verify["median"],7:F4} ms  sig {size}  pub {key.PublicKeyDer.Length}");
    }

    var hashes = new List<object>();
    foreach (var (w, h) in new[] { (640, 480), (1280, 960), (1920, 1080), (3840, 2160), (6000, 4000) })
    {
        using var img = Render.Plan(w, h);
        var t = Timed(() => ImmsSigner.ImageHash(img), 15, 10);
        hashes.Add(new { size = $"{w}x{h}", mp = w * h / 1e6, median = t["median"], p95 = t["p95"] });
        Console.WriteLine($"{w}x{h}  {t["median"]:F2} ms");
    }

    // 端到端：1920x1080 圖面、N 層 markup
    using var plan = Render.Plan(1920, 1080);
    var scaling = new Dictionary<string, object>();
    foreach (string alg in Scheme.Main)
    {
        var me = Identity.Create("A", alg);
        var trust = new TrustStore([me]);
        var rows = new List<object>();
        foreach (int n in new[] { 1, 5, 10, 25, 50, 100 })
        {
            MarkupDocument Build()
            {
                var d = ImmsSigner.NewDocument(plan, me.KeyId);
                for (int i = 0; i < n; i++) ImmsSigner.AddMarkup(d, me, [i, i, i + 50, i + 50], $"第 {i} 則審圖意見");
                ImmsSigner.Seal(d, me);
                return d;
            }
            var doc = Build();
            if (!ImmsSigner.Verify(plan, doc, trust, true).Ok) throw new InvalidOperationException();
            double sign = Timed(() => Build(), 11, 2)["median"], verify = Timed(() => ImmsSigner.Verify(plan, doc, trust, true), 11, 2)["median"];
            int bytes = CanonicalJson.Bytes(doc).Length;
            rows.Add(new { n, sign, verify, bytes });
            Console.WriteLine($"{alg,-14} N={n,-3} sign {sign,7:F1}  verify {verify,7:F1} ms  {bytes} bytes");
        }
        scaling[alg] = rows;
    }

    File.WriteAllText(Path.Combine("output", "benchmark.json"), JsonSerializer.Serialize(new
    {
        env = new { os = RuntimeInformation.OSDescription, runtime = RuntimeInformation.FrameworkDescription,
                    nsec = typeof(NSec.Cryptography.Key).Assembly.GetName().Version!.ToString(3) },
        algorithms, image_hash = hashes, scaling, elapsed_s = clock.Elapsed.TotalSeconds
    }, json));
    Console.WriteLine($"{clock.Elapsed.TotalSeconds:F0} s");
}
