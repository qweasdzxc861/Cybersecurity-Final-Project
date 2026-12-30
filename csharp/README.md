# IMMS 影像多重標註簽章 (C# / .NET 8 / WinForms)

用 Visual Studio 2022 開啟 `Imms.sln`，將 `Imms.Demo` 設為啟始專案後執行。或在此資料夾使用命令列：

```powershell
dotnet run --project Imms.Demo -c Release                 # Demo
dotnet run --project Imms.Lab -c Release -- attacks       # 攻擊實驗
dotnet run --project Imms.Lab -c Release -- nonce         # nonce 重複攻擊
dotnet run --project Imms.Lab -c Release -- benchmark     # 效能實驗 (約 1.5 分鐘)
dotnet test Imms.Tests -c Release                         # 測試
```

| 專案 | 內容 |
|---|---|
| `Imms.Core` | `Schemes.cs` 四種演算法、`Model.cs` 資料格式、`ImmsSigner.cs` 簽章與驗證、`PngStore.cs` PNG 存取、`Attacks.cs` 攻擊、`Render.cs` 繪圖 |
| `Imms.Demo` | WinForms 展示程式 |
| `Imms.Lab` | 實驗用命令列程式，結果寫入 `output\` |
| `Imms.Tests` | 單元測試與 GUI 測試 |

- RSA、DSA、ECDSA、SHA-256 使用 .NET 內建函式庫；Ed25519 使用 NuGet 套件 NSec.Cryptography。首次建置需要網路。
- 展示用私鑰在首次執行時產生於執行檔旁的 `keys\`，未加密，請勿上傳。
- `report\` 是報告與簡報，`output\` 是實驗數據。
