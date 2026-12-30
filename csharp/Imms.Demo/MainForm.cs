using System.Drawing.Drawing2D;
using Imms.Core;

namespace Imms.Demo;

/// <summary>拖曳畫出 markup -> 選簽署者 -> 輸入意見 -> 簽章；接著封存、驗證、模擬攻擊。</summary>
internal sealed class MainForm : Form
{
    private static readonly Color Neutral = ColorTranslator.FromHtml("#37474f"),
        Good = ColorTranslator.FromHtml("#2e7d32"), Bad = ColorTranslator.FromHtml("#c62828");

    private readonly List<Identity> _ids;
    private readonly TrustStore _trust;
    // 冒名者；不在名冊內，用哪種演算法都一樣會被拒絕 (選產生最快的)
    private readonly Identity _mallory = Identity.Create("Bob", "ECDSA-P256");

    internal readonly ComboBox Who = Combo(), AttackList = Combo();
    internal readonly TextBox Comment = new() { Text = "此處需加強", Dock = DockStyle.Top };
    internal readonly CheckBox RequireSeal = new() { Text = "驗證時要求封存", AutoSize = true, Dock = DockStyle.Top };
    internal readonly Label Status = new()
    {
        Dock = DockStyle.Bottom, Height = 46, ForeColor = Color.White, TextAlign = ContentAlignment.MiddleLeft,
        Padding = new(10, 0, 0, 0), Font = new("Microsoft JhengHei UI", 13, FontStyle.Bold)
    };
    private readonly RadioButton _chain = new() { Text = "雜湊鏈", Checked = true, AutoSize = true };
    private readonly RadioButton _independent = new() { Text = "獨立 (對照)", AutoSize = true };
    private readonly PictureBox _canvas = new()
    { Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.Zoom, BackColor = ColorTranslator.FromHtml("#dde3e8"), Cursor = Cursors.Cross };
    private readonly ListView _list = new() { View = View.Details, FullRowSelect = true, Dock = DockStyle.Fill };

    private Bitmap _img = Sample.Image();
    private MarkupDocument _doc = null!;
    private (Bitmap Img, MarkupDocument Doc)? _backup;
    private Point _dragStart;
    internal Rectangle Selection;                 // 影像座標
    private bool _loading;

    private static ComboBox Combo() => new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Top };

    public MainForm(string keyFolder)
    {
        _ids = Identity.LoadOrCreate(keyFolder, Sample.Roster);
        _trust = new TrustStore(_ids);
        Text = "IMMS 影像多重標註簽章 (C#)";
        Font = new("Microsoft JhengHei UI", 10);
        ClientSize = new(1320, 660);
        MinimumSize = new(1000, 640);
        StartPosition = FormStartPosition.CenterScreen;

        var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new(6), WrapContents = false };
        bar.Controls.AddRange([Button("範例圖", () => SetImage(Sample.Image())), Button("開啟圖檔", OpenFile),
            Button("儲存", SaveFile), Button("圖層分解", Explode),
            new Label { Text = "模式", AutoSize = true, Margin = new(16, 9, 0, 0) }, _chain, _independent]);
        _chain.Margin = _independent.Margin = new(6, 7, 0, 0);
        _chain.CheckedChanged += (_, _) => { if (!_loading) SetImage(_img); };

        Who.Items.AddRange([.. _ids.Select(i => $"{i.Name} ({i.Alg})")]);
        // 簽章延展只改變簽章位元組，且只適用 ECDSA，畫面上看不出差異
        AttackList.Items.AddRange([.. Attacks.All.Select(a => a.Name).Where(n => n != Attacks.Malleability)]);
        Who.SelectedIndex = 0;
        AttackList.SelectedIndex = 1;

        foreach (var (t, w) in new[] { ("簽署者", 70), ("演算法", 125), ("意見", 150), ("驗證", 190) }) _list.Columns.Add(t, w);
        var side = new Panel { Dock = DockStyle.Right, Width = 460, Padding = new(10, 0, 8, 8) };
        side.Controls.Add(_list);                 // Fill 要最先加入
        side.Controls.Add(Group("3. 模擬攻擊 (至少 2 層)", AttackList, Button("執行攻擊並驗證", RunAttack), Button("還原到攻擊前", Restore)));
        side.Controls.Add(Group("2. 封存與驗證", Button("由擁有者 Alice 封存", DoSeal), RequireSeal, Button("驗證", () => VerifyNow())));
        side.Controls.Add(Group("1. 新增 markup 並簽章", Who, Comment, Button("簽章並加入圖層", SignNow)));
        Controls.AddRange([_canvas, side, bar, Status]);

        _canvas.MouseDown += (_, e) => { _dragStart = e.Location; Selection = Rectangle.Empty; _canvas.Invalidate(); };
        _canvas.MouseMove += (_, e) => { if (e.Button == MouseButtons.Left) Drag(e.Location); };
        _canvas.Paint += PaintSelection;
        _canvas.Resize += (_, _) => _canvas.Invalidate();
        SetImage(_img);
    }

    private static Button Button(string text, Action action)
    {
        var b = new Button { Text = text, AutoSize = true, Dock = DockStyle.Top };
        b.Click += (_, _) => action();
        return b;
    }

    private static GroupBox Group(string title, params Control[] items)
    {
        var g = new GroupBox { Text = title, Dock = DockStyle.Top, AutoSize = true, Padding = new(8, 6, 8, 8) };
        g.Controls.AddRange([.. items.Reverse()]);   // DockStyle.Top 後加入的在上面
        return g;
    }

    // ------------------------------------------------------------ 狀態
    private void SetImage(Bitmap img, MarkupDocument? doc = null)
    {
        _img = img;
        _backup = null;
        Selection = Rectangle.Empty;
        _doc = doc ?? ImmsSigner.NewDocument(img, _ids[0].KeyId, _chain.Checked ? ImmsSigner.Chain : ImmsSigner.Independent);
        _loading = true;
        (_chain.Checked, _independent.Checked) = (_doc.Mode == ImmsSigner.Chain, _doc.Mode != ImmsSigner.Chain);
        _loading = false;
        RequireSeal.Checked = _doc.Seal is not null;
        RefreshView();
    }

    private void OpenFile()
    {
        using var dlg = new OpenFileDialog { Filter = "圖檔|*.png;*.jpg;*.jpeg;*.bmp" };
        if (dlg.ShowDialog(this) == DialogResult.OK) OpenPath(dlg.FileName);
    }

    internal void OpenPath(string path)
    {
        try
        {
            var (img, doc) = PngStore.Load(path);
            if (doc is not null && !doc.IsWellFormed()) throw new InvalidDataException("圖層資料不完整");
            SetImage(img, doc);
            if (doc is not null) VerifyNow();
        }
        catch (Exception e) when (e is IOException or ArgumentException or InvalidDataException
                                    or System.Text.Json.JsonException or UnauthorizedAccessException)
        {
            Info("無法開啟：" + e.Message);
        }
    }

    private void SaveFile()
    {
        using var dlg = new SaveFileDialog { Filter = "PNG|*.png", DefaultExt = "png" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            PngStore.Save(dlg.FileName, _img, _doc);
            Say($"已儲存 {Path.GetFileName(dlg.FileName)}：原圖像素不變，圖層與簽章在 iTXt 區塊", Neutral);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Info("無法儲存：" + e.Message); }
    }

    private void RefreshView(Report? report = null)
    {
        var old = _canvas.Image;
        _canvas.Image = Render.Overlay(_img, _doc);
        old?.Dispose();
        _list.Items.Clear();
        for (int i = 0; i < _doc.Layers.Count; i++)
        {
            var b = _doc.Layers[i].Body;
            var errors = report is not null && i < report.Layers.Count ? report.Layers[i] : null;
            string state = errors is null ? "未驗證" : errors.Count == 0 ? "通過" : string.Join("、", errors);
            _list.Items.Add(new ListViewItem([b.Signer, b.Alg, b.Text, state])
            { ForeColor = errors is null ? ForeColor : errors.Count == 0 ? Good : Bad });
        }
        if (report is null)
            Say($"{_doc.Layers.Count} 層 markup，{(_doc.Seal is null ? "未封存" : "已封存")}。在圖上拖曳以框選位置。", Neutral);
    }

    // ------------------------------------------------------------ 畫布
    private (float Scale, float X, float Y) View2Image()
    {
        float s = Math.Min((float)_canvas.ClientSize.Width / _img.Width, (float)_canvas.ClientSize.Height / _img.Height);
        return (s, (_canvas.ClientSize.Width - _img.Width * s) / 2, (_canvas.ClientSize.Height - _img.Height * s) / 2);
    }

    private void Drag(Point now)
    {
        var (s, ox, oy) = View2Image();
        int X(int v) => (int)Math.Clamp((v - ox) / s, 0, _img.Width);
        int Y(int v) => (int)Math.Clamp((v - oy) / s, 0, _img.Height);
        Selection = Rectangle.FromLTRB(X(Math.Min(_dragStart.X, now.X)), Y(Math.Min(_dragStart.Y, now.Y)),
                                       X(Math.Max(_dragStart.X, now.X)), Y(Math.Max(_dragStart.Y, now.Y)));
        _canvas.Invalidate();
    }

    private void PaintSelection(object? sender, PaintEventArgs e)
    {
        if (Selection.IsEmpty) return;
        var (s, ox, oy) = View2Image();
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var pen = new Pen(ColorTranslator.FromHtml("#ff6f00"), 3) { DashStyle = DashStyle.Dash };
        e.Graphics.DrawEllipse(pen, ox + Selection.X * s, oy + Selection.Y * s, Selection.Width * s, Selection.Height * s);
    }

    // ------------------------------------------------------------ 動作
    internal void SignNow()
    {
        if (Selection.Width < 5 || Selection.Height < 5) { Info("請先在圖上拖曳出 markup 的位置。"); return; }
        try
        {
            ImmsSigner.AddMarkup(_doc, _ids[Who.SelectedIndex],
                [Selection.Left, Selection.Top, Selection.Right, Selection.Bottom], Comment.Text, Sample.Colors[Who.SelectedIndex]);
        }
        catch (InvalidOperationException e) { Info(e.Message); return; }
        Selection = Rectangle.Empty;
        _backup = null;
        RefreshView();
    }

    internal void DoSeal()
    {
        try { ImmsSigner.Seal(_doc, _ids[0]); }
        catch (InvalidOperationException e) { Info(e.Message); return; }
        RequireSeal.Checked = true;
        RefreshView();
    }

    internal Report VerifyNow(string prefix = "")
    {
        var r = ImmsSigner.Verify(_img, _doc, _trust, RequireSeal.Checked);
        RefreshView(r);
        if (r.Ok) Say(prefix + "驗證通過" + (r.Sealed ? "" : "（未封存，無法保證沒有圖層被刪除）"), Good);
        else Say(prefix + "驗證失敗：" + (r.Problems.Count > 0 ? string.Join("；", r.Problems)
                                             : $"{r.Layers.Count(l => l.Count > 0)} 層有問題"), Bad);
        return r;
    }

    internal void RunAttack()
    {
        var (img, doc) = _backup ?? (_img, _doc);
        if (doc.Layers.Count < 2) { Info("請先加入至少 2 層 markup。"); return; }
        _backup = (img, doc);
        var attack = Attacks.All.First(a => a.Name == (string)AttackList.SelectedItem!);
        _doc = doc.Clone();
        _img = attack.Run(img, _doc, _ids, _mallory) ?? img;
        VerifyNow($"攻擊「{attack.Name}」→ ");
    }

    internal void Restore()
    {
        if (_backup is { } b) (_img, _doc, _backup) = (b.Img, b.Doc, null);
        RefreshView();
    }

    internal void UseIndependentMode() => _independent.Checked = true;

    private void Explode()
    {
        if (_doc.Layers.Count == 0) { Info("請先加入 markup。"); return; }
        var f = new Form { Text = "圖層分解", ClientSize = new(1000, 760), StartPosition = FormStartPosition.CenterParent };
        f.Controls.Add(new PictureBox
        { Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.White, Image = Render.Exploded(_img, _doc) });
        f.Show(this);
    }

    private void Info(string text) => MessageBox.Show(this, text, "IMMS", MessageBoxButtons.OK, MessageBoxIcon.Information);
    private void Say(string text, Color color) => (Status.Text, Status.BackColor) = (text, color);
}
