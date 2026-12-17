using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public sealed class DashboardForm : Form
{
    private static readonly Color Ink = Color.FromArgb(31, 43, 40);
    private static readonly Color Muted = Color.FromArgb(103, 122, 115);
    private static readonly Color Paper = Color.FromArgb(242, 245, 243);
    private static readonly Color Side = Color.FromArgb(30, 47, 44);
    private static readonly Color SideActive = Color.FromArgb(49, 73, 67);
    private static readonly Color SideText = Color.FromArgb(185, 204, 196);
    private static readonly Color SideMuted = Color.FromArgb(143, 166, 157);
    private static readonly Color Teal = Color.FromArgb(39, 100, 93);
    private static readonly Color GridLine = Color.FromArgb(237, 242, 239);
    private static readonly Color HeaderFill = Color.FromArgb(241, 244, 243);

    private sealed class KpiItem
    {
        public string Label;
        public string Value;
        public string Sub;
    }

    private sealed class RiskCount
    {
        public string Level;
        public int Count;
        public Color Color;
    }

    private sealed class RiskRow
    {
        public string Cve;
        public string Title;
        public string Vendor;
        public string DeviceType;
        public string Cwe;
        public string CweName;
        public double Cvss;
        public double PRisk;
        public string AlertLevel;
    }

    private sealed class RuleRow
    {
        public string Antecedent;
        public string Consequent;
        public double Support;
        public double Confidence;
        public double Lift;
    }

    private sealed class ToolRow
    {
        public string Cve;
        public string Vendor;
        public string ObservedTools;
        public string Recommended;
    }

    private sealed class NameCount
    {
        public string Name;
        public int Count;
    }

    private sealed class VulnProfile
    {
        public int Total;
        public int Kev;
        public int Exploit;
        public List<NameCount> CweTop = new List<NameCount>();
        public List<NameCount> VendorTop = new List<NameCount>();
        public List<NameCount> DeviceTop = new List<NameCount>();
        public List<NameCount> Severity = new List<NameCount>();
    }

    private sealed class CvModelRow
    {
        public string Model;
        public double RocAuc;
        public double AveragePrecision;
        public double Brier;
        public double Recall;
        public double Top5Recall;
        public double Top10Recall;
    }

    private sealed class ModelEval
    {
        public readonly List<CvModelRow> Cv = new List<CvModelRow>();
        public int TrainRows;
        public int TrainPositives;
        public int TestRows;
        public int TestPositives;
        public double TestAuc;
        public double TestAp;
        public double TestBrier;
        public double TestTop1;
        public double TestTop5;
        public int DemoYear;
        public int DemoRows;
        public int DemoPositives;
        public double DemoAuc;
        public double DemoAp;
    }

    private sealed class SourceInfo
    {
        public string Name;
        public string Detail;
    }

    private sealed class DataCounts
    {
        public int Advisories;
        public int CsafDocuments;
        public int Cves;
        public int ExploitCves;
        public int KevCves;
        public int RansomwareCves;
        public int AttackEvents;
    }

    private readonly string _dataPath;
    private string _generatedAt = "";
    private string _snapshot = "";
    private string _testPeriod = "";
    private readonly List<KpiItem> _kpis = new List<KpiItem>();
    private readonly List<RiskCount> _riskCounts = new List<RiskCount>();
    private readonly List<RiskRow> _topRisks = new List<RiskRow>();
    private readonly List<RuleRow> _rules = new List<RuleRow>();
    private readonly List<RuleRow> _allRules = new List<RuleRow>();
    private readonly List<ToolRow> _tools = new List<ToolRow>();
    private readonly List<SourceInfo> _sources = new List<SourceInfo>();
    private readonly VulnProfile _profile = new VulnProfile();
    private readonly ModelEval _modelEval = new ModelEval();
    private readonly DataCounts _counts = new DataCounts();
    private double _coverage;
    private double _top5Recall;
    private double _hitRate;
    private double _ap;
    private int _testCves;
    private int _recommended;
    private int _hitCount;
    private int _hitDenominator;
    private int _observedTools;

    private readonly List<Label> _navLabels = new List<Label>();
    private readonly List<Control> _overviewControls = new List<Control>();
    private Panel _viewHost;
    private Label _titleLabel;
    private Label _subtitleLabel;
    private int _currentView;

    public DashboardForm(string dataPath)
    {
        _dataPath = dataPath;
        DoubleBuffered = true;
        InitializeWindow();
        LoadData();
        BuildLayout();
        KeyPreview = true;
        KeyDown += (s, e) =>
        {
            if (e.KeyCode == Keys.Escape)
                Close();
        };
    }

    private void InitializeWindow()
    {
        Text = "工控威胁情报关联分析看板";
        ClientSize = new Size(1320, 840);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = true;
        BackColor = Paper;
        Font = new Font("Microsoft YaHei", 9F, FontStyle.Regular, GraphicsUnit.Point);
        AutoScaleMode = AutoScaleMode.None;
        try
        {
            Icon appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            if (appIcon != null)
                Icon = appIcon;
        }
        catch { }
    }

    private void LoadData()
    {
        string json = File.ReadAllText(_dataPath, Encoding.UTF8);
        var serializer = new JavaScriptSerializer();
        var root = serializer.Deserialize<Dictionary<string, object>>(json);
        if (root == null)
            throw new InvalidDataException("看板数据文件为空。");

        _generatedAt = Str(root, "generated_at");
        _snapshot = Str(root, "snapshot");
        _testPeriod = Str(root, "test_period");

        foreach (object item in Arr(root, "kpis"))
        {
            var d = Dict(item);
            _kpis.Add(new KpiItem { Label = Str(d, "label"), Value = Str(d, "value"), Sub = Str(d, "sub") });
        }

        foreach (object item in Arr(root, "risk_counts"))
        {
            var d = Dict(item);
            _riskCounts.Add(new RiskCount
            {
                Level = Str(d, "level"),
                Count = (int)Num(d, "count"),
                Color = ParseColor(Str(d, "color"))
            });
        }

        foreach (object item in Arr(root, "top_risks"))
        {
            var d = Dict(item);
            _topRisks.Add(new RiskRow
            {
                Cve = Str(d, "cve"),
                Title = Str(d, "title"),
                Vendor = Str(d, "vendor"),
                DeviceType = Str(d, "device_type"),
                Cwe = Str(d, "cwe"),
                CweName = Str(d, "cwe_name"),
                Cvss = Num(d, "cvss"),
                PRisk = Num(d, "p_risk"),
                AlertLevel = Str(d, "alert_level")
            });
        }

        foreach (object item in Arr(root, "top_rules"))
        {
            var d = Dict(item);
            _rules.Add(new RuleRow
            {
                Antecedent = Str(d, "antecedent"),
                Consequent = Str(d, "consequent"),
                Confidence = Num(d, "confidence"),
                Lift = Num(d, "lift")
            });
        }

        foreach (object item in Arr(root, "tool_examples"))
        {
            var d = Dict(item);
            _tools.Add(new ToolRow
            {
                Cve = Str(d, "cve"),
                Vendor = Str(d, "vendor"),
                ObservedTools = Str(d, "observed_tools"),
                Recommended = Str(d, "recommended")
            });
        }

        var metrics = Dict(root.ContainsKey("metrics") ? root["metrics"] : null);
        _coverage = Num(metrics, "coverage");
        _top5Recall = Num(metrics, "top5_recall");
        _hitRate = Num(metrics, "hit_rate");
        _ap = Num(metrics, "ap");
        _testCves = (int)Num(metrics, "test_cves");
        _recommended = (int)Num(metrics, "recommended");
        _hitCount = (int)Num(metrics, "hit_count");
        _hitDenominator = (int)Num(metrics, "hit_denominator");
        _observedTools = (int)Num(metrics, "observed_tools");

        foreach (object item in Arr(root, "all_rules"))
        {
            var d = Dict(item);
            _allRules.Add(new RuleRow
            {
                Antecedent = Str(d, "antecedent"),
                Consequent = Str(d, "consequent"),
                Support = Num(d, "support"),
                Confidence = Num(d, "confidence"),
                Lift = Num(d, "lift")
            });
        }

        var profile = Dict(root.ContainsKey("vuln_profile") ? root["vuln_profile"] : null);
        _profile.Total = (int)Num(profile, "total");
        _profile.Kev = (int)Num(profile, "kev");
        _profile.Exploit = (int)Num(profile, "exploit");
        _profile.CweTop = ReadNameCounts(profile, "cwe_top");
        _profile.VendorTop = ReadNameCounts(profile, "vendor_top");
        _profile.DeviceTop = ReadNameCounts(profile, "device_top");
        _profile.Severity = ReadNameCounts(profile, "severity");

        var model = Dict(root.ContainsKey("model_eval") ? root["model_eval"] : null);
        foreach (object item in Arr(model, "cv"))
        {
            var d = Dict(item);
            _modelEval.Cv.Add(new CvModelRow
            {
                Model = Str(d, "model"),
                RocAuc = Num(d, "roc_auc"),
                AveragePrecision = Num(d, "average_precision"),
                Brier = Num(d, "brier"),
                Recall = Num(d, "recall"),
                Top5Recall = Num(d, "top5_recall"),
                Top10Recall = Num(d, "top10_recall")
            });
        }
        var train = Dict(model.ContainsKey("train") ? model["train"] : null);
        var test = Dict(model.ContainsKey("test") ? model["test"] : null);
        var demo = Dict(model.ContainsKey("demo") ? model["demo"] : null);
        _modelEval.TrainRows = (int)Num(train, "rows");
        _modelEval.TrainPositives = (int)Num(train, "positives");
        _modelEval.TestRows = (int)Num(test, "rows");
        _modelEval.TestPositives = (int)Num(test, "positives");
        _modelEval.TestAuc = Num(test, "roc_auc");
        _modelEval.TestAp = Num(test, "average_precision");
        _modelEval.TestBrier = Num(test, "brier");
        _modelEval.TestTop1 = Num(test, "top1_recall");
        _modelEval.TestTop5 = Num(test, "top5_recall");
        _modelEval.DemoYear = (int)Num(demo, "year");
        _modelEval.DemoRows = (int)Num(demo, "rows");
        _modelEval.DemoPositives = (int)Num(demo, "positives");
        _modelEval.DemoAuc = Num(demo, "roc_auc");
        _modelEval.DemoAp = Num(demo, "average_precision");

        foreach (object item in Arr(root, "data_sources"))
        {
            var d = Dict(item);
            _sources.Add(new SourceInfo { Name = Str(d, "name"), Detail = Str(d, "detail") });
        }

        var counts = Dict(root.ContainsKey("counts") ? root["counts"] : null);
        _counts.Advisories = (int)Num(counts, "advisories");
        _counts.CsafDocuments = (int)Num(counts, "csaf_documents");
        _counts.Cves = (int)Num(counts, "cves");
        _counts.ExploitCves = (int)Num(counts, "exploit_cves");
        _counts.KevCves = (int)Num(counts, "kev_cves");
        _counts.RansomwareCves = (int)Num(counts, "ransomware_cves");
        _counts.AttackEvents = (int)Num(counts, "attack_events");
    }

    private static List<NameCount> ReadNameCounts(Dictionary<string, object> d, string key)
    {
        var result = new List<NameCount>();
        foreach (object item in Arr(d, key))
        {
            var row = Dict(item);
            result.Add(new NameCount { Name = Str(row, "name"), Count = (int)Num(row, "count") });
        }
        return result;
    }

    private void BuildLayout()
    {
        BuildSidebar();
        BuildMain();
        ShowView(0);
    }

    private void BuildSidebar()
    {
        var side = new Panel { Location = new Point(0, 0), Size = new Size(205, 840), BackColor = Side };
        Controls.Add(side);

        side.Controls.Add(MakeLabel("ICS INTEL", 24, 28, 160, 34, 20F, true, Color.White));
        side.Controls.Add(MakeLabel("ANALYTICS WORKBENCH", 25, 64, 170, 18, 7F, false, SideMuted));

        string[] names = { "预警总览", "漏洞画像", "关联规则", "工具匹配", "模型评估", "数据源与快照" };
        for (int i = 0; i < names.Length; i++)
        {
            int index = i;
            int y = 118 + i * 44;
            var nav = new Label
            {
                Text = names[i],
                Location = new Point(14, y),
                Size = new Size(177, 36),
                BackColor = i == 0 ? SideActive : Side,
                ForeColor = i == 0 ? Color.White : SideText,
                Font = new Font("Microsoft YaHei", 9.4F, i == 0 ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point),
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(16, 0, 0, 0),
                AutoSize = false,
                UseMnemonic = false,
                Cursor = Cursors.Hand
            };
            nav.Click += (s, e) => ShowView(index);
            nav.MouseEnter += (s, e) =>
            {
                if (_currentView != index)
                    nav.BackColor = Color.FromArgb(38, 58, 53);
            };
            nav.MouseLeave += (s, e) =>
            {
                if (_currentView != index)
                    nav.BackColor = Side;
            };
            _navLabels.Add(nav);
            side.Controls.Add(nav);
        }

        var back = new Button
        {
            Text = "←  返回系统控制台",
            Location = new Point(18, 600),
            Size = new Size(169, 34),
            FlatStyle = FlatStyle.Flat,
            BackColor = SideActive,
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei", 8.5F, FontStyle.Regular, GraphicsUnit.Point),
            Cursor = Cursors.Hand,
            TabStop = false
        };
        back.FlatAppearance.BorderSize = 0;
        back.FlatAppearance.MouseOverBackColor = Color.FromArgb(62, 91, 83);
        back.Click += (s, e) => Close();
        side.Controls.Add(back);

        side.Controls.Add(MakeLabel("离线分析 · 本地运行", 24, 724, 175, 18, 8F, false, SideMuted));
        side.Controls.Add(MakeLabel("数据快照：" + _snapshot, 24, 746, 175, 18, 8F, false, SideMuted));
        side.Controls.Add(MakeLabel("构建版本：v1.0 · 内嵌看板", 24, 768, 185, 18, 8F, false, SideMuted));
    }

    private void BuildMain()
    {
        var main = new Panel { Location = new Point(205, 0), Size = new Size(1115, 840), BackColor = Paper };
        Controls.Add(main);

        _titleLabel = MakeLabel("工控威胁情报关联分析看板", 24, 20, 700, 40, 22F, true, Ink);
        main.Controls.Add(_titleLabel);
        _subtitleLabel = MakeLabel("时间外测试集 · " + _testPeriod + "年公告中的CVE · 按公开利用代码预测风险排序", 26, 62, 760, 22, 9F, false, Muted);
        main.Controls.Add(_subtitleLabel);

        var stamp = MakeLabel("最近刷新：" + _generatedAt + Environment.NewLine + "●  系统运行正常", 820, 28, 267, 48, 8.2F, false, Color.FromArgb(94, 113, 107), ContentAlignment.TopRight);
        main.Controls.Add(stamp);

        int cardWidth = 203;
        for (int i = 0; i < _kpis.Count && i < 5; i++)
        {
            var kpi = _kpis[i];
            var card = new Panel
            {
                Location = new Point(24 + i * (cardWidth + 12), 104),
                Size = new Size(cardWidth, 96),
                BackColor = Color.White
            };
            main.Controls.Add(card);
            _overviewControls.Add(card);
            Color accent = kpi.Label.Contains("红色") ? Color.FromArgb(180, 81, 74) : Teal;
            card.Controls.Add(new Panel { Location = new Point(0, 0), Size = new Size(cardWidth, 3), BackColor = accent });
            card.Controls.Add(MakeLabel(kpi.Label, 14, 12, cardWidth - 28, 20, 8.4F, false, Muted));
            card.Controls.Add(MakeLabel(kpi.Value, 14, 31, cardWidth - 28, 38, 21F, true, Color.FromArgb(31, 53, 48)));
            card.Controls.Add(MakeLabel(kpi.Sub, 14, 72, cardWidth - 28, 18, 7.4F, false, Color.FromArgb(140, 156, 150)));
        }

        BuildTopRiskPanel(main);
        BuildRiskPanel(main);
        BuildRulePanel(main);
        BuildToolPanel(main);

        var footer = MakeLabel("数据来源：CISA ICS-CERT/CSAF、CISA KEV、Exploit-DB、Metasploit、MITRE ATT&CK for ICS · 离线快照", 26, 808, 1050, 20, 7.5F, false, Color.FromArgb(137, 154, 147));
        main.Controls.Add(footer);
        _overviewControls.Add(footer);

        _viewHost = new Panel
        {
            Location = new Point(24, 104),
            Size = new Size(1063, 700),
            BackColor = Paper,
            Visible = false,
            AutoScroll = true
        };
        main.Controls.Add(_viewHost);
    }

    private void BuildTopRiskPanel(Panel main)
    {
        var panel = new Panel { Location = new Point(24, 216), Size = new Size(640, 300), BackColor = Color.White };
        main.Controls.Add(panel);
        _overviewControls.Add(panel);
        panel.Controls.Add(MakeLabel("高风险预警（测试集概率最高的6条）", 18, 15, 590, 24, 10.5F, true, Ink));

        var grid = MakeGrid(14, 46, 612, 238, 32);
        grid.Columns.Add(MakeColumn("CVE", 21));
        grid.Columns.Add(MakeColumn("公告 / 设备", 34));
        grid.Columns.Add(MakeColumn("CWE", 11));
        grid.Columns.Add(MakeColumn("CVSS", 8));
        grid.Columns.Add(MakeColumn("风险分", 10));
        grid.Columns.Add(MakeColumn("等级", 16));
        grid.Columns[0].MinimumWidth = 128;
        grid.Columns[2].MinimumWidth = 62;
        grid.Columns[3].MinimumWidth = 58;
        grid.Columns[4].MinimumWidth = 52;
        grid.Columns[5].MinimumWidth = 68;
        grid.Columns[3].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        grid.Columns[4].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        grid.CellFormatting += (s, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _topRisks.Count)
                return;
            if (e.ColumnIndex == 5)
            {
                string level = Convert.ToString(e.Value) ?? "";
                e.CellStyle.ForeColor = LevelColor(level);
                e.CellStyle.SelectionForeColor = LevelColor(level);
                e.CellStyle.Font = new Font("Microsoft YaHei", 8.4F, FontStyle.Bold, GraphicsUnit.Point);
            }
        };
        grid.CellToolTipTextNeeded += (s, e) =>
        {
            if (e.RowIndex >= 0 && e.RowIndex < _topRisks.Count && e.ColumnIndex == 1)
            {
                RiskRow row = _topRisks[e.RowIndex];
                e.ToolTipText = row.Title + Environment.NewLine + row.Vendor + " · " + row.DeviceType + Environment.NewLine + row.CweName;
            }
        };
        foreach (RiskRow row in _topRisks)
        {
            grid.Rows.Add(row.Cve, row.Title, row.Cwe, row.Cvss.ToString("0.0"), row.PRisk.ToString("0.00"), row.AlertLevel);
        }
        panel.Controls.Add(grid);
    }

    private void BuildRiskPanel(Panel main)
    {
        var panel = new Panel { Location = new Point(680, 216), Size = new Size(407, 300), BackColor = Color.White };
        main.Controls.Add(panel);
        _overviewControls.Add(panel);
        panel.Controls.Add(MakeLabel("预警等级分布", 18, 15, 350, 24, 10.5F, true, Ink));

        int total = 0;
        foreach (RiskCount item in _riskCounts)
            total += item.Count;
        if (total <= 0) total = 1;

        for (int i = 0; i < _riskCounts.Count && i < 4; i++)
        {
            RiskCount item = _riskCounts[i];
            int y = 51 + i * 24;
            panel.Controls.Add(MakeLabel(item.Level, 18, y, 82, 18, 8.2F, false, Color.FromArgb(76, 98, 91)));
            var track = new Panel { Location = new Point(101, y + 3), Size = new Size(178, 11), BackColor = Color.FromArgb(237, 242, 239) };
            int fillWidth = (int)Math.Round(item.Count * 178.0 / total);
            if (fillWidth < 2) fillWidth = 2;
            track.Controls.Add(new Panel { Location = new Point(0, 0), Size = new Size(fillWidth, 11), BackColor = item.Color });
            panel.Controls.Add(track);
            panel.Controls.Add(MakeLabel(item.Count.ToString("N0"), 286, y, 100, 18, 8.2F, true, Color.FromArgb(48, 68, 61), ContentAlignment.TopRight));
        }

        BuildMetric(panel, 18, 160, 182, 55, FormatPercent(_coverage, "0.00"), "测试集规则覆盖率");
        BuildMetric(panel, 208, 160, 182, 55, FormatPercent(_top5Recall, "0.0"), "Top 5% 召回率");
        BuildMetric(panel, 18, 224, 182, 55, FormatPercent(_hitRate, "0.0"), "工具推荐命中率");
        BuildMetric(panel, 208, 224, 182, 55, _ap.ToString("0.000"), "平均精度（AP）");
    }

    private static void BuildMetric(Panel parent, int x, int y, int w, int h, string value, string label)
    {
        var card = new Panel { Location = new Point(x, y), Size = new Size(w, h), BackColor = Color.FromArgb(245, 248, 246) };
        card.Controls.Add(MakeLabel(value, 12, 7, w - 20, 26, 16F, true, Teal));
        card.Controls.Add(MakeLabel(label, 12, 32, w - 20, 17, 7.5F, false, Color.FromArgb(125, 143, 136)));
        parent.Controls.Add(card);
    }

    private void BuildRulePanel(Panel main)
    {
        var panel = new Panel { Location = new Point(24, 532), Size = new Size(640, 266), BackColor = Color.White };
        main.Controls.Add(panel);
        _overviewControls.Add(panel);
        panel.Controls.Add(MakeLabel("关联规则摘录", 18, 15, 590, 24, 10.5F, true, Ink));

        var grid = MakeGrid(14, 44, 612, 204, 26);
        grid.Columns.Add(MakeColumn("前件", 47));
        grid.Columns.Add(MakeColumn("后件", 25));
        grid.Columns.Add(MakeColumn("置信度", 14));
        grid.Columns.Add(MakeColumn("提升度", 14));
        grid.Columns[2].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        grid.Columns[3].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        foreach (RuleRow row in _rules)
            grid.Rows.Add(row.Antecedent, row.Consequent, row.Confidence.ToString("0.00"), row.Lift.ToString("0.0"));
        grid.CellToolTipTextNeeded += (s, e) =>
        {
            if (e.RowIndex >= 0 && e.RowIndex < _rules.Count && e.ColumnIndex == 0)
                e.ToolTipText = _rules[e.RowIndex].Antecedent;
        };
        panel.Controls.Add(grid);
    }

    private void ShowView(int index)
    {
        if (index < 0 || index >= _navLabels.Count)
            return;
        _currentView = index;
        for (int i = 0; i < _navLabels.Count; i++)
        {
            Label nav = _navLabels[i];
            bool active = i == index;
            nav.BackColor = active ? SideActive : Side;
            nav.ForeColor = active ? Color.White : SideText;
            nav.Font = new Font("Microsoft YaHei", 9.4F, active ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point);
        }

        if (index == 0)
        {
            _viewHost.Visible = false;
            foreach (Control control in _overviewControls)
                control.Visible = true;
            _titleLabel.Text = "工控威胁情报关联分析看板";
            _subtitleLabel.Text = "时间外测试集 · " + _testPeriod + "年公告中的CVE · 按公开利用代码预测风险排序";
            return;
        }

        foreach (Control control in _overviewControls)
            control.Visible = false;
        _viewHost.Visible = true;
        ClearViewHost();
        _viewHost.SuspendLayout();
        switch (index)
        {
            case 1:
                _titleLabel.Text = "漏洞画像";
                _subtitleLabel.Text = "CWE、厂商、设备类型与严重性分布";
                BuildProfileView();
                break;
            case 2:
                _titleLabel.Text = "关联规则";
                _subtitleLabel.Text = "Apriori 工具关联规则（支持度、置信度、提升度）";
                BuildRulesView();
                break;
            case 3:
                _titleLabel.Text = "工具匹配";
                _subtitleLabel.Text = "规则推荐、覆盖率与命中情况";
                BuildToolsView();
                break;
            case 4:
                _titleLabel.Text = "模型评估";
                _subtitleLabel.Text = "交叉验证、时间外测试与 2026 年演示";
                BuildModelView();
                break;
            case 5:
                _titleLabel.Text = "数据源与快照";
                _subtitleLabel.Text = "公开数据源、样本口径与时间边界";
                BuildSourcesView();
                break;
        }
        _viewHost.ResumeLayout(false);
        _viewHost.AutoScrollPosition = new Point(0, 0);
    }

    private void ClearViewHost()
    {
        while (_viewHost.Controls.Count > 0)
        {
            Control control = _viewHost.Controls[0];
            _viewHost.Controls.RemoveAt(0);
            control.Dispose();
        }
    }

    private void BuildProfileView()
    {
        int cardWidth = 256;
        BuildStatCard(_viewHost, 0, 0, cardWidth, 86, _profile.Total.ToString("N0"), "CVE 总数", "2010—2026 年情报表", Teal);
        BuildStatCard(_viewHost, cardWidth + 12, 0, cardWidth, 86, _profile.Exploit.ToString("N0"), "公开利用代码", "Exploit-DB / Metasploit 精确证据", Color.FromArgb(180, 81, 74));
        BuildStatCard(_viewHost, (cardWidth + 12) * 2, 0, cardWidth, 86, _profile.Kev.ToString("N0"), "KEV 在野利用", "CISA 已知在野利用目录", Color.FromArgb(198, 138, 63));
        BuildStatCard(_viewHost, (cardWidth + 12) * 3, 0, cardWidth, 86, _counts.RansomwareCves.ToString("N0"), "勒索软件关联", "已知勒索软件利用", Color.FromArgb(111, 143, 163));

        BuildNameCountPanel(0, 100, 343, 280, "CWE Top 8", _profile.CweTop, 8);
        BuildNameCountPanel(355, 100, 343, 280, "厂商 Top 8", _profile.VendorTop, 8);
        BuildNameCountPanel(710, 100, 353, 280, "设备类型 Top 8", _profile.DeviceTop, 8);
        BuildNameCountPanel(0, 392, 343, 206, "严重性分布", _profile.Severity, 5);

        var note = new Panel { Location = new Point(355, 392), Size = new Size(708, 206), BackColor = Color.White };
        _viewHost.Controls.Add(note);
        note.Controls.Add(MakeLabel("画像口径", 18, 14, 660, 24, 10.5F, true, Ink));
        note.Controls.Add(MakeLabel(
            "漏洞画像基于 data/processed/cve_intelligence.csv 的 " + _profile.Total.ToString("N0") + " 条 CVE 记录。\n"
            + "CWE 统计使用主 CWE；厂商和设备类型来自公告标题与产品字段解析。\n"
            + "设备类型依赖标题关键词，存在较高比例的“其他”，因此仅用于辅助画像，不替代资产核对。\n"
            + "公开利用代码和 KEV 是预警阶段最重要的两类确定性证据。",
            18, 50, 660, 120, 9.2F, false, Color.FromArgb(85, 106, 99)));
    }

    private void BuildRulesView()
    {
        var panel = new Panel { Location = new Point(0, 0), Size = new Size(1063, 660), BackColor = Color.White };
        _viewHost.Controls.Add(panel);
        panel.Controls.Add(MakeLabel("全部关联规则（" + _allRules.Count + " 条）", 18, 15, 800, 24, 10.5F, true, Ink));
        panel.Controls.Add(MakeLabel("后件为工具类型；支持度按 360 个有公开工具标签的 CVE 事务计算。", 18, 40, 980, 20, 8.2F, false, Muted));

        var grid = MakeGrid(14, 68, 1035, 574, 28);
        grid.ScrollBars = ScrollBars.Vertical;
        grid.Columns.Add(MakeColumn("前件", 42));
        grid.Columns.Add(MakeColumn("后件", 22));
        grid.Columns.Add(MakeColumn("支持度", 11));
        grid.Columns.Add(MakeColumn("置信度", 12));
        grid.Columns.Add(MakeColumn("提升度", 13));
        grid.Columns[2].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        grid.Columns[3].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        grid.Columns[4].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        foreach (RuleRow row in _allRules)
            grid.Rows.Add(row.Antecedent, row.Consequent, FormatPercent(row.Support, "0.0"), row.Confidence.ToString("0.00"), row.Lift.ToString("0.0"));
        grid.CellToolTipTextNeeded += (s, e) =>
        {
            if (e.RowIndex >= 0 && e.RowIndex < _allRules.Count && e.ColumnIndex == 0)
                e.ToolTipText = _allRules[e.RowIndex].Antecedent;
        };
        panel.Controls.Add(grid);
    }

    private void BuildToolsView()
    {
        int cardWidth = 256;
        BuildStatCard(_viewHost, 0, 0, cardWidth, 86, FormatPercent(_coverage, "0.00"), "规则覆盖率", _recommended.ToString("N0") + " / " + _testCves.ToString("N0") + " 个测试 CVE", Teal);
        BuildStatCard(_viewHost, cardWidth + 12, 0, cardWidth, 86, FormatPercent(_hitRate, "0.0"), "工具推荐命中率", _hitCount + " / " + _hitDenominator + " 个有实证工具样本", Color.FromArgb(180, 81, 74));
        BuildStatCard(_viewHost, (cardWidth + 12) * 2, 0, cardWidth, 86, _recommended.ToString("N0"), "获得推荐的 CVE", "测试集共 " + _testCves.ToString("N0") + " 个 CVE", Color.FromArgb(198, 138, 63));
        BuildStatCard(_viewHost, (cardWidth + 12) * 3, 0, cardWidth, 86, _observedTools.ToString("N0"), "有实证工具的 CVE", "Exploit-DB / Metasploit 精确标签", Color.FromArgb(111, 143, 163));

        var panel = new Panel { Location = new Point(0, 100), Size = new Size(1063, 280), BackColor = Color.White };
        _viewHost.Controls.Add(panel);
        panel.Controls.Add(MakeLabel("工具匹配示例", 18, 15, 800, 24, 10.5F, true, Ink));
        var grid = MakeGrid(14, 46, 1035, 214, 34);
        grid.Columns.Add(MakeColumn("CVE", 16));
        grid.Columns.Add(MakeColumn("厂商", 18));
        grid.Columns.Add(MakeColumn("已有公开工具", 24));
        grid.Columns.Add(MakeColumn("规则推荐（置信度）", 42));
        grid.Columns[0].MinimumWidth = 126;
        grid.Columns[1].MinimumWidth = 120;
        foreach (ToolRow row in _tools)
            grid.Rows.Add(row.Cve, row.Vendor, row.ObservedTools, row.Recommended);
        panel.Controls.Add(grid);

        var note = new Panel { Location = new Point(0, 394), Size = new Size(1063, 150), BackColor = Color.White };
        _viewHost.Controls.Add(note);
        note.Controls.Add(MakeLabel("推荐口径", 18, 14, 1000, 24, 10.5F, true, Ink));
        note.Controls.Add(MakeLabel(
            "工具推荐来自 Apriori 规则前件与测试 CVE 的 CWE、设备类型、严重性、攻击向量匹配，输出按置信度排序。\n"
            + "命中率的分母只统计“已有实证公开工具”的测试 CVE；没有实证义务的样本不纳入分母。\n"
            + "规则覆盖率与命中率反映的是“可解释推荐”的可用程度，并不能替代完整的漏洞利用情报。",
            18, 48, 1000, 92, 9.2F, false, Color.FromArgb(85, 106, 99)));
    }

    private void BuildModelView()
    {
        int cardWidth = 256;
        BuildStatCard(_viewHost, 0, 0, cardWidth, 86, _modelEval.TestAuc.ToString("0.000"), "测试集 AUC", "2024—2025 时间外测试", Teal);
        BuildStatCard(_viewHost, cardWidth + 12, 0, cardWidth, 86, _modelEval.TestAp.ToString("0.000"), "平均精度（AP）", "随机森林", Color.FromArgb(39, 100, 93));
        BuildStatCard(_viewHost, (cardWidth + 12) * 2, 0, cardWidth, 86, _modelEval.TestBrier.ToString("0.000"), "Brier 分数", "概率校准误差", Color.FromArgb(111, 143, 163));
        BuildStatCard(_viewHost, (cardWidth + 12) * 3, 0, cardWidth, 86, FormatPercent(_modelEval.TestTop5, "0.0"), "Top 5% 召回率", "高风险队列命中率", Color.FromArgb(198, 138, 63));

        var cv = new Panel { Location = new Point(0, 100), Size = new Size(1063, 190), BackColor = Color.White };
        _viewHost.Controls.Add(cv);
        cv.Controls.Add(MakeLabel("5 折交叉验证（2010—2023，训练集 " + _modelEval.TrainRows.ToString("N0") + " 条 / 正例 " + _modelEval.TrainPositives + "）", 18, 15, 1000, 24, 10.5F, true, Ink));
        var grid = MakeGrid(14, 48, 1035, 128, 30);
        grid.Columns.Add(MakeColumn("模型", 24));
        grid.Columns.Add(MakeColumn("AUC", 11));
        grid.Columns.Add(MakeColumn("AP", 11));
        grid.Columns.Add(MakeColumn("Brier", 12));
        grid.Columns.Add(MakeColumn("Recall", 14));
        grid.Columns.Add(MakeColumn("Top 5%", 14));
        grid.Columns.Add(MakeColumn("Top 10%", 14));
        foreach (CvModelRow row in _modelEval.Cv)
            grid.Rows.Add(ModelName(row.Model), row.RocAuc.ToString("0.000"), row.AveragePrecision.ToString("0.000"), row.Brier.ToString("0.000"), row.Recall.ToString("0.000"), row.Top5Recall.ToString("0.000"), row.Top10Recall.ToString("0.000"));
        cv.Controls.Add(grid);

        BuildModelSummaryPanel(0, 302, 518, 180, "时间外测试（2024—2025）", new[]
        {
            "样本：" + _modelEval.TestRows.ToString("N0") + " 个 CVE，正例 " + _modelEval.TestPositives + " 个",
            "AUC：" + _modelEval.TestAuc.ToString("0.000") + "    AP：" + _modelEval.TestAp.ToString("0.000") + "    Brier：" + _modelEval.TestBrier.ToString("0.000"),
            "Top 1% 召回率：" + FormatPercent(_modelEval.TestTop1, "0.0"),
            "Top 5% 召回率：" + FormatPercent(_modelEval.TestTop5, "0.0"),
        });
        BuildModelSummaryPanel(531, 302, 532, 180, "2026 年演示（不作为正式测试）", new[]
        {
            "样本：" + _modelEval.DemoRows.ToString("N0") + " 个 CVE，正例 " + _modelEval.DemoPositives + " 个",
            "AUC：" + _modelEval.DemoAuc.ToString("0.000") + "    AP：" + _modelEval.DemoAp.ToString("0.000"),
            "2026 年标签仍在成熟，且存在时间漂移；仅用于案例演示和风险提示。",
        });
    }

    private void BuildModelSummaryPanel(int x, int y, int w, int h, string title, string[] lines)
    {
        var panel = new Panel { Location = new Point(x, y), Size = new Size(w, h), BackColor = Color.White };
        _viewHost.Controls.Add(panel);
        panel.Controls.Add(MakeLabel(title, 18, 14, w - 36, 24, 10.5F, true, Ink));
        int lineY = 48;
        foreach (string line in lines)
        {
            panel.Controls.Add(MakeLabel(line, 18, lineY, w - 36, 24, 8.8F, false, Color.FromArgb(85, 106, 99)));
            lineY += 26;
        }
    }

    private void BuildSourcesView()
    {
        int gap = 10;
        int cardWidth = (1063 - gap * 6) / 7;
        BuildStatCard(_viewHost, 0, 0, cardWidth, 86, _counts.Advisories.ToString("N0"), "公告", "CISA ICS", Teal);
        BuildStatCard(_viewHost, (cardWidth + gap), 0, cardWidth, 86, _counts.CsafDocuments.ToString("N0"), "CSAF", "结构化文档", Color.FromArgb(39, 100, 93));
        BuildStatCard(_viewHost, (cardWidth + gap) * 2, 0, cardWidth, 86, _counts.Cves.ToString("N0"), "CVE", "画像记录", Color.FromArgb(180, 81, 74));
        BuildStatCard(_viewHost, (cardWidth + gap) * 3, 0, cardWidth, 86, _counts.ExploitCves.ToString("N0"), "公开利用", "Exploit-DB / MSF", Color.FromArgb(198, 138, 63));
        BuildStatCard(_viewHost, (cardWidth + gap) * 4, 0, cardWidth, 86, _counts.KevCves.ToString("N0"), "KEV", "在野利用", Color.FromArgb(198, 138, 63));
        BuildStatCard(_viewHost, (cardWidth + gap) * 5, 0, cardWidth, 86, _counts.RansomwareCves.ToString("N0"), "勒索软件", "关联 CVE", Color.FromArgb(111, 143, 163));
        BuildStatCard(_viewHost, (cardWidth + gap) * 6, 0, cardWidth, 86, _counts.AttackEvents.ToString("N0"), "ATT&CK", "攻击事件/战役", Color.FromArgb(111, 143, 163));

        var panel = new Panel { Location = new Point(0, 100), Size = new Size(1063, 360), BackColor = Color.White };
        _viewHost.Controls.Add(panel);
        panel.Controls.Add(MakeLabel("数据源说明", 18, 15, 900, 24, 10.5F, true, Ink));
        var grid = MakeGrid(14, 46, 1035, 292, 42);
        grid.Columns.Add(MakeColumn("数据源", 24));
        grid.Columns.Add(MakeColumn("说明", 76));
        grid.Columns[1].DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        foreach (SourceInfo source in _sources)
            grid.Rows.Add(source.Name, source.Detail);
        panel.Controls.Add(grid);

        var note = new Panel { Location = new Point(0, 474), Size = new Size(1063, 110), BackColor = Color.White };
        _viewHost.Controls.Add(note);
        note.Controls.Add(MakeLabel("快照与边界", 18, 14, 900, 24, 10.5F, true, Ink));
        note.Controls.Add(MakeLabel(
            "数据快照：2026-12-15。训练集 2010—2023，测试集 2024—2025；2026 年数据仅用于演示。\n"
            + "CVE 去重以 CVE 编号为键；工具标签的来源分为 Exploit-DB、Metasploit 的精确匹配证据和基于 CWE/设备的候选映射。\n"
            + "所有数据均来自公开来源，不包含任何未授权的目标扫描或攻击行为。",
            18, 46, 1000, 60, 8.8F, false, Color.FromArgb(85, 106, 99)));
    }

    private void BuildStatCard(Panel parent, int x, int y, int w, int h, string value, string label, string sub, Color accent)
    {
        var card = new Panel { Location = new Point(x, y), Size = new Size(w, h), BackColor = Color.White };
        parent.Controls.Add(card);
        card.Controls.Add(new Panel { Location = new Point(0, 0), Size = new Size(w, 3), BackColor = accent });
        card.Controls.Add(MakeLabel(label, 12, 10, w - 24, 18, 8.0F, false, Muted));
        card.Controls.Add(MakeLabel(value, 12, 27, w - 24, 32, 18F, true, Color.FromArgb(31, 53, 48)));
        card.Controls.Add(MakeLabel(sub, 12, 61, w - 24, 18, 7.2F, false, Color.FromArgb(140, 156, 150)));
    }

    private void BuildNameCountPanel(int x, int y, int w, int h, string title, List<NameCount> items, int rows)
    {
        var panel = new Panel { Location = new Point(x, y), Size = new Size(w, h), BackColor = Color.White };
        _viewHost.Controls.Add(panel);
        panel.Controls.Add(MakeLabel(title, 16, 14, w - 32, 24, 10.5F, true, Ink));
        var grid = MakeGrid(12, 42, w - 24, h - 54, 24);
        grid.Columns.Add(MakeColumn("名称", 70));
        grid.Columns.Add(MakeColumn("数量", 30));
        grid.Columns[1].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        foreach (NameCount item in items)
        {
            if (grid.Rows.Count >= rows)
                break;
            grid.Rows.Add(item.Name, item.Count.ToString("N0"));
        }
        panel.Controls.Add(grid);
    }

    private static string ModelName(string model)
    {
        if (model == "logistic") return "逻辑回归";
        if (model == "tree") return "CART";
        if (model == "forest") return "随机森林";
        return model;
    }

    private void BuildToolPanel(Panel main)
    {
        var panel = new Panel { Location = new Point(680, 532), Size = new Size(407, 266), BackColor = Color.White };
        main.Controls.Add(panel);
        _overviewControls.Add(panel);
        panel.Controls.Add(MakeLabel("工具匹配示例", 18, 15, 350, 24, 10.5F, true, Ink));

        var grid = MakeGrid(14, 44, 379, 204, 34);
        grid.Columns.Add(MakeColumn("CVE", 23));
        grid.Columns.Add(MakeColumn("已有公开工具", 29));
        grid.Columns.Add(MakeColumn("规则推荐（置信度）", 48));
        grid.Columns[0].MinimumWidth = 120;
        grid.Columns[1].MinimumWidth = 84;
        grid.Columns[2].MinimumWidth = 136;
        foreach (ToolRow row in _tools)
            grid.Rows.Add(row.Cve, row.ObservedTools, row.Recommended);
        grid.CellToolTipTextNeeded += (s, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _tools.Count)
                return;
            if (e.ColumnIndex == 2)
                e.ToolTipText = _tools[e.RowIndex].Recommended;
            else if (e.ColumnIndex == 1)
                e.ToolTipText = _tools[e.RowIndex].Vendor + " · " + _tools[e.RowIndex].ObservedTools;
        };
        panel.Controls.Add(grid);
    }

    private static DataGridView MakeGrid(int x, int y, int w, int h, int rowHeight)
    {
        var grid = new DataGridView
        {
            Location = new Point(x, y),
            Size = new Size(w, h),
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            AllowUserToResizeColumns = false,
            RowHeadersVisible = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None,
            BackgroundColor = Color.White,
            BorderStyle = BorderStyle.None,
            CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal,
            ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None,
            GridColor = GridLine,
            EnableHeadersVisualStyles = false,
            ColumnHeadersHeight = 30,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing,
            ScrollBars = ScrollBars.None,
            TabStop = false,
            ShowCellErrors = false,
            ShowRowErrors = false
        };
        grid.RowTemplate.Height = rowHeight;
        grid.DefaultCellStyle.Font = new Font("Microsoft YaHei", 8.4F, FontStyle.Regular, GraphicsUnit.Point);
        grid.DefaultCellStyle.ForeColor = Color.FromArgb(42, 59, 55);
        grid.DefaultCellStyle.BackColor = Color.White;
        grid.DefaultCellStyle.SelectionBackColor = Color.FromArgb(237, 243, 240);
        grid.DefaultCellStyle.SelectionForeColor = Ink;
        grid.DefaultCellStyle.Padding = new Padding(5, 0, 4, 0);

        var header = new DataGridViewCellStyle
        {
            Font = new Font("Microsoft YaHei", 8.2F, FontStyle.Bold, GraphicsUnit.Point),
            ForeColor = Color.FromArgb(109, 125, 120),
            BackColor = HeaderFill,
            SelectionBackColor = HeaderFill,
            SelectionForeColor = Color.FromArgb(109, 125, 120),
            Alignment = DataGridViewContentAlignment.MiddleLeft,
            Padding = new Padding(5, 0, 4, 0)
        };
        grid.ColumnHeadersDefaultCellStyle = header;
        return grid;
    }

    private static DataGridViewTextBoxColumn MakeColumn(string header, int fillWeight)
    {
        return new DataGridViewTextBoxColumn
        {
            HeaderText = header,
            FillWeight = fillWeight,
            SortMode = DataGridViewColumnSortMode.NotSortable
        };
    }

    private static Label MakeLabel(string text, int x, int y, int w, int h, float size, bool bold, Color color)
    {
        return MakeLabel(text, x, y, w, h, size, bold, color, ContentAlignment.MiddleLeft);
    }

    private static Label MakeLabel(string text, int x, int y, int w, int h, float size, bool bold, Color color, ContentAlignment align)
    {
        return new Label
        {
            Text = text,
            Location = new Point(x, y),
            Size = new Size(w, h),
            Font = new Font("Microsoft YaHei", size, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point),
            ForeColor = color,
            BackColor = Color.Transparent,
            TextAlign = align,
            AutoSize = false,
            UseMnemonic = false
        };
    }

    private static string FormatPercent(double value, string format)
    {
        return (value * 100.0).ToString(format) + "%";
    }

    private static Color ParseColor(string value)
    {
        try
        {
            return ColorTranslator.FromHtml(value);
        }
        catch
        {
            return Color.FromArgb(111, 143, 163);
        }
    }

    private static Color LevelColor(string level)
    {
        if (level.StartsWith("红色")) return Color.FromArgb(180, 81, 74);
        if (level.StartsWith("橙色")) return Color.FromArgb(198, 138, 63);
        if (level.StartsWith("黄色")) return Color.FromArgb(180, 148, 50);
        return Color.FromArgb(94, 126, 148);
    }

    private static Dictionary<string, object> Dict(object value)
    {
        return value as Dictionary<string, object> ?? new Dictionary<string, object>();
    }

    private static IEnumerable Arr(Dictionary<string, object> d, string key)
    {
        object value;
        if (d != null && d.TryGetValue(key, out value) && value is IEnumerable && !(value is string))
            return (IEnumerable)value;
        return new object[0];
    }

    private static string Str(Dictionary<string, object> d, string key)
    {
        object value;
        if (d != null && d.TryGetValue(key, out value) && value != null)
            return Convert.ToString(value);
        return "";
    }

    private static double Num(Dictionary<string, object> d, string key)
    {
        object value;
        if (d != null && d.TryGetValue(key, out value) && value != null)
        {
            try { return Convert.ToDouble(value); }
            catch { return 0.0; }
        }
        return 0.0;
    }
}
