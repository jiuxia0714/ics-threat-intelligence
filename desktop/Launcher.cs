using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyTitle("工控威胁情报关联分析系统")]
[assembly: AssemblyDescription("工控威胁情报关联分析系统的桌面启动器")]
[assembly: AssemblyProduct("工控威胁情报关联分析系统")]
[assembly: AssemblyCompany("项目组")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace ICSThreatIntelLauncher
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--check")
            {
                try
                {
                    string root = ProjectRoot.Locate(null);
                    string pyExe;
                    string pyArgs;
                    bool python = ProjectRoot.FindPython(root, out pyExe, out pyArgs);
                    string report = "root=" + (root ?? "NOT_FOUND") + Environment.NewLine
                        + "python=" + (python ? (pyExe + " " + pyArgs) : "NOT_FOUND") + Environment.NewLine;
                    File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "launcher_check.txt"), report, Encoding.UTF8);
                    Console.WriteLine(report);
                    Environment.Exit(root != null && python ? 0 : 2);
                }
                catch (Exception ex)
                {
                    File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "launcher_check_error.txt"), ex.ToString(), Encoding.UTF8);
                    Console.WriteLine(ex.ToString());
                    Environment.Exit(3);
                }
            }

            if (args.Length > 0 && args[0] == "--screenshot")
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                string target = args.Length > 1 ? args[1] : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "launcher_preview.png");
                using (var form = new LauncherForm(null, false))
                {
                    form.StartPosition = FormStartPosition.Manual;
                    form.Location = new Point(60, 60);
                    var timer = new System.Windows.Forms.Timer { Interval = 1400 };
                    timer.Tick += (s, e) =>
                    {
                        timer.Stop();
                        try
                        {
                            form.Refresh();
                            using (var bmp = new Bitmap(form.Width, form.Height))
                            {
                                form.DrawToBitmap(bmp, new Rectangle(0, 0, form.Width, form.Height));
                                bmp.Save(target, System.Drawing.Imaging.ImageFormat.Png);
                            }
                        }
                        catch (Exception ex)
                        {
                            File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "launcher_screenshot_error.txt"), ex.ToString(), Encoding.UTF8);
                        }
                        form.Close();
                    };
                    form.Shown += (s, e) => timer.Start();
                    Application.Run(form);
                }
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string forced = null;
            bool noBrowser = args.Any(a => a == "--no-browser");
            bool skipDeps = args.Any(a => a == "--skip-deps");
            foreach (string a in args)
            {
                if (!a.StartsWith("--") && Directory.Exists(a))
                {
                    forced = a;
                    break;
                }
            }

            string projectRoot = ProjectRoot.Locate(forced);
            if (projectRoot == null)
            {
                using (var dialog = new FolderBrowserDialog())
                {
                    dialog.Description = "请选择解压后的 ics_threat_intelligence 文件夹";
                    dialog.SelectedPath = AppDomain.CurrentDomain.BaseDirectory;
                    if (dialog.ShowDialog() == DialogResult.OK)
                        projectRoot = ProjectRoot.Locate(dialog.SelectedPath);
                }
            }
            if (projectRoot == null)
            {
                MessageBox.Show(
                    "未找到项目目录。请先完整解压源码包，或将本程序放入 ics_threat_intelligence 文件夹后运行。",
                    "未找到项目",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return;
            }

            if (!skipDeps && !DependencyBootstrap.Ensure(projectRoot))
                return;

            Application.Run(new LauncherForm(projectRoot, !noBrowser));
        }
    }

    internal static class ProjectRoot
    {
        public static string Locate(string forced)
        {
            if (!string.IsNullOrWhiteSpace(forced) && IsProjectRoot(forced))
                return Path.GetFullPath(forced);

            string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');
            string parent = Path.GetDirectoryName(baseDir);
            var candidates = new List<string>
            {
                baseDir,
                Path.Combine(baseDir, "ics_threat_intelligence"),
                parent,
                parent == null ? null : Path.Combine(parent, "ics_threat_intelligence"),
                parent == null ? null : Path.GetDirectoryName(parent)
            };
            foreach (string c in candidates)
            {
                if (!string.IsNullOrWhiteSpace(c) && IsProjectRoot(c))
                    return Path.GetFullPath(c);
            }
            return null;
        }

        public static bool IsProjectRoot(string path)
        {
            try
            {
                return File.Exists(Path.Combine(path, "scripts", "run_pipeline.py"))
                    && File.Exists(Path.Combine(path, "data", "processed", "cve_intelligence.csv"));
            }
            catch
            {
                return false;
            }
        }

        public static bool FindPython(string root, out string exe, out string argsPrefix)
        {
            exe = null;
            argsPrefix = "";
            if (string.IsNullOrWhiteSpace(root))
                return false;

            string venv = Path.Combine(root, ".venv", "Scripts", "python.exe");
            if (File.Exists(venv) && TestPython(venv, ""))
            {
                exe = venv;
                argsPrefix = "";
                return true;
            }

            string[] commands = { "python.exe", "python", "python3.exe", "python3" };
            foreach (string cmd in commands)
            {
                if (TestPython(cmd, ""))
                {
                    exe = cmd;
                    argsPrefix = "";
                    return true;
                }
            }

            foreach (string version in new[] { "-3.12", "-3.11", "-3.10", "-3" })
            {
                if (TestPython("py.exe", version) || TestPython("py", version))
                {
                    exe = "py";
                    argsPrefix = version + " ";
                    return true;
                }
            }

            foreach (string p in CommonPythonPaths())
            {
                if (File.Exists(p) && TestPython(p, ""))
                {
                    exe = p;
                    argsPrefix = "";
                    return true;
                }
            }
            return false;
        }

        private static IEnumerable<string> CommonPythonPaths()
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string programFiles86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string[] localVersions = { "Python313", "Python312", "Python311", "Python310" };
            foreach (string version in localVersions)
                yield return Path.Combine(local, "Programs", "Python", version, "python.exe");
            foreach (string version in localVersions)
            {
                yield return Path.Combine(programFiles, "Python" + version.Substring("Python".Length), "python.exe");
                yield return Path.Combine(programFiles86, "Python" + version.Substring("Python".Length), "python.exe");
            }
            yield return @"C:\Python313\python.exe";
            yield return @"C:\Python312\python.exe";
            yield return @"C:\Python311\python.exe";
            yield return @"C:\Python310\python.exe";
        }

        private static bool TestPython(string exe, string argsPrefix)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = (argsPrefix + " -c \"import sys; print(sys.version_info[0], sys.version_info[1])\"").Trim(),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var p = Process.Start(psi))
                {
                    if (p == null) return false;
                    if (!p.WaitForExit(3500))
                    {
                        try { p.Kill(); } catch { }
                        return false;
                    }
                    if (p.ExitCode != 0)
                        return false;
                    string output = p.StandardOutput.ReadToEnd().Trim();
                    string[] parts = output.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    int major;
                    int minor;
                    if (parts.Length >= 2 && int.TryParse(parts[0], out major) && int.TryParse(parts[1], out minor))
                        return major > 3 || (major == 3 && minor >= 12);
                    return false;
                }
            }
            catch
            {
                return false;
            }
        }
    }

    public sealed class LauncherForm : Form
    {
        private static readonly Color Ink = Color.FromArgb(31, 43, 40);
        private static readonly Color Muted = Color.FromArgb(95, 112, 106);
        private static readonly Color Teal = Color.FromArgb(47, 107, 102);
        private static readonly Color TealDark = Color.FromArgb(38, 86, 80);
        private static readonly Color TealLight = Color.FromArgb(232, 241, 239);
        private static readonly Color Ochre = Color.FromArgb(196, 147, 63);
        private static readonly Color OchreDark = Color.FromArgb(170, 124, 48);
        private static readonly Color PanelDark = Color.FromArgb(30, 51, 47);
        private static readonly Color Paper = Color.FromArgb(247, 249, 248);
        private static readonly Color Grid = Color.FromArgb(223, 230, 227);

        private readonly string _forcedRoot;
        private readonly bool _autoOpenDashboard;
        private string _root;
        private string _dashboardPath;
        private DashboardForm _dashboardForm;
        private Label _sideCveLabel;
        private Label _sideExploitLabel;
        private Label _sideRuleLabel;
        private string _pythonExe;
        private string _pythonArgs;
        private bool _isRunning;
        private Process _pipeline;
        private System.Windows.Forms.Timer _autoTimer;

        private Label _statusLabel;
        private Label _projectLabel;
        private Label _pythonLabel;
        private TextBox _logBox;
        private ProgressBar _progress;
        private Button _openButton;
        private Button _runButton;
        private Button _dataButton;
        private Button _sourceButton;
        private Button _changeButton;
        private Button _exitButton;

        public LauncherForm(string forcedRoot, bool autoOpenDashboard)
        {
            _forcedRoot = forcedRoot;
            _autoOpenDashboard = autoOpenDashboard;
            InitializeWindow();
            BuildLayout();
            Load += LauncherForm_Load;
            Shown += LauncherForm_Shown;
            FormClosing += LauncherForm_FormClosing;
        }

        private void InitializeWindow()
        {
            Text = "工控威胁情报关联分析系统";
            ClientSize = new Size(1040, 660);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            MinimizeBox = true;
            BackColor = Color.White;
            Font = new Font("Microsoft YaHei", 9F, FontStyle.Regular, GraphicsUnit.Point);
            AutoScaleMode = AutoScaleMode.None;
            KeyPreview = true;
            try
            {
                Icon appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (appIcon != null)
                    Icon = appIcon;
            }
            catch { }
        }

        private void BuildLayout()
        {
            var left = new Panel
            {
                Location = new Point(0, 0),
                Size = new Size(320, 660),
                BackColor = PanelDark
            };
            Controls.Add(left);

            try
            {
                Icon appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (appIcon != null)
                {
                    var logo = new PictureBox
                    {
                        Location = new Point(36, 38),
                        Size = new Size(92, 92),
                        SizeMode = PictureBoxSizeMode.Zoom,
                        Image = new Bitmap(appIcon.ToBitmap(), new Size(92, 92)),
                        BackColor = Color.Transparent
                    };
                    left.Controls.Add(logo);
                }
            }
            catch { }

            left.Controls.Add(MakeLabel("工控威胁情报", 36, 150, 275, 38, 20F, true, Color.White));
            left.Controls.Add(MakeLabel("关联分析系统", 36, 192, 275, 38, 20F, true, Color.White));
            left.Controls.Add(MakeLabel("THREAT INTELLIGENCE WORKBENCH", 38, 240, 290, 22, 7.5F, false, Color.FromArgb(159, 183, 173)));

            var goldLine = new Panel
            {
                Location = new Point(38, 282),
                Size = new Size(205, 3),
                BackColor = Ochre
            };
            left.Controls.Add(goldLine);

            _sideCveLabel = MakeLabel("CVE 画像", 38, 316, 270, 28, 12F, true, Color.FromArgb(226, 238, 233));
            _sideExploitLabel = MakeLabel("有公开利用代码", 38, 354, 270, 28, 11F, false, Color.FromArgb(200, 220, 211));
            _sideRuleLabel = MakeLabel("条工具关联规则", 38, 390, 270, 28, 11F, false, Color.FromArgb(200, 220, 211));
            left.Controls.Add(_sideCveLabel);
            left.Controls.Add(_sideExploitLabel);
            left.Controls.Add(_sideRuleLabel);

            left.Controls.Add(MakeLabel("数据快照", 38, 596, 160, 18, 8.5F, false, Color.FromArgb(139, 166, 156)));
            left.Controls.Add(MakeLabel("2026-12-15", 38, 616, 160, 20, 9.5F, true, Color.FromArgb(174, 199, 188)));

            Controls.Add(MakeLabel("系统控制台", 366, 38, 400, 50, 25F, true, Ink));
            Controls.Add(MakeLabel("双击启动后自动打开预警看板，重新计算由独立按钮触发。", 368, 90, 610, 24, 9.5F, false, Muted));

            _projectLabel = MakeLabel("项目目录：正在查找…", 368, 114, 630, 20, 8.5F, false, Muted);
            _projectLabel.AutoEllipsis = true;
            Controls.Add(_projectLabel);

            var statusPanel = new Panel
            {
                Location = new Point(366, 140),
                Size = new Size(636, 82),
                BackColor = TealLight
            };
            Controls.Add(statusPanel);
            _statusLabel = MakeLabel("正在初始化…", 18, 18, 590, 46, 11.5F, true, TealDark);
            _statusLabel.AutoEllipsis = true;
            statusPanel.Controls.Add(_statusLabel);

            _openButton = MakeButton("打开预警看板", 366, 228, 310, 52, Teal, Color.White, 11.5F, true);
            _openButton.Click += (s, e) => OpenDashboard(true);
            _openButton.MouseEnter += (s, e) => _openButton.BackColor = TealDark;
            _openButton.MouseLeave += (s, e) => _openButton.BackColor = Teal;
            Controls.Add(_openButton);
            AcceptButton = _openButton;

            _runButton = MakeButton("重新运行分析", 682, 228, 320, 52, Ochre, Color.White, 11.5F, true);
            _runButton.Click += (s, e) => RunAnalysis();
            _runButton.MouseEnter += (s, e) => _runButton.BackColor = OchreDark;
            _runButton.MouseLeave += (s, e) => _runButton.BackColor = Ochre;
            Controls.Add(_runButton);

            _dataButton = MakeSmallButton("打开数据目录", 366, 298, 145);
            _dataButton.Click += (s, e) => OpenDataFolder();
            Controls.Add(_dataButton);

            _sourceButton = MakeSmallButton("打开项目目录", 526, 298, 145);
            _sourceButton.Click += (s, e) => OpenSourceFolder();
            Controls.Add(_sourceButton);

            _changeButton = MakeSmallButton("更换项目目录", 686, 298, 145);
            _changeButton.Click += (s, e) => ChangeProject();
            Controls.Add(_changeButton);

            _exitButton = MakeSmallButton("退出", 846, 298, 100);
            _exitButton.Click += (s, e) => Close();
            Controls.Add(_exitButton);

            _progress = new ProgressBar
            {
                Location = new Point(366, 350),
                Size = new Size(636, 6),
                Style = ProgressBarStyle.Marquee,
                MarqueeAnimationSpeed = 30,
                Visible = false
            };
            Controls.Add(_progress);

            Controls.Add(MakeLabel("运行日志", 366, 366, 200, 20, 9.5F, true, Ink));
            _pythonLabel = MakeLabel("", 682, 366, 320, 20, 8.5F, false, Muted);
            _pythonLabel.TextAlign = ContentAlignment.MiddleRight;
            Controls.Add(_pythonLabel);

            _logBox = new TextBox
            {
                Location = new Point(366, 388),
                Size = new Size(636, 178),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = Paper,
                ForeColor = Ink,
                Font = new Font("Consolas", 8.5F, FontStyle.Regular, GraphicsUnit.Point)
            };
            Controls.Add(_logBox);

            Controls.Add(MakeLabel("公开数据 · 防御性研究 · 数据快照 2026-12-15 · 模型分数仅作排序参考", 366, 584, 636, 20, 8.5F, false, Muted));
        }

        private static Label MakeLabel(string text, int x, int y, int w, int h, float size, bool bold, Color color)
        {
            return new Label
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(w, h),
                Font = new Font("Microsoft YaHei", size, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point),
                ForeColor = color,
                BackColor = Color.Transparent,
                AutoSize = false,
                TextAlign = ContentAlignment.MiddleLeft
            };
        }

        private static Button MakeButton(string text, int x, int y, int w, int h, Color back, Color fore, float size, bool bold)
        {
            var b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(w, h),
                BackColor = back,
                ForeColor = fore,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Microsoft YaHei", size, bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Point),
                Cursor = Cursors.Hand,
                TabStop = true
            };
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseDownBackColor = back;
            b.FlatAppearance.MouseOverBackColor = back;
            return b;
        }

        private static Button MakeSmallButton(string text, int x, int y, int w)
        {
            var b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(w, 36),
                BackColor = Color.White,
                ForeColor = Ink,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Microsoft YaHei", 9F, FontStyle.Regular, GraphicsUnit.Point),
                Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.BorderColor = Grid;
            b.FlatAppearance.MouseOverBackColor = TealLight;
            b.FlatAppearance.MouseDownBackColor = TealLight;
            return b;
        }

        private void LauncherForm_Load(object sender, EventArgs e)
        {
            string root = ProjectRoot.Locate(_forcedRoot);
            if (root == null)
            {
                SetStatus("未找到项目目录，请选择解压后的 ics_threat_intelligence 文件夹。", Color.FromArgb(160, 70, 60));
                using (var dlg = new FolderBrowserDialog())
                {
                    dlg.Description = "请选择解压后的 ics_threat_intelligence 文件夹";
                    dlg.SelectedPath = AppDomain.CurrentDomain.BaseDirectory;
                    if (dlg.ShowDialog(this) == DialogResult.OK)
                        root = ProjectRoot.Locate(dlg.SelectedPath);
                }
            }
            if (!ApplyProject(root))
            {
                SetButtonsEnabled(false);
                _statusLabel.Text = "未找到项目。请解压源码包，或将本程序放入源码包根目录后重试。";
                SetStatus("未找到项目目录。", Color.FromArgb(160, 70, 60));
                AppendLog("未找到 scripts/run_pipeline.py 与 data/processed/cve_intelligence.csv。");
            }
        }

        private void LauncherForm_Shown(object sender, EventArgs e)
        {
            if (!_autoOpenDashboard || _root == null || !File.Exists(_dashboardPath))
                return;
            _autoTimer = new System.Windows.Forms.Timer();
            _autoTimer.Interval = 1000;
            _autoTimer.Tick += (s, args) =>
            {
                _autoTimer.Stop();
                if (!_isRunning)
                    OpenDashboard(false);
            };
            _autoTimer.Start();
        }

        private bool ApplyProject(string root)
        {
            if (root == null || !ProjectRoot.IsProjectRoot(root))
                return false;
            CloseDashboard();
            _root = Path.GetFullPath(root);
            _dashboardPath = Path.Combine(_root, "output", "dashboard_data.json");
            _projectLabel.Text = "项目目录：" + _root;
            _pythonLabel.Text = "";
            UpdateSidebarStats(_root);
            _logBox.Text = "系统就绪。" + Environment.NewLine
                + "已内置处理后的数据，可直接打开看板；如需重新计算，请点击“重新运行分析”。" + Environment.NewLine;
            SetStatus("已定位项目，准备打开预警看板…", Teal);
            _openButton.Enabled = true;
            _runButton.Enabled = true;
            _dataButton.Enabled = true;
            _sourceButton.Enabled = true;
            _changeButton.Enabled = true;
            _exitButton.Enabled = true;
            return true;
        }

        private void UpdateSidebarStats(string root)
        {
            try
            {
                string path = Path.Combine(root, "data", "processed", "analysis_summary.json");
                if (!File.Exists(path)) return;
                var serializer = new JavaScriptSerializer();
                var summary = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(path, Encoding.UTF8));
                if (summary == null) return;
                int rows = Convert.ToInt32(summary["rows"]);
                var rules = summary.ContainsKey("rules_all") ? summary["rules_all"] as Dictionary<string, object> : null;
                int transactions = rules != null && rules.ContainsKey("transactions") ? Convert.ToInt32(rules["transactions"]) : 0;
                int ruleCount = rules != null && rules.ContainsKey("rules") ? Convert.ToInt32(rules["rules"]) : 0;
                _sideCveLabel.Text = rows.ToString("N0") + "  CVE 画像";
                _sideExploitLabel.Text = transactions.ToString("N0") + "  有公开利用代码";
                _sideRuleLabel.Text = ruleCount.ToString("N0") + "  条工具关联规则";
            }
            catch
            {
                // Keep the neutral labels if the processed summary is unavailable.
            }
        }

        private void SetStatus(string text, Color color)
        {
            _statusLabel.Text = text;
            _statusLabel.ForeColor = color;
        }

        private void SetButtonsEnabled(bool enabled)
        {
            _openButton.Enabled = enabled && File.Exists(_dashboardPath);
            _runButton.Enabled = enabled;
            _dataButton.Enabled = enabled && _root != null;
            _sourceButton.Enabled = enabled && _root != null;
            _changeButton.Enabled = enabled;
            _exitButton.Enabled = true;
        }

        private void AppendLog(string text)
        {
            if (IsDisposed || !IsHandleCreated) return;
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<string>(AppendLog), text); } catch { }
                return;
            }
            _logBox.AppendText((text ?? "") + Environment.NewLine);
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
        }

        private void OpenDashboard(bool userInitiated)
        {
            if (_root == null || _dashboardPath == null || !File.Exists(_dashboardPath))
            {
                if (userInitiated)
                    MessageBox.Show(this, "尚未找到 output/dashboard_data.json。请先点击“重新运行分析”。", "未找到看板", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (_dashboardForm != null && !_dashboardForm.IsDisposed)
            {
                _dashboardForm.Activate();
                _dashboardForm.BringToFront();
                return;
            }
            try
            {
                string dataPath = Path.Combine(_root, "output", "dashboard_data.json");
                var form = new DashboardForm(dataPath);
                form.FormClosed += (s, e) =>
                {
                    _dashboardForm = null;
                    SetStatus("已返回系统控制台。", Teal);
                };
                _dashboardForm = form;
                form.Show(this);
                form.BringToFront();
                SetStatus("预警看板已在程序内打开。关闭看板后可返回控制台。", Teal);
                AppendLog("已打开内嵌看板：" + dataPath);
            }
            catch (Exception ex)
            {
                if (userInitiated)
                    MessageBox.Show(this, "打开内嵌看板失败：" + ex.Message, "打开失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                AppendLog("打开内嵌看板失败：" + ex.Message);
            }
        }

        private void CloseDashboard()
        {
            if (_dashboardForm != null && !_dashboardForm.IsDisposed)
            {
                try { _dashboardForm.Close(); } catch { }
            }
            _dashboardForm = null;
        }

        private void OpenDataFolder()
        {
            if (_root == null) return;
            string dir = Path.Combine(_root, "data", "processed");
            try
            {
                if (!Directory.Exists(dir))
                    Directory.CreateDirectory(dir);
                Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = "\"" + dir + "\"", UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "打开数据目录失败：" + ex.Message, "打开失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OpenSourceFolder()
        {
            if (_root == null) return;
            try
            {
                Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = "\"" + _root + "\"", UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "打开目录失败：" + ex.Message, "打开失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void ChangeProject()
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "请选择解压后的 ics_threat_intelligence 文件夹";
                dlg.SelectedPath = _root ?? AppDomain.CurrentDomain.BaseDirectory;
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    string candidate = ProjectRoot.Locate(dlg.SelectedPath);
                    if (candidate != null && ApplyProject(candidate))
                    {
                        SetStatus("项目目录已切换，准备打开看板。", Teal);
                        _autoTimer = new System.Windows.Forms.Timer();
                        _autoTimer.Interval = 600;
                        _autoTimer.Tick += (s, args) =>
                        {
                            _autoTimer.Stop();
                            OpenDashboard(false);
                        };
                        _autoTimer.Start();
                    }
                    else
                    {
                        MessageBox.Show(this, "所选目录不是有效的项目目录：缺少 scripts/run_pipeline.py 或 data/processed/cve_intelligence.csv。", "目录无效", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
        }

        private void RunAnalysis()
        {
            if (_isRunning) return;
            if (_root == null)
            {
                MessageBox.Show(this, "未找到项目目录。", "无法运行", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            string pyExe;
            string pyArgs;
            if (!ProjectRoot.FindPython(_root, out pyExe, out pyArgs))
            {
                MessageBox.Show(this,
                    "未检测到可用的 Python。请安装 Python 3.12，并在源码包根目录执行：\n\npython -m pip install -r requirements.txt\n\n然后重新打开本程序。看板仍可直接打开。",
                    "未检测到 Python", MessageBoxButtons.OK, MessageBoxIcon.Information);
                AppendLog("未检测到 Python；已中止重新分析。");
                return;
            }
            _pythonExe = pyExe;
            _pythonArgs = pyArgs;

            try
            {
                if (_autoTimer != null) _autoTimer.Stop();
                CloseDashboard();
                _isRunning = true;
                _progress.Visible = true;
                SetStatus("正在重新计算：Apriori、随机森林与图表，请稍候…", OchreDark);
                SetButtonsEnabled(false);
                AppendLog("=== 开始重新分析 ===");
                AppendLog("Python：" + pyExe + " " + pyArgs);

                var psi = new ProcessStartInfo
                {
                    FileName = pyExe,
                    Arguments = (pyArgs + " -u \"scripts\\run_pipeline.py\"").Trim(),
                    WorkingDirectory = _root,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8";
                psi.EnvironmentVariables["PYTHONUNBUFFERED"] = "1";

                var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
                process.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) AppendLog(e.Data); };
                process.ErrorDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) AppendLog("[stderr] " + e.Data); };
                process.Start();
                _pipeline = process;
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();

                Task.Run(() =>
                {
                    process.WaitForExit();
                    int code = process.ExitCode;
                    if (!IsDisposed && IsHandleCreated)
                    {
                        try
                        {
                            BeginInvoke(new Action<int>(OnAnalysisFinished), code);
                        }
                        catch { }
                    }
                });
            }
            catch (Exception ex)
            {
                _isRunning = false;
                _progress.Visible = false;
                SetStatus("启动分析失败：" + ex.Message, Color.FromArgb(160, 70, 60));
                AppendLog("启动分析失败：" + ex.Message);
                SetButtonsEnabled(true);
            }
        }

        private void OnAnalysisFinished(int exitCode)
        {
            _isRunning = false;
            _progress.Visible = false;
            _pipeline = null;
            SetButtonsEnabled(true);
            if (exitCode == 0)
            {
                SetStatus("分析完成，预警看板已更新并打开。", Teal);
                AppendLog("=== 分析完成 ===");
                OpenDashboard(false);
            }
            else
            {
                SetStatus("分析失败，退出码 " + exitCode + "。请查看日志。", Color.FromArgb(160, 70, 60));
                AppendLog("=== 分析失败，退出码 " + exitCode + " ===");
                MessageBox.Show(this,
                    "分析未完成，请查看运行日志。\n\n如果日志中出现 ModuleNotFoundError，请在源码包根目录执行：\n\npython -m pip install --user -r requirements.txt\n\n安装完成后重新点击“重新运行分析”。",
                    "分析失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void LauncherForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (_autoTimer != null) _autoTimer.Stop();
            CloseDashboard();
            if (_isRunning && _pipeline != null)
            {
                var result = MessageBox.Show(this, "分析仍在运行，确定停止并退出吗？", "退出确认", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (result != DialogResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "taskkill",
                        Arguments = "/PID " + _pipeline.Id + " /T /F",
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                }
                catch { }
            }
        }
    }
}
