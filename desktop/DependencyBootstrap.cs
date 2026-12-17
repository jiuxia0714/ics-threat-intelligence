using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ICSThreatIntelLauncher
{
    internal static class DependencyBootstrap
    {
        private static readonly string[] ModuleNames = { "numpy", "pandas", "PIL" };

        public static bool Ensure(string root)
        {
            string python;
            string prefix;
            bool hasPython = ProjectRoot.FindPython(root, out python, out prefix);
            var missing = new List<string>();
            if (!hasPython)
            {
                missing.Add("Python 3.12 或更高版本");
            }
            else
            {
                foreach (string module in MissingModules(python, prefix))
                    missing.Add("Python 包：" + DisplayModule(module));
            }
            if (missing.Count == 0)
                return true;

            string message = "检测到缺少运行依赖：\n\n  - " + string.Join("\n  - ", missing.ToArray())
                + "\n\n是否现在下载并安装？\n\n是：开始下载并安装，完成后继续启动。\n否：退出程序。";
            DialogResult answer = MessageBox.Show(
                message,
                "缺少运行依赖",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1);
            if (answer != DialogResult.Yes)
                return false;

            using (var form = new DependencyInstallForm(root))
            {
                return form.ShowDialog() == DialogResult.OK;
            }
        }

        public static List<string> MissingModules(string python, string prefix)
        {
            var result = new List<string>();
            string code = "import importlib.util; mods=['numpy','pandas','PIL']; print('|'.join(m for m in mods if importlib.util.find_spec(m) is None))";
            string output;
            bool ok = RunPythonCapture(python, prefix, code, out output);
            if (!ok)
            {
                result.AddRange(ModuleNames);
                return result;
            }
            foreach (string module in output.Trim().Split(new[] { '|' }, StringSplitOptions.RemoveEmptyEntries))
                result.Add(module.Trim());
            return result;
        }

        private static bool RunPythonCapture(string python, string prefix, string code, out string output)
        {
            output = "";
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = python,
                    Arguments = (prefix + " -c \"" + code + "\"").Trim(),
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var process = Process.Start(psi))
                {
                    if (process == null)
                        return false;
                    if (!process.WaitForExit(15000))
                    {
                        try { process.Kill(); } catch { }
                        return false;
                    }
                    output = process.StandardOutput.ReadToEnd();
                    process.StandardError.ReadToEnd();
                    return process.ExitCode == 0;
                }
            }
            catch
            {
                return false;
            }
        }

        private static string DisplayModule(string module)
        {
            if (module == "PIL") return "Pillow";
            return module;
        }
    }

    internal static class DependencyInstaller
    {
        public static bool Install(string root, Action<string> log)
        {
            try
            {
                string python;
                string prefix;
                if (!ProjectRoot.FindPython(root, out python, out prefix))
                {
                    log("未检测到兼容的 Python 3.12+，开始安装 Python 3.12……");
                    if (!InstallPython(root, log))
                    {
                        log("Python 安装未成功。");
                        return false;
                    }
                    if (!ProjectRoot.FindPython(root, out python, out prefix))
                    {
                        log("Python 已安装，但未找到可用的解释器。");
                        return false;
                    }
                    log("已找到 Python：" + python);
                }

                if (!EnsurePip(python, prefix, log))
                {
                    log("pip 不可用，无法安装 Python 包。");
                    return false;
                }

                if (!InstallPackages(root, python, prefix, log))
                {
                    log("Python 包安装失败。");
                    return false;
                }

                List<string> missing = DependencyBootstrap.MissingModules(python, prefix);
                if (missing.Count > 0)
                {
                    log("安装后仍缺少：" + string.Join("、", missing.ToArray()));
                    return false;
                }
                log("所有依赖检查通过。");
                return true;
            }
            catch (Exception ex)
            {
                log("依赖安装异常：" + ex.Message);
                return false;
            }
        }

        private static bool InstallPython(string root, Action<string> log)
        {
            if (InstallPythonWithWinget(root, log))
                return true;

            string temp = Path.Combine(Path.GetTempPath(), "ICSThreatIntel_python_3.12.10_amd64.exe");
            string[] urls =
            {
                "https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe",
                "https://mirrors.huaweicloud.com/python/3.12.10/python-3.12.10-amd64.exe",
                "https://mirrors.tuna.tsinghua.edu.cn/python/3.12.10/python-3.12.10-amd64.exe"
            };
            foreach (string url in urls)
            {
                log("正在下载 Python 3.12.10：" + url);
                if (!DownloadFile(url, temp, log))
                    continue;
                log("开始静默安装 Python……");
                if (RunProcess(temp, "/quiet InstallAllUsers=0 Include_pip=1 PrependPath=0 Include_launcher=1 Include_test=0", log, 900000))
                {
                    string python;
                    string prefix;
                    if (ProjectRoot.FindPython(root, out python, out prefix))
                        return true;
                }
            }
            return false;
        }

        private static bool InstallPythonWithWinget(string root, Action<string> log)
        {
            try
            {
                log("尝试通过 winget 安装 Python 3.12……");
                bool ok = RunProcess(
                    "winget.exe",
                    "install --id Python.Python.3.12 -e --silent --accept-package-agreements --accept-source-agreements --scope user",
                    log,
                    900000);
                if (!ok)
                {
                    log("winget 未能完成安装，改用官方安装包下载。");
                    return false;
                }
                string python;
                string prefix;
                if (ProjectRoot.FindPython(root, out python, out prefix))
                {
                    log("Python 已通过 winget 安装：" + python);
                    return true;
                }
                log("winget 返回成功，但未找到 Python 解释器。");
                return false;
            }
            catch (Exception ex)
            {
                log("winget 不可用：" + ex.Message);
                return false;
            }
        }

        private static bool DownloadFile(string url, string destination, Action<string> log)
        {
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                var request = (HttpWebRequest)WebRequest.Create(url);
                request.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
                request.Timeout = 30000;
                request.ReadWriteTimeout = 60000;
                request.AllowAutoRedirect = true;
                using (var response = (HttpWebResponse)request.GetResponse())
                using (Stream stream = response.GetResponseStream())
                using (var file = File.Create(destination))
                {
                    byte[] buffer = new byte[81920];
                    long total = response.ContentLength;
                    long received = 0;
                    long nextReport = 5 * 1024 * 1024;
                    int read;
                    while (stream != null && (read = stream.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        file.Write(buffer, 0, read);
                        received += read;
                        if (received >= nextReport)
                        {
                            string totalText = total > 0 ? (" / " + (total / 1024 / 1024) + " MB") : "";
                            log("已下载 " + (received / 1024 / 1024) + " MB" + totalText);
                            nextReport += 5 * 1024 * 1024;
                        }
                    }
                    file.Flush();
                    if (received < 5 * 1024 * 1024)
                    {
                        log("下载内容过小，可能不是有效的安装包。");
                        return false;
                    }
                    return true;
                }
            }
            catch (Exception ex)
            {
                log("下载失败：" + ex.Message);
                try { if (File.Exists(destination)) File.Delete(destination); } catch { }
                return false;
            }
        }

        private static bool EnsurePip(string python, string prefix, Action<string> log)
        {
            if (RunProcess(python, prefix + " -m pip --version", log, 60000))
                return true;
            log("pip 不可用，尝试初始化 pip……");
            RunProcess(python, prefix + " -m ensurepip --upgrade", log, 180000);
            return RunProcess(python, prefix + " -m pip --version", log, 60000);
        }

        private static bool InstallPackages(string root, string python, string prefix, Action<string> log)
        {
            string requirements = Path.Combine(root, "requirements.txt");
            if (!File.Exists(requirements))
            {
                log("未找到 requirements.txt：" + requirements);
                return false;
            }
            bool venv = python.IndexOf("\\.venv\\", StringComparison.OrdinalIgnoreCase) >= 0;
            string userArg = venv ? "" : "--user ";
            string baseArgs = prefix + " -m pip install " + userArg
                + "--disable-pip-version-check --no-cache-dir -r \"" + requirements + "\"";
            if (RunProcess(python, baseArgs + " -i https://pypi.tuna.tsinghua.edu.cn/simple", log, 900000))
                return true;
            log("镜像安装失败，改用官方 PyPI 重试……");
            return RunProcess(python, baseArgs, log, 900000);
        }

        private static bool RunProcess(string fileName, string arguments, Action<string> log, int timeoutMs)
        {
            log("> " + fileName + " " + arguments);
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                psi.EnvironmentVariables["PYTHONIOENCODING"] = "utf-8";
                psi.EnvironmentVariables["PYTHONUNBUFFERED"] = "1";
                using (var process = new Process { StartInfo = psi })
                {
                    process.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) log(e.Data); };
                    process.ErrorDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) log("[stderr] " + e.Data); };
                    process.Start();
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();
                    if (!process.WaitForExit(timeoutMs))
                    {
                        try { process.Kill(); } catch { }
                        log("命令执行超时。");
                        return false;
                    }
                    process.WaitForExit();
                    return process.ExitCode == 0;
                }
            }
            catch (Exception ex)
            {
                log("命令启动失败：" + ex.Message);
                return false;
            }
        }
    }

    internal sealed class DependencyInstallForm : Form
    {
        private readonly string _root;
        private readonly Label _statusLabel;
        private readonly TextBox _logBox;
        private readonly ProgressBar _progress;
        private bool _working = true;

        public DependencyInstallForm(string root)
        {
            _root = root;
            Text = "安装运行依赖";
            ClientSize = new Size(760, 500);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            BackColor = Color.White;
            Font = new Font("Microsoft YaHei", 9F, FontStyle.Regular, GraphicsUnit.Point);
            AutoScaleMode = AutoScaleMode.None;
            try
            {
                Icon appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (appIcon != null)
                    Icon = appIcon;
            }
            catch { }

            Controls.Add(MakeLabel("正在检查并安装运行依赖", 24, 20, 700, 32, 16F, true, Color.FromArgb(31, 43, 40)));
            _statusLabel = MakeLabel("首次安装需要下载 Python 和 Python 包，请保持网络连接……", 24, 56, 700, 22, 8.8F, false, Color.FromArgb(95, 112, 106));
            Controls.Add(_statusLabel);

            _progress = new ProgressBar
            {
                Location = new Point(24, 92),
                Size = new Size(712, 16),
                Style = ProgressBarStyle.Marquee,
                MarqueeAnimationSpeed = 30
            };
            Controls.Add(_progress);

            _logBox = new TextBox
            {
                Location = new Point(24, 122),
                Size = new Size(712, 350),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = Color.FromArgb(247, 249, 248),
                ForeColor = Color.FromArgb(31, 43, 40),
                Font = new Font("Consolas", 8.5F, FontStyle.Regular, GraphicsUnit.Point)
            };
            Controls.Add(_logBox);

            FormClosing += (s, e) =>
            {
                if (_working)
                    e.Cancel = true;
            };
            Shown += (s, e) => StartInstall();
        }

        private void StartInstall()
        {
            string logPath = Path.Combine(Path.GetTempPath(), "ICSThreatIntel_dependency_install.log");
            AppendLog("安装日志：" + logPath);
            Task.Run(() =>
            {
                bool ok = false;
                try
                {
                    ok = DependencyInstaller.Install(_root, message =>
                    {
                        AppendLog(message);
                        try { File.AppendAllText(logPath, message + Environment.NewLine, Encoding.UTF8); } catch { }
                    });
                }
                catch (Exception ex)
                {
                    AppendLog("安装异常：" + ex.Message);
                }
                if (!IsDisposed && IsHandleCreated)
                {
                    try { BeginInvoke(new Action<bool>(delegate(bool success) { Finish(success, logPath); }), ok); } catch { }
                }
            });
        }

        private void Finish(bool success, string logPath)
        {
            _working = false;
            _progress.Visible = false;
            if (success)
            {
                _statusLabel.Text = "依赖安装完成，正在启动程序……";
                DialogResult = DialogResult.OK;
                Close();
                return;
            }
            _statusLabel.Text = "依赖安装失败。";
            MessageBox.Show(this,
                "依赖安装失败，请检查网络连接后重试。\n\n错误日志：\n" + logPath,
                "安装失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            DialogResult = DialogResult.Cancel;
            Close();
        }

        private void AppendLog(string text)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                try { BeginInvoke(new Action<string>(AppendLog), text); } catch { }
                return;
            }
            _logBox.AppendText((text ?? "") + Environment.NewLine);
            _logBox.SelectionStart = _logBox.TextLength;
            _logBox.ScrollToCaret();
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
                TextAlign = ContentAlignment.MiddleLeft,
                AutoSize = false,
                UseMnemonic = false
            };
        }
    }
}
