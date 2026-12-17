# ICS Threat Intelligence Correlation Analysis

**基于机器学习的工控威胁情报关联分析** — 一个可复现的工控漏洞情报分析原型：把公开公告、利用代码、KEV、Metasploit 和 ATT&CK for ICS 组织成可解释的规则、风险排序和工具推荐。

![Dashboard](docs/screenshots/dashboard.png)

项目刻意保持轻量和可审计：Apriori、逻辑回归、CART 和随机森林均在 `src/` 中实现，不依赖 scikit-learn；数据快照、处理脚本、测试和桌面启动器源码都随仓库提供。

## 功能

- 公开数据采集与清洗：CISA ICS-CERT/CSAF、ICS Advisory Project、CISA KEV、Exploit-DB、Metasploit、MITRE ATT&CK for ICS。
- CVE 级画像：CWE、CVSS、厂商、产品、设备类型、公开利用证据和在野利用标记。
- **Apriori 关联规则**：发现 CWE / 设备 / 严重性条件与工具类型之间的关联。
- **风险预测**：逻辑回归、CART、随机森林；按年份做训练/时间外测试划分。
- **预警分级**：红色/橙色/黄色/蓝色，KEV 作为确定性证据叠加。
- **工具推荐**：用规则前件匹配候选工具，给出覆盖率和命中率。
- **内嵌看板**：WinForms 原生窗口，不需要浏览器；支持预警总览、漏洞画像、关联规则、工具匹配、模型评估、数据源与快照。
- **Windows 启动器**：启动前检查 Python 3.12+ 与 `numpy`、`pandas`、`Pillow`，缺失时提示并自动安装。

## 快速开始

要求 Python 3.12 或更高版本。

```powershell
git clone <your-repo-url> ics-threat-intelligence
cd ics-threat-intelligence
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

# 使用仓库内置的处理后数据快照直接重跑分析、图表和看板
python scripts/run_pipeline.py

# 可选：重新下载公开原始数据，再运行完整链路
python scripts/run_pipeline.py --collect

# 单条 CVE 预警卡
python src/warning.py --cve CVE-2026-35682
```

Linux/macOS 下将激活命令替换为 `source .venv/bin/activate`。`scripts/run_pipeline.py` 在找不到 `data/raw` 时会自动使用 `data/processed` 中的公开情报快照。

开发依赖：

```powershell
python -m pip install -r requirements-dev.txt
pytest -q
```

## 项目结构

```text
ics-threat-intelligence/
├─ src/                       # 核心模块
│  ├─ collect.py              # 公开数据下载
│  ├─ preprocess.py           # 解析、去重、工具标注、情报表
│  ├─ apriori.py              # Apriori 与规则生成
│  ├─ models.py               # 逻辑回归、CART、随机森林、指标
│  ├─ analysis.py             # 特征矩阵、交叉验证、时间外测试、预警
│  ├─ warning.py              # 单条 CVE 预警卡
│  ├─ charts.py               # 分析图表
│  ├─ dashboard.py            # 静态 HTML 看板 + 内嵌看板 JSON
│  └─ config.py               # 路径、设备关键词、CWE 映射
├─ scripts/
│  └─ run_pipeline.py         # 分析、图表、看板流水线
├─ tests/                     # Apriori / 模型 / 看板数据测试
├─ data/
│  ├─ processed/              # 公开情报处理后快照（约 8 MB）
│  └─ raw/                    # 原始下载目录（不随仓库提交）
├─ output/                    # 运行后生成的图表和看板（不随仓库提交）
├─ desktop/                   # Windows 启动器 C# 源码
├─ docs/                      # 架构、数据说明、模型卡片、截图
├─ assets/                    # 应用图标
├─ requirements.txt
├─ requirements-dev.txt
├─ pyproject.toml
└─ LICENSE
```

## 数据与口径

- **数据快照**：2026-12-15；训练 2010—2023，测试 2024—2025，2026 仅作案例演示。
- **监督标签** `has_public_exploit`：快照时点在 Exploit-DB 或 Metasploit 中存在精确对应公开利用代码的 CVE。
- **KEV** 不参与监督训练，只作为预警阶段的确定性证据叠加；命中 KEV 时升级为红色。
- **工具标签**：Exploit-DB / Metasploit 的精确匹配是“实证”标签；按 CWE、设备和协议知识推断的候选工具不参与监督模型训练。
- **Apriori** 只在有公开工具标签的事务上运行；后件为工具类型。

详见 [`docs/DATA.md`](docs/DATA.md) 和 [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md)。

## 当前快照的结果

| 指标 | 数值 |
|---|---:|
| 公告 / CVE | 4,164 条公告 / 13,127 个 CVE |
| 公开利用代码 | 360 个 CVE（约 2.74%） |
| KEV / 勒索软件关联 | 128 / 25 个 CVE |
| Apriori 规则 | 36 条 |
| 随机森林测试集 AUC | 0.806 |
| 平均精度 AP | 0.068 |
| 测试集红色预警 | 113 / 3,769 |
| 规则覆盖率 | 80.98% |
| 工具推荐命中率 | 40.0%（14 / 35） |

日期外验证比随机切分更能反映真实使用场景：模型分数是**相对排序**，不应当解释为“漏洞一定会被利用”的概率。

## 桌面启动器

仓库提供 C# 启动器源码，但不提交编译后的 `.exe`。Windows 上需要 .NET Framework 4.x（Windows 10/11 自带），构建后在仓库根目录运行：

```powershell
# 先在仓库根目录运行一次分析流水线，生成 output/dashboard_data.json
python scripts/run_pipeline.py

cd desktop
powershell -NoProfile -ExecutionPolicy Bypass -File compile.ps1
cd ..

.\工控威胁情报关联分析系统.exe
```

启动器会：

- 启动前检查 Python 3.12+ 和 `numpy`、`pandas`、`Pillow`；
- 缺失时询问是否自动安装；选择“是”后安装并继续，选择“否”直接退出；
- 在程序内打开预警看板；
- 支持重新运行分析、打开数据目录、打开项目目录、更换项目目录。

看板是原生 WinForms 窗口，不依赖浏览器，也不依赖 `.html` 文件关联。`output/dashboard.html` 仍然保留为可选的浏览器版/打印版。

## 测试与 CI

```powershell
pytest -q
```

GitHub Actions 会在 Linux/Windows 上执行 Python 3.12 测试（见 `.github/workflows/ci.yml`）。桌面构建另有手动工作流 `.github/workflows/build-desktop.yml`。

## 还可以升级的地方

见 [`ROADMAP.md`](ROADMAP.md)，优先级最高的方向包括：

1. **时序验证**：按年份滚动回测，输出逐年 AUC/AP 漂移。
2. **模型与校准**：概率校准、代价敏感学习、梯度提升模型与基线对比。
3. **数据时效**：定时刷新 KEV/Exploit-DB/CSAF，记录数据版本与差异。
4. **特征工程**：协议、厂商、攻击向量、EPSS、资产暴露面的组合特征。
5. **运营化**：接入资产库/工单系统、告警去重、责任人分派和审计日志。
6. **解释性**：SHAP/规则解释、单 CVE 证据链、模型卡片与人工复核流程。
7. **工程化**：把 `src/` 打包成可安装的 CLI/服务、增加端到端测试和发布流程。

## 数据来源

- CISA ICS-CERT / CSAF
- ICS Advisory Project
- CISA Known Exploited Vulnerabilities (KEV)
- Exploit-DB
- Metasploit Framework modules
- MITRE ATT&CK for ICS

这些数据源均为公开来源；仓库不包含未授权的目标扫描或攻击行为。

## 免责声明

本项目是离线安全研究原型，不构成生产环境的漏洞管理、合规或处置建议。部署或对外使用前，需要自行完成数据授权、访问控制、审计日志和模型复核。

## License

[MIT](LICENSE)
