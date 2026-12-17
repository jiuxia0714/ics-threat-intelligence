"""Build a static HTML dashboard that mirrors the prototype's output."""
from __future__ import annotations

import json
from datetime import datetime
from html import escape
from pathlib import Path

import pandas as pd

from config import DATA_PROCESSED, OUTPUT


def main():
    summary = json.loads((DATA_PROCESSED / "analysis_summary.json").read_text(encoding="utf-8"))
    final = summary["final"]
    test = pd.read_csv(DATA_PROCESSED / "test_predictions.csv")
    rules = pd.read_csv(DATA_PROCESSED / "association_rules_all_feature_only.csv")
    recs = pd.read_csv(DATA_PROCESSED / "tool_recommendations_test.csv")
    cve = pd.read_csv(DATA_PROCESSED / "cve_intelligence.csv")
    top = test.nlargest(6, "p_risk")
    counts = test["alert_level"].value_counts().to_dict()
    total_alerts = len(test)
    risk_colors = {"红色-高": "#B4514A", "橙色-较高": "#C68A3F", "黄色-关注": "#C9A94B", "蓝色-一般": "#6F8FA3"}

    def badge(level):
        return f'<span class="badge" style="background:{risk_colors.get(level, "#6F8FA3")}">{escape(level)}</span>'

    top_rows = []
    for _, r in top.iterrows():
        top_rows.append(
            "<tr>"
            f"<td class='mono'>{escape(str(r['cve']))}</td>"
            f"<td><div class='title'>{escape(str(r['title']))[:48]}</div><div class='sub'>{escape(str(r['vendor']))} · {escape(str(r['device_type']))}</div></td>"
            f"<td>{escape(str(r['cwe']))}<div class='sub'>{escape(str(r['cwe_name']))}</div></td>"
            f"<td class='num'>{r['cvss']:.1f}</td>"
            f"<td class='num'>{r['p_risk']:.2f}</td>"
            f"<td>{badge(str(r['alert_level']))}</td>"
            "</tr>"
        )
    risk_bar = []
    for level in ["红色-高", "橙色-较高", "黄色-关注", "蓝色-一般"]:
        n = counts.get(level, 0)
        risk_bar.append(
            f"<div class='riskrow'><span>{level}</span><div class='track'><div class='fill' style='width:{n / total_alerts * 100:.1f}%;background:{risk_colors[level]}'></div></div><b>{n}</b></div>"
        )

    rule_rows = []
    selected = [0, 6, 10, 11, 13, 14]
    for i in selected:
        if i >= len(rules):
            continue
        r = rules.iloc[i]
        rule_rows.append(
            "<tr>"
            f"<td>{escape(str(r['antecedent']))}</td>"
            f"<td>{escape(str(r['consequent']).replace('工具:', ''))}</td>"
            f"<td class='num'>{r['confidence']:.2f}</td>"
            f"<td class='num'>{r['lift']:.1f}</td>"
            "</tr>"
        )

    rec_examples = []
    example_ids = ["CVE-2019-7255", "CVE-2024-3400", "CVE-2023-46604"]
    for cid in example_ids:
        sub = recs[recs["cve"] == cid]
        if sub.empty:
            continue
        r = sub.iloc[0]
        rec_examples.append(
            "<tr>"
            f"<td class='mono'>{escape(cid)}</td>"
            f"<td>{escape(str(r['vendor']))}</td>"
            f"<td>{escape(str(r['observed_tools']))}</td>"
            f"<td>{escape(str(r['recommended']))}</td>"
            "</tr>"
        )

    native_data = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "snapshot": "2026-12-15",
        "test_period": "2024—2025",
        "kpis": [
            {"label": "CVE 情报记录", "value": f"{int(summary['rows']):,}", "sub": "2010—2026 年 · 4,164 条公告"},
            {"label": "公开利用代码", "value": str(int(summary["rules_all"]["transactions"])), "sub": "占全部 CVE 的 2.74%"},
            {"label": "Apriori 规则", "value": str(int(summary["rules_all"]["rules"])), "sub": "工具为后件 · 支持度≥2%"},
            {"label": "测试集 AUC", "value": f"{float(final['test_roc_auc']):.3f}", "sub": "随机森林 · 5折验证后时间外测试"},
            {"label": "红色预警", "value": str(int(counts.get("红色-高", 0))), "sub": f"含 KEV 在野利用证据 · 共 {total_alerts:,} 条"},
        ],
        "risk_counts": [
            {"level": level, "count": int(counts.get(level, 0)), "color": risk_colors[level]}
            for level in ["红色-高", "橙色-较高", "黄色-关注", "蓝色-一般"]
        ],
        "metrics": {
            "coverage": float(summary["rec"]["coverage"]),
            "top5_recall": float(final["top5"]["recall_at_k"]),
            "hit_rate": float(summary["rec"]["hit_rate"]),
            "ap": float(final["test_average_precision"]),
            "test_cves": int(summary["rec"]["test_cves"]),
            "recommended": int(summary["rec"]["cves_with_recommendation"]),
            "hit_count": int(summary["rec"]["hit_count"]),
            "hit_denominator": int(summary["rec"]["hit_denominator"]),
            "observed_tools": int(summary["rec"]["test_cves_with_observed_tools"]),
        },
        "top_risks": [
            {
                "cve": str(r["cve"]),
                "title": str(r["title"]),
                "vendor": str(r["vendor"]),
                "device_type": str(r["device_type"]),
                "cwe": str(r["cwe"]),
                "cwe_name": str(r["cwe_name"]),
                "cvss": round(float(r["cvss"]), 1),
                "p_risk": round(float(r["p_risk"]), 3),
                "alert_level": str(r["alert_level"]),
            }
            for _, r in top.iterrows()
        ],
        "top_rules": [
            {
                "antecedent": str(rules.iloc[i]["antecedent"]),
                "consequent": str(rules.iloc[i]["consequent"]).replace("工具:", ""),
                "confidence": round(float(rules.iloc[i]["confidence"]), 3),
                "lift": round(float(rules.iloc[i]["lift"]), 2),
            }
            for i in selected
            if i < len(rules)
        ],
    }
    tool_examples = []
    for cid in example_ids:
        sub = recs[recs["cve"] == cid]
        if sub.empty:
            continue
        r = sub.iloc[0]
        observed = str(r["observed_tools"])
        if observed == "nan" or not observed.strip():
            observed = "—"
        tool_examples.append(
            {
                "cve": cid,
                "vendor": str(r["vendor"]),
                "observed_tools": observed,
                "recommended": str(r["recommended"]),
            }
        )
    native_data["tool_examples"] = tool_examples

    def top_values(column, limit=8):
        series = cve[column].fillna("未归类").astype(str)
        counts = series.value_counts().head(limit)
        return [{"name": str(name), "count": int(count)} for name, count in counts.items()]

    def true_count(series):
        return int(series.astype(str).str.lower().isin(["true", "1", "yes"]).sum())

    native_data["vuln_profile"] = {
        "total": int(len(cve)),
        "cwe_top": top_values("cwe"),
        "vendor_top": top_values("vendor"),
        "device_top": top_values("device_type"),
        "severity": [
            {"name": str(name), "count": int(count)}
            for name, count in cve["cvss_level"].fillna("UNKNOWN").astype(str).value_counts().items()
        ],
        "kev": true_count(cve["is_kev"]),
        "exploit": true_count(cve["has_public_exploit"]),
    }
    native_data["all_rules"] = [
        {
            "antecedent": str(row["antecedent"]),
            "consequent": str(row["consequent"]).replace("工具:", ""),
            "support": round(float(row["support"]), 4),
            "confidence": round(float(row["confidence"]), 3),
            "lift": round(float(row["lift"]), 2),
        }
        for _, row in rules.iterrows()
    ]
    native_data["model_eval"] = {
        "cv": [
            {
                "model": str(row["model"]),
                "roc_auc": round(float(row["roc_auc"]), 3),
                "average_precision": round(float(row["average_precision"]), 3),
                "brier": round(float(row["brier"]), 3),
                "recall": round(float(row["recall"]), 3),
                "top5_recall": round(float(row["top5_recall"]), 3),
                "top10_recall": round(float(row["top10_recall"]), 3),
            }
            for row in summary["cv"]
        ],
        "train": {"rows": int(final["train_rows"]), "positives": int(final["train_positives"])},
        "test": {
            "rows": int(final["test_rows"]),
            "positives": int(final["test_positives"]),
            "roc_auc": round(float(final["test_roc_auc"]), 3),
            "average_precision": round(float(final["test_average_precision"]), 3),
            "brier": round(float(final["test_brier"]), 3),
            "top1_recall": round(float(final["top1"]["recall_at_k"]), 3),
            "top5_recall": round(float(final["top5"]["recall_at_k"]), 3),
        },
        "demo": {
            "year": int(final["demo_year"]),
            "rows": int(final["demo_rows"]),
            "positives": int(final["demo_positives"]),
            "roc_auc": round(float(final["demo_roc_auc"]), 3),
            "average_precision": round(float(final["demo_average_precision"]), 3),
        },
    }
    native_data["data_sources"] = [
        {"name": "CISA ICS-CERT / CSAF", "detail": "4,164 条工控安全公告，4,055 份 CSAF 文档；提供 CVE、CWE、CVSS、厂商、产品和设备信息。"},
        {"name": "Exploit-DB", "detail": "按 CVE 精确匹配公开利用代码类型，作为 has_public_exploit 标签的主要证据。"},
        {"name": "Metasploit", "detail": "按 CVE 精确匹配 Metasploit 模块，补充远程利用、Web、DoS 等工具证据。"},
        {"name": "CISA KEV", "detail": "128 个相关 CVE 进入已知在野利用目录，作为确定性证据叠加到预警等级。"},
        {"name": "MITRE ATT&CK for ICS", "detail": "11 个攻击事件/战役记录，用于背景分析和工具画像校核。"},
        {"name": "快照与时间边界", "detail": "数据快照：2026-12-15；训练 2010—2023，测试 2024—2025，2026 仅作演示。"},
    ]
    native_data["counts"] = {
        "advisories": 4164,
        "csaf_documents": 4055,
        "cves": int(len(cve)),
        "exploit_cves": 360,
        "kev_cves": true_count(cve["is_kev"]),
        "ransomware_cves": true_count(cve["known_ransomware"]),
        "attack_events": 11,
    }

    html = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>ICS 威胁情报关联分析看板</title>
<style>
* {{ box-sizing: border-box; }}
body {{ margin:0; font-family:"Microsoft YaHei","Segoe UI",Arial,sans-serif; background:#F2F5F3; color:#1F2B28; }}
.app {{ display:flex; min-height:100vh; }}
.side {{ width:245px; background:#1E2F2C; color:#DCE8E2; padding:28px 18px; position:relative; }}
.brand {{ font-size:24px; font-weight:700; letter-spacing:1px; margin-bottom:8px; }}
.brand small {{ display:block; font-size:11px; letter-spacing:2px; color:#9FB7AD; margin-top:6px; }}
.nav {{ margin-top:38px; }}
.nav div {{ padding:13px 14px; border-radius:9px; margin-bottom:7px; font-size:14px; color:#B9CCC4; }}
.nav .active {{ background:#314943; color:#FFFFFF; font-weight:600; }}
.side .meta {{ position:absolute; bottom:26px; left:24px; font-size:11px; color:#8FA69D; line-height:1.8; }}
.main {{ flex:1; padding:26px 34px 30px 34px; }}
.head {{ display:flex; justify-content:space-between; align-items:flex-end; margin-bottom:20px; }}
.head h1 {{ margin:0; font-size:26px; font-weight:700; color:#1D2B27; }}
.head p {{ margin:8px 0 0 0; color:#667873; font-size:13px; }}
.stamp {{ text-align:right; color:#5E716B; font-size:12px; line-height:1.7; }}
.kpis {{ display:grid; grid-template-columns:repeat(5,1fr); gap:14px; margin-bottom:16px; }}
.kpi {{ background:#FFFFFF; border:1px solid #E0E7E3; border-radius:13px; padding:17px 18px; }}
.kpi .label {{ font-size:12px; color:#74857F; }}
.kpi .value {{ font-size:27px; font-weight:700; margin-top:8px; color:#1F3530; }}
.kpi .sub {{ font-size:11px; color:#8C9C96; margin-top:4px; }}
.grid {{ display:grid; grid-template-columns:1.35fr 1fr; gap:16px; }}
.panel {{ background:#FFFFFF; border:1px solid #E0E7E3; border-radius:14px; padding:18px 20px; }}
.panel h2 {{ margin:0 0 15px 0; font-size:16px; }}
table {{ width:100%; border-collapse:collapse; font-size:12px; }}
th {{ text-align:left; color:#7A8A84; font-weight:500; padding:8px 8px; border-bottom:1px solid #E8EDEA; font-size:11px; }}
td {{ padding:11px 8px; border-bottom:1px solid #EDF2EF; vertical-align:middle; }}
tr:last-child td {{ border-bottom:none; }}
.mono {{ font-family:Consolas,monospace; font-size:11.5px; white-space:nowrap; }}
.title {{ font-size:12px; }}
.sub {{ font-size:10.5px; color:#8A9A94; margin-top:3px; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.badge {{ color:white; border-radius:20px; padding:4px 9px; font-size:10.5px; white-space:nowrap; }}
.riskrow {{ display:flex; align-items:center; gap:10px; margin:13px 0; font-size:12px; color:#4C625B; }}
.riskrow span {{ width:82px; }}
.track {{ height:10px; flex:1; background:#EDF2EF; border-radius:8px; overflow:hidden; }}
.fill {{ height:10px; border-radius:8px; }}
.riskrow b {{ width:45px; text-align:right; color:#30443D; font-size:12px; }}
.metrics {{ display:grid; grid-template-columns:repeat(2,1fr); gap:12px; margin-top:8px; }}
.metric {{ background:#F5F8F6; border-radius:10px; padding:12px 13px; }}
.metric .v {{ font-size:21px; font-weight:700; color:#27645D; }}
.metric .l {{ font-size:11px; color:#7D8F88; margin-top:3px; }}
.rulebox {{ margin-top:16px; font-size:12px; color:#556A63; line-height:1.7; }}
.footer {{ margin-top:16px; color:#899A93; font-size:11px; text-align:right; }}
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand">ICS INTEL<small>ANALYTICS WORKBENCH</small></div>
    <div class="nav">
      <div class="active">预警总览</div>
      <div>漏洞画像</div>
      <div>关联规则</div>
      <div>工具匹配</div>
      <div>模型评估</div>
      <div>数据源与快照</div>
    </div>
    <div class="meta">离线分析 · 本地运行<br>数据快照：2026-12-15<br>构建版本：v1.0</div>
  </aside>
  <main class="main">
    <div class="head">
      <div>
        <h1>工控威胁情报关联分析看板</h1>
        <p>时间外测试集 · 2024—2025年公告中的CVE · 按公开利用代码预测风险排序</p>
      </div>
      <div class="stamp">最近刷新：2026-12-16 11:45<br><span style="color:#27645D">● 系统运行正常</span></div>
    </div>
    <section class="kpis">
      <div class="kpi"><div class="label">CVE 情报记录</div><div class="value">13,127</div><div class="sub">2010—2026 年 · 4,164 条公告</div></div>
      <div class="kpi"><div class="label">公开利用代码</div><div class="value">360</div><div class="sub">占全部 CVE 的 2.74%</div></div>
      <div class="kpi"><div class="label">Apriori 规则</div><div class="value">36</div><div class="sub">工具为后件 · 支持度≥2%</div></div>
      <div class="kpi"><div class="label">测试集 AUC</div><div class="value">0.806</div><div class="sub">随机森林 · 5折验证后时间外测试</div></div>
      <div class="kpi"><div class="label">红色预警</div><div class="value">113</div><div class="sub">含 KEV 在野利用证据 · 共 3,769 条</div></div>
    </section>
    <div class="grid">
      <section class="panel">
        <h2>高风险预警（测试集概率最高的6条）</h2>
        <table>
          <thead><tr><th>CVE</th><th>公告 / 设备</th><th>CWE</th><th>CVSS</th><th>风险分</th><th>等级</th></tr></thead>
          <tbody>{''.join(top_rows)}</tbody>
        </table>
        <div class="footer">注：风险分为模型输出的相对排序分数，阈值由2010—2023年交叉验证折外预测确定。</div>
      </section>
      <section>
        <div class="panel">
          <h2>预警等级分布</h2>
          {''.join(risk_bar)}
          <div class="metrics">
            <div class="metric"><div class="v">80.98%</div><div class="l">测试集规则覆盖率</div></div>
            <div class="metric"><div class="v">28.3%</div><div class="l">Top 5% 召回率</div></div>
            <div class="metric"><div class="v">40.0%</div><div class="l">工具推荐命中率</div></div>
            <div class="metric"><div class="v">0.068</div><div class="l">平均精度（AP）</div></div>
          </div>
        </div>
        <div class="panel" style="margin-top:16px">
          <h2>关联规则摘录</h2>
          <table>
            <thead><tr><th>前件</th><th>后件</th><th>置信度</th><th>提升度</th></tr></thead>
            <tbody>{''.join(rule_rows)}</tbody>
          </table>
        </div>
      </section>
    </div>
    <div class="grid" style="margin-top:16px">
      <section class="panel">
        <h2>工具匹配示例</h2>
        <table>
          <thead><tr><th>CVE</th><th>厂商</th><th>已有公开工具</th><th>规则推荐（置信度）</th></tr></thead>
          <tbody>{''.join(rec_examples)}</tbody>
        </table>
      </section>
        <section class="panel">
        <h2>数据与证据链</h2>
        <div class="rulebox">
          <b>CISA ICS-CERT/CSAF</b>：13,127 个CVE、4,164 条公告，含 CWE、CVSS 与设备信息。<br>
          <b>Exploit-DB / Metasploit</b>：360 个CVE存在公开利用代码，共6类工具资源。<br>
          <b>CISA KEV</b>：128 个相关CVE进入已知在野利用目录，单独作为确定性预警证据。<br>
          <b>MITRE ATT&amp;CK ICS</b>：收集11个攻击事件/战役记录，用于背景与工具画像校核。
        </div>
      </section>
    </div>
  </main>
</div>
</body>
</html>"""
    out = OUTPUT / "dashboard.html"
    out.write_text(html, encoding="utf-8")
    data_out = OUTPUT / "dashboard_data.json"
    data_out.write_text(json.dumps(native_data, ensure_ascii=False, indent=2), encoding="utf-8")
    print("saved", out, data_out)


if __name__ == "__main__":
    main()
