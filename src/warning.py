"""Generate one explainable warning card for a CVE in the local dataset."""
from __future__ import annotations

import argparse
import json

import numpy as np
import pandas as pd

from analysis import (build_feature_matrix, fit_model, read_data, recommend_tools, TRAIN_END)
from config import DATA_PROCESSED


def explain(cve: str):
    df = read_data()
    hit = df[df["cve"].str.upper() == cve.upper()]
    if hit.empty:
        raise SystemExit(f"CVE not found in the local dataset: {cve}")
    train_mask = (df["year"] <= TRAIN_END).to_numpy()
    X, names, cats = build_feature_matrix(df, np.where(train_mask)[0])
    y = df["has_public_exploit"].astype(int).to_numpy()
    scaler, model = fit_model("forest", X[train_mask], y[train_mask])
    row = hit.iloc[0]
    idx = hit.index[0]
    p = float(model.predict_proba(X[[idx]])[0, 1])
    summary = json.loads((DATA_PROCESSED / "analysis_summary.json").read_text(encoding="utf-8"))
    final = summary["final"]
    cut = final["risk_cutoffs"]
    risk_level = "蓝色-一般"
    if p >= cut[2]:
        risk_level = "红色-高"
    elif p >= cut[1]:
        risk_level = "橙色-较高"
    elif p >= cut[0]:
        risk_level = "黄色-关注"
    alert_level = "红色-高" if bool(row["is_kev"]) else risk_level
    rules_frame = pd.read_csv(DATA_PROCESSED / "association_rules_train.csv")
    rules = []
    for _, r in rules_frame.iterrows():
        rules.append({"antecedent": str(r["antecedent"]).split("，"),
                      "consequent": str(r["consequent"]),
                      "confidence": float(r["confidence"]), "lift": float(r["lift"]),
                      "support": float(r["support"])})
    recs = recommend_tools(row, rules, cats, top_n=3)
    candidate = str(row["candidate_tools"]).split("；") if isinstance(row["candidate_tools"], str) else []
    output = {
        "cve": row["cve"],
        "title": row["title"],
        "vendor": row["vendor"],
        "product": row["product"],
        "device_type": row["device_type"],
        "cwe": row["cwe"],
        "cvss": None if row["cvss"] != row["cvss"] else float(row["cvss"]),
        "model_score": round(p, 4),
        "risk_level": risk_level,
        "alert_level": alert_level,
        "in_kev": bool(row["is_kev"]),
        "has_public_exploit_snapshot": bool(row["has_public_exploit"]),
        "observed_tools": row["observed_tools"] if isinstance(row["observed_tools"], str) else [],
        "rule_recommendations": recs,
        "candidate_tools": candidate,
        "note": "Risk score is a ranking score, not a calibrated probability of exploitation.",
    }
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return output


def main():
    parser = argparse.ArgumentParser(description="Explain one CVE warning card")
    parser.add_argument("--cve", required=True, help="CVE identifier")
    args = parser.parse_args()
    explain(args.cve)


if __name__ == "__main__":
    main()
