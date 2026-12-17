"""Feature engineering, association mining, warning-model evaluation and output."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from apriori import apriori, generate_rules
from config import DATA_PROCESSED, FIGURES, OUTPUT
from models import (DecisionTreeClassifier, LogisticRegression, RandomForestClassifier,
                    StandardScaler, average_precision, balanced_sample_weight,
                    metrics_at_threshold, roc_auc, top_k_capture)

RANDOM_STATE = 20261216
TRAIN_END = 2023
TEST_YEARS = (2024, 2025)
DEMO_YEAR = 2026
N_SPLITS = 5
MAX_LEN = 3
MIN_SUPPORT = 0.02
MIN_CONFIDENCE = 0.45
MIN_LIFT = 1.20

NUMERIC_FEATURES = [
    "cvss", "cvss_missing", "advisory_count", "advisory_cve_count",
    "affected_product_count", "description_len", "description_missing",
    "web_keyword", "remote_keyword", "auth_keyword", "dos_keyword",
    "rce_keyword", "memory_keyword",
]
FIXED_CATEGORICALS = {
    "cvss_level": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
    "attack_vector": ["NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL", "UNKNOWN"],
    "privileges_required": ["NONE", "LOW", "HIGH", "UNKNOWN"],
    "user_interaction": ["NONE", "REQUIRED", "UNKNOWN"],
    "device_type": ["PLC", "HMI/SCADA", "网络设备/网关", "工业软件", "RTU/保护装置",
                    "楼宇自动化/安防", "电力设备", "传感器/仪表", "驱动/运动控制",
                    "安全仪表系统", "机器人", "其他"],
}


def top_categories(series, n):
    return [str(x) for x in series.dropna().value_counts().head(n).index]


def read_data():
    df = pd.read_csv(DATA_PROCESSED / "cve_intelligence.csv", low_memory=False)
    df["year"] = df["year"].astype(int)
    df["cvss_missing"] = df["cvss"].isna().astype(int)
    df["description_missing"] = df["description"].fillna("").str.len().eq(0).astype(int)
    df["description_len"] = df["description"].fillna("").str.len()
    return df


def build_feature_matrix(df, train_idx, top_n=(20, 20, 20, 8)):
    """Build one-hot features using categories selected on the training rows."""
    train = df.loc[train_idx]
    cwe_top = top_categories(train["cwe"], top_n[0])
    vendor_top = top_categories(train["vendor"], top_n[1])
    sector_top = top_categories(train["sector"], top_n[3])
    cats = dict(FIXED_CATEGORICALS)
    cats["cwe"] = cwe_top
    cats["cwe_group"] = [str(x) for x in train["cwe_group"].dropna().unique()]
    cats["vendor"] = vendor_top
    cats["sector"] = sector_top

    frames = []
    names = []
    for col in NUMERIC_FEATURES:
        frames.append(df[col].astype(float).fillna(0.0).to_numpy());
        names.append(col)
    for col, levels in cats.items():
        series = df[col].astype(str)
        for level in levels:
            frames.append((series == str(level)).astype(float).to_numpy())
            names.append(f"{col}={level}")
        frames.append((~series.isin([str(x) for x in levels])).astype(float).to_numpy())
        names.append(f"{col}=其他")
    X = np.column_stack(frames)
    return X, names, {"cwe": cwe_top, "vendor": vendor_top, "sector": sector_top,
                      "cwe_group": cats["cwe_group"]}


def stratified_folds(y, n_splits=5, seed=42):
    rng = np.random.default_rng(seed)
    pos = np.where(np.asarray(y) == 1)[0]
    neg = np.where(np.asarray(y) == 0)[0]
    rng.shuffle(pos)
    rng.shuffle(neg)
    pos_folds = np.array_split(pos, n_splits)
    neg_folds = np.array_split(neg, n_splits)
    folds = []
    for i in range(n_splits):
        val = np.concatenate([pos_folds[i], neg_folds[i]])
        train = np.setdiff1d(np.arange(len(y)), val)
        folds.append((train, val))
    return folds


def fit_model(name, X_train, y_train, random_state=RANDOM_STATE):
    if name == "logistic":
        scaler = StandardScaler().fit(X_train)
        model = LogisticRegression(l2=1.0, max_iter=60)
        model.fit(scaler.transform(X_train), y_train, sample_weight=balanced_sample_weight(y_train))
        return scaler, model
    if name == "tree":
        model = DecisionTreeClassifier(max_depth=10, min_samples_leaf=20,
                                       max_features=None, random_state=random_state)
        model.fit(X_train, y_train, sample_weight=balanced_sample_weight(y_train))
        return None, model
    if name == "forest":
        model = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=10,
                                       max_features="sqrt", random_state=random_state,
                                       class_weight="balanced")
        model.fit(X_train, y_train)
        return None, model
    raise ValueError(name)


def predict(name, scaler, model, X):
    if scaler is not None:
        X = scaler.transform(X)
    return model.predict_proba(X)[:, 1]


def run_cv(df, X, y, names, train_mask):
    train_indices = np.where(train_mask)[0]
    y_train = y[train_mask]
    folds = stratified_folds(y_train, N_SPLITS, RANDOM_STATE)
    oof = {}
    cv_rows = []
    for name in ["logistic", "tree", "forest"]:
        pred = np.zeros(len(y_train))
        for fold, (tr, va) in enumerate(folds):
            global_tr = train_indices[tr]
            global_va = train_indices[va]
            scaler, model = fit_model(name, X[global_tr], y[global_tr])
            pred[va] = predict(name, scaler, model, X[global_va])
            if name == "forest":
                print(f"  forest fold {fold + 1} done", flush=True)
        oof[name] = pred
        m = metrics_at_threshold(y_train, pred, 0.5)
        row = {
            "model": name, "roc_auc": roc_auc(y_train, pred),
            "average_precision": average_precision(y_train, pred),
            "brier": float(np.mean((pred - y_train) ** 2)),
            "precision": m["precision"], "recall": m["recall"], "f1": m["f1"],
            "top5_recall": top_k_capture(y_train, pred, 0.05)["recall_at_k"],
            "top10_recall": top_k_capture(y_train, pred, 0.10)["recall_at_k"],
        }
        cv_rows.append(row)
        print(json.dumps(row, ensure_ascii=False), flush=True)
    return oof, pd.DataFrame(cv_rows)


def best_f1_threshold(y, p):
    candidates = np.unique(np.quantile(p, np.linspace(0.50, 0.995, 160)))
    best = (0.0, 0.5)
    for th in candidates:
        m = metrics_at_threshold(y, p, float(th))
        if m["f1"] > best[0]:
            best = (m["f1"], float(th))
    return best[1], best[0]


def feature_transaction(row, cats):
    items = set()
    if row["device_type"]:
        items.add("设备:" + str(row["device_type"]))
    if row["vendor"] in cats["vendor"]:
        items.add("厂商:" + str(row["vendor"]))
    if row["cwe"] in cats["cwe"]:
        items.add("CWE:" + str(row["cwe"]))
    level = str(row["cvss_level"])
    if level in FIXED_CATEGORICALS["cvss_level"]:
        items.add("严重性:" + level)
    vec = str(row["attack_vector"])
    if vec in FIXED_CATEGORICALS["attack_vector"] and vec != "UNKNOWN":
        items.add("向量:" + vec)
    return items


def build_observed_transactions(df, cats):
    tx = []
    for _, row in df.iterrows():
        if not row["observed_tools"]:
            continue
        items = feature_transaction(row, cats)
        for tool in str(row["observed_tools"]).split("；"):
            if tool:
                items.add("工具:" + tool)
        tx.append(items)
    return tx


def rule_table(rules, top_n=None):
    rows = []
    for r in rules:
        rows.append({
            "antecedent": "，".join(r["antecedent"]),
            "consequent": r["consequent"],
            "support_count": r["support_count"],
            "support": r["support"],
            "confidence": r["confidence"],
            "lift": r["lift"],
            "leverage": r["leverage"],
        })
    out = pd.DataFrame(rows)
    if top_n:
        out = out.head(top_n)
    return out


def recommend_tools(row, rules, cats, top_n=3):
    """Match feature-only rules and aggregate recommendations by tool."""
    tx = feature_transaction(row, cats)
    agg = {}
    for r in rules:
        ant = r["antecedent"]
        if any(x.startswith("工具:") for x in ant):
            continue
        if not set(ant).issubset(tx):
            continue
        tool = r["consequent"].split(":", 1)[-1]
        rec = agg.setdefault(tool, {"tool": tool, "confidence": 0.0, "lift": 0.0,
                                    "support": 0.0, "rules": 0, "antecedent": r["antecedent"]})
        if r["confidence"] > rec["confidence"]:
            rec.update(confidence=r["confidence"], lift=r["lift"], support=r["support"],
                       antecedent=r["antecedent"])
        rec["rules"] += 1
    recs = sorted(agg.values(), key=lambda x: (-x["confidence"], -x["lift"], -x["support"]))
    return recs[:top_n]


def main():
    df = read_data()
    # Public exploit availability is the supervised target.  KEV membership is
    # kept as a separate, deterministic "known exploitation" field so that a
    # public PoC and observed in-the-wild exploitation are not conflated.
    y = df["has_public_exploit"].astype(int).to_numpy()
    train_mask = (df["year"] <= TRAIN_END).to_numpy()
    test_mask = ((df["year"] >= TEST_YEARS[0]) & (df["year"] <= TEST_YEARS[1])).to_numpy()
    demo_mask = (df["year"] == DEMO_YEAR).to_numpy()
    print("train", train_mask.sum(), "pos", y[train_mask].sum(),
          "test", test_mask.sum(), "pos", y[test_mask].sum(),
          "demo", demo_mask.sum(), "pos", y[demo_mask].sum(), flush=True)

    X, feature_names, cats = build_feature_matrix(df, np.where(train_mask)[0])
    (DATA_PROCESSED / "feature_columns.json").write_text(
        json.dumps({"features": feature_names, "categories": cats}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # Descriptive association rules on all observed-tool CVEs.
    tx_all = build_observed_transactions(df[df["observed_tools"].notna()], cats)
    levels_all = apriori(tx_all, MIN_SUPPORT, MAX_LEN)
    rules_all = generate_rules(levels_all, len(tx_all), MIN_CONFIDENCE, MIN_LIFT, "工具:")
    rules_all_feature = [r for r in rules_all if not any(x.startswith("工具:") for x in r["antecedent"])]
    pd.DataFrame(rule_table(rules_all)).to_csv(DATA_PROCESSED / "association_rules_all.csv",
                                                index=False, encoding="utf-8-sig")
    pd.DataFrame(rule_table(rules_all_feature)).to_csv(
        DATA_PROCESSED / "association_rules_all_feature_only.csv", index=False, encoding="utf-8-sig")

    # Training-period rules, used for temporal warning examples.
    train_obs = df[train_mask & df["observed_tools"].notna()]
    tx_train = build_observed_transactions(train_obs, cats)
    levels_train = apriori(tx_train, MIN_SUPPORT, MAX_LEN)
    rules_train = generate_rules(levels_train, len(tx_train), MIN_CONFIDENCE, MIN_LIFT, "工具:")
    pd.DataFrame(rule_table(rules_train)).to_csv(DATA_PROCESSED / "association_rules_train.csv",
                                                  index=False, encoding="utf-8-sig")

    # Model comparison with stratified 5-fold cross-validation on 2010-2023.
    oof, cv_table = run_cv(df, X, y, feature_names, train_mask)
    cv_table.to_csv(DATA_PROCESSED / "model_cv.csv", index=False, encoding="utf-8-sig")
    for name, pred in oof.items():
        pd.DataFrame({"cve": df.loc[train_mask, "cve"], "y": y[train_mask], "p": pred}).to_csv(
            DATA_PROCESSED / f"oof_{name}.csv", index=False, encoding="utf-8-sig")

    # The forest is chosen if it has the best CV average precision; otherwise use
    # the best model by AP (reported in the tables).
    best_name = cv_table.sort_values(["average_precision", "roc_auc"], ascending=False).iloc[0]["model"]
    print("best model", best_name, flush=True)
    scaler, final_model = fit_model(best_name, X[train_mask], y[train_mask])
    p_test = predict(best_name, scaler, final_model, X[test_mask])
    p_demo = predict(best_name, scaler, final_model, X[demo_mask])
    # Threshold and risk cut-offs are selected from out-of-fold training scores.
    best_th, _ = best_f1_threshold(y[train_mask], oof[best_name])
    cut = np.quantile(oof[best_name], [0.70, 0.85, 0.95])
    print("best threshold", best_th, "cuts", cut, flush=True)

    def make_prediction_table(mask, probs):
        out = df.loc[mask, ["cve", "year", "title", "vendor", "product", "device_type",
                            "cwe", "cwe_name", "cvss", "cvss_level", "attack_vector",
                            "observed_tools", "candidate_tools", "is_kev",
                            "known_ransomware", "has_public_exploit", "is_exploited"]].copy()
        out["p_risk"] = probs
        out["risk_level"] = np.select(
            [probs >= cut[2], probs >= cut[1], probs >= cut[0]],
            ["红色-高", "橙色-较高", "黄色-关注"], default="蓝色-一般",
        )
        out["alert_level"] = np.where(out["is_kev"], "红色-高", out["risk_level"])
        return out

    test_df = make_prediction_table(test_mask, p_test)
    demo_df = make_prediction_table(demo_mask, p_demo)

    # Metrics at 0.5, 0.3 and the validation-tuned threshold, plus top-k capture.
    model_results = []
    for name in ["logistic", "tree", "forest"]:
        row = cv_table[cv_table["model"] == name].iloc[0].to_dict()
        model_results.append(row)
    final_metrics = {
        "chosen_model": best_name,
        "threshold": float(best_th),
        "risk_cutoffs": [float(x) for x in cut],
        "train_rows": int(train_mask.sum()), "train_positives": int(y[train_mask].sum()),
        "test_rows": int(test_mask.sum()), "test_positives": int(y[test_mask].sum()),
        "test_roc_auc": roc_auc(y[test_mask], p_test),
        "test_average_precision": average_precision(y[test_mask], p_test),
        "test_brier": float(np.mean((p_test - y[test_mask]) ** 2)),
        "test_at_0.5": metrics_at_threshold(y[test_mask], p_test, 0.5),
        "test_at_tuned": metrics_at_threshold(y[test_mask], p_test, best_th),
        "top1": top_k_capture(y[test_mask], p_test, 0.01),
        "top5": top_k_capture(y[test_mask], p_test, 0.05),
        "top10": top_k_capture(y[test_mask], p_test, 0.10),
        "demo_year": DEMO_YEAR,
        "demo_rows": int(demo_mask.sum()), "demo_positives": int(y[demo_mask].sum()),
        "demo_roc_auc": roc_auc(y[demo_mask], p_demo),
        "demo_average_precision": average_precision(y[demo_mask], p_demo),
        "demo_top5": top_k_capture(y[demo_mask], p_demo, 0.05),
        "test_label": "has_public_exploit",
    }
    (DATA_PROCESSED / "final_metrics.json").write_text(
        json.dumps(final_metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    test_df.to_csv(DATA_PROCESSED / "test_predictions.csv", index=False, encoding="utf-8-sig")
    demo_df.to_csv(DATA_PROCESSED / "demo_predictions_2026.csv", index=False, encoding="utf-8-sig")

    # Feature importance of the final model.
    if best_name == "forest":
        imp = final_model.feature_importances_
    elif best_name == "tree":
        imp = final_model.feature_importances_
    else:
        imp = np.abs(final_model.coef_)
    fi = pd.DataFrame({"feature": feature_names, "importance": imp}).sort_values("importance", ascending=False)
    fi.to_csv(DATA_PROCESSED / "feature_importance.csv", index=False, encoding="utf-8-sig")

    # Tool recommendations for the temporal test set.
    rec_rows = []
    coverage_rows = []
    test_eval = df.loc[test_mask].copy()
    for idx, row in test_eval.iterrows():
        recs = recommend_tools(row, rules_train, cats, top_n=3)
        if recs:
            rec_rows.append({
                "cve": row["cve"], "year": int(row["year"]), "vendor": row["vendor"],
                "device_type": row["device_type"], "cwe": row["cwe"],
                "observed_tools": row["observed_tools"],
                "recommended": "；".join(f"{r['tool']}({r['confidence']:.2f})" for r in recs),
            })
            coverage_rows.append((row, recs))
    rec_df = pd.DataFrame(rec_rows)
    rec_df.to_csv(DATA_PROCESSED / "tool_recommendations_test.csv", index=False, encoding="utf-8-sig")

    # Recommendation hit rate on test CVEs that have observed tools and at least one rule.
    hit_den = 0
    hit_num = 0
    for row, recs in coverage_rows:
        if pd.isna(row["observed_tools"]) or not str(row["observed_tools"]).strip():
            continue
        actual = set(str(row["observed_tools"]).split("；"))
        # Compare at the broad resource/tool-family level.
        hit_den += 1
        rec_names = {r["tool"] for r in recs}
        if rec_names & actual:
            hit_num += 1
    rec_metrics = {
        "test_cves": int(test_mask.sum()),
        "cves_with_recommendation": int(len(rec_df)),
        "coverage": float(len(rec_df) / max(1, test_mask.sum())),
        "test_cves_with_observed_tools": int(test_eval["observed_tools"].notna().sum()),
        "hit_denominator": hit_den, "hit_count": hit_num,
        "hit_rate": float(hit_num / hit_den) if hit_den else None,
    }
    (DATA_PROCESSED / "recommendation_metrics.json").write_text(
        json.dumps(rec_metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # Warning cards for the post-evaluation year 2026: a high-risk true
    # positive, a high-scoring surveillance candidate without a public PoC yet,
    # a missed public-PoC case and one middle case.
    # Restrict the demonstration to CVD identifiers issued in 2026 so that an
    # old CVE re-published for a new product is not presented as a new flaw.
    t26 = demo_df[demo_df["cve"].str.startswith(f"CVE-{DEMO_YEAR}-")].copy()
    t26 = t26.sort_values("p_risk", ascending=False)
    chosen = []
    pos = t26[t26["has_public_exploit"] & (t26["p_risk"] >= np.quantile(p_demo, 0.80))]
    if len(pos):
        chosen.append(pos.iloc[0])
    neg = t26[(~t26["has_public_exploit"])]
    if len(neg):
        chosen.append(neg.iloc[0])
    missed = t26[t26["has_public_exploit"]].tail(1)
    if len(missed):
        chosen.append(missed.iloc[0])
    mid = t26[~t26["cve"].isin([x["cve"] for x in chosen])]
    if len(mid):
        chosen.append(mid.iloc[len(mid) // 2])
    case_rows = []
    for _, row in pd.DataFrame(chosen).drop_duplicates("cve").iterrows():
        recs = recommend_tools(row, rules_train, cats, top_n=3)
        case_rows.append({
            "cve": row["cve"], "year": int(row["year"]), "title": row["title"],
            "vendor": row["vendor"], "product": row["product"], "device_type": row["device_type"],
            "cwe": row["cwe"], "cvss": row["cvss"], "cvss_level": row["cvss_level"],
            "p_risk": row["p_risk"], "risk_level": row["risk_level"],
            "alert_level": row["alert_level"],
            "actual_public_exploit": bool(row["has_public_exploit"]),
            "actual_exploited": bool(row["is_exploited"]), "is_kev": bool(row["is_kev"]),
            "observed_tools": row["observed_tools"], "candidate_tools": row["candidate_tools"],
            "recommended": "；".join(f"{r['tool']}({r['confidence']:.2f})" for r in recs),
            "recommendation_detail": json.dumps(recs, ensure_ascii=False),
        })
    pd.DataFrame(case_rows).to_csv(DATA_PROCESSED / "warning_cases.csv", index=False, encoding="utf-8-sig")

    # Descriptive statistics for charts and the dashboard.
    yearly = df.groupby("year").agg(total=("cve", "size"), exploited=("is_exploited", "sum"),
                                    public_exploit=("has_public_exploit", "sum"),
                                    kev=("is_kev", "sum"),
                                    observed=("observed_tools", lambda s: s.notna().sum())).reset_index()
    yearly.to_csv(DATA_PROCESSED / "yearly_stats.csv", index=False, encoding="utf-8-sig")
    device_stats = df["device_type"].value_counts().rename_axis("device_type").reset_index(name="count")
    device_stats.to_csv(DATA_PROCESSED / "device_stats.csv", index=False, encoding="utf-8-sig")
    cwe_stats = df["cwe"].value_counts().head(15).rename_axis("cwe").reset_index(name="count")
    cwe_stats.to_csv(DATA_PROCESSED / "cwe_stats.csv", index=False, encoding="utf-8-sig")

    # Compact summary used by charts and the dashboard.
    summary = {
        "rows": int(len(df)),
        "train": int(train_mask.sum()), "train_pos": int(y[train_mask].sum()),
        "test": int(test_mask.sum()), "test_pos": int(y[test_mask].sum()),
        "cv": cv_table.to_dict(orient="records"),
        "final": final_metrics,
        "rec": rec_metrics,
        "rules_all": {
            "transactions": len(tx_all),
            "frequent_itemsets": {str(k): len(v) for k, v in levels_all.items()},
            "rules": len(rules_all), "feature_only_rules": len(rules_all_feature),
        },
        "rules_train": {
            "transactions": len(tx_train),
            "frequent_itemsets": {str(k): len(v) for k, v in levels_train.items()},
            "rules": len(rules_train),
            "feature_only_rules": len([r for r in rules_train if not any(x.startswith("工具:") for x in r["antecedent"])]),
        },
        "top_rules": rule_table(rules_all_feature, 15).to_dict(orient="records"),
        "top_rules_train": rule_table(rules_train, 15).to_dict(orient="records"),
        "cases": case_rows,
    }
    (DATA_PROCESSED / "analysis_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2, default=float), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2, default=float)[:8000])
    print("DONE")


if __name__ == "__main__":
    main()
