# Architecture

```text
CISA ICS-CERT / CSAF ─┐
ICS Advisory Project ─┤
CISA KEV ─────────────┼─> collect.py ─> data/raw/ ─> preprocess.py
Exploit-DB ───────────┤                                   │
Metasploit ───────────┤                                   v
MITRE ATT&CK for ICS ─┘                         data/processed/*.csv
                                                         │
                    ┌────────────────────────────────────┼─────────────────────────┐
                    v                                    v                         v
                apriori.py                          analysis.py                 warning.py
           association rules                 features + 3 models          single-CVE evidence card
                    │                                    │
                    └──────────────────┬─────────────────┘
                                       v
                          data/processed/analysis_summary.json
                          data/processed/test_predictions.csv
                          data/processed/tool_recommendations_test.csv
                                       │
                         ┌─────────────┴─────────────┐
                         v                           v
                     charts.py                 dashboard.py
                 output/figures/           output/dashboard.json
                                           output/dashboard.html
                                                   │
                                                   v
                                         dashboard_data.json
                                                   │
                                                   v
                                      Windows native dashboard
```

## Modules

| File | Responsibility |
|---|---|
| `src/config.py` | Repository paths, device keyword rules, CWE groups |
| `src/collect.py` | Download public snapshots |
| `src/preprocess.py` | Normalize, deduplicate, extract CVE-level features and tool labels |
| `src/apriori.py` | Apriori frequent itemsets and association rules |
| `src/models.py` | Logistic regression, CART, random forest and ranking/classification metrics |
| `src/analysis.py` | Feature matrix, cross-validation, temporal test, alert levels, tool recommendation |
| `src/warning.py` | One-CVE explanation card |
| `src/charts.py` | PNG analysis figures |
| `src/dashboard.py` | Static HTML dashboard and JSON consumed by the native dashboard |
| `scripts/run_pipeline.py` | End-to-end orchestration |
| `desktop/*.cs` | Optional WinForms launcher and native dashboard |

## Design choices

- The model implementations live in this repository intentionally; the project does not depend on scikit-learn.
- Analysis writes deterministic intermediate tables to `data/processed/`, making each stage independently inspectable.
- Dashboard code only reads analysis outputs; it does not fit models again.
- Raw data is kept out of Git; processed data is small enough to ship as a snapshot.
- The desktop launcher is optional. It requires the analysis output and Python at runtime, but no prebuilt binary is committed.
