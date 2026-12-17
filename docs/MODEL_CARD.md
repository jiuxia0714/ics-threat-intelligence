# Model Card — ICS Vulnerability Risk Ranking

## Intended use

Prioritize industrial-control-system CVEs for further analyst review using public vulnerability intelligence, association rules and historical exploit evidence.

The output is a **relative ranking score**. It is not proof that a vulnerability will be exploited in a specific environment.

## Out of scope

- Real-time scanning or active exploitation.
- Asset discovery or network fingerprinting.
- Automated patching, isolation or incident response.
- Legal or compliance decisions.
- Claims about unknown zero-day exploitation.

## Target

`has_public_exploit`: 1 when the CVE has an exact public exploit or module mapping in Exploit-DB or Metasploit at the snapshot date; 0 otherwise.

## Models

- Logistic regression (interpretable linear baseline).
- CART decision tree.
- Random forest (final ranking model).
- Apriori association rules for tool-type associations.

The implementations are self-contained in `src/models.py` and `src/apriori.py`; no scikit-learn dependency is used.

## Evaluation

- Training: 2010–2023; 5-fold cross-validation.
- Temporal test: 2024–2025.
- 2026: demo only; labels are immature.
- Metrics: ROC-AUC, average precision (AP), Brier score, precision/recall at a tuned threshold, Top-k recall.

Current snapshot headline: temporal-test AUC ≈ 0.806, AP ≈ 0.068, Top 5% recall ≈ 28.3%, 113 red alerts out of 3,769 test CVEs.

## Label and evidence policy

- KEV is not a training target; it is a deterministic upgrade signal at alert time.
- Tool labels from exact Ex/DB and Metasploit matches are treated as evidence; inferred candidates are separate.
- Red/orange/yellow/blue alert levels are derived from a tuned score threshold and training-period cutoffs.
- A KEV match upgrades an alert to red.

## Limitations and risks

- Public exploit coverage is incomplete and changing.
- Device types are inferred from title text and may be wrong.
- 2026 drift is visible: the demo AUC is materially lower than the 2024–2025 test.
- The model can rank a vulnerability high even when no public exploit exists; the score is not a forecast of a specific exploit.
- Distribution shift, advisory revisions and missing metadata can change rankings.

## Human oversight

Analysts should verify affected product/version, exposure, compensating controls and vendor remediation before acting. Keep a review log and feed analyst dispositions back into future evaluation.
