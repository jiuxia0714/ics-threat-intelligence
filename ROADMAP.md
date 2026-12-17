# Roadmap / Upgrade Ideas

This repository is a research prototype. The items below are ordered by expected value for a real defensive workflow.

## P0 — correctness and reproducibility

- [ ] Add rolling-origin backtests (train through year N, test on N+1) instead of a single 2024–2025 split.
- [ ] Track dataset versions and snapshots with checksums; record source URLs and retrieval dates per run.
- [ ] Add end-to-end tests for `preprocess -> analysis -> dashboard` and deterministic seeds.
- [ ] Calibrate model probabilities (isotonic/Platt) and compute calibration curves and Brier score by year.
- [ ] Add per-year and per-device-type error analysis; flag distribution drift explicitly.

## P1 — model and features

- [ ] Compare against gradient-boosted trees and a simple rule baseline; keep a stable, versioned baseline.
- [ ] Add cost-sensitive thresholds based on analyst capacity instead of one global threshold.
- [ ] Add EPSS, CISA KEV timeline, vendor advisory recency and “exploit maturity” features when available.
- [ ] Improve device classification beyond title keywords using product taxonomy and manual validation.
- [ ] Explore temporal features (time since advisory, time since CVE publication, patch availability).
- [ ] Learn tool associations jointly rather than only via Apriori; evaluate rule stability across time folds.

## P1 — explainability and analyst workflow

- [ ] Add SHAP or permutation importance for the selected model.
- [ ] Make every alert explainable with evidence links: KEV, Exploit-DB, Metasploit, advisory, CWE and rule path.
- [ ] Integrate an asset inventory: only rank CVEs that match deployed vendors/products/versions.
- [ ] Add alert deduplication, suppression windows and analyst disposition reasons.
- [ ] Export CSV/JSON/STIX-like payloads for SIEM, SOAR and ticketing systems.

## P2 — operations and delivery

- [ ] Package the analysis as an installable CLI or FastAPI service with structured logging.
- [ ] Add a scheduled refresh job with incremental downloads and snapshot retention.
- [ ] Add authentication, RBAC and audit logging before exposing any web UI.
- [ ] Ship GitHub Releases for the Windows launcher and publish a signed binary.
- [ ] Add Docker image for the API/service components.
- [ ] Add metrics/observability for data freshness, rule count, alert volume and drift.

## P2 — data expansion

- [ ] Add NVD/CVE JSON 2.0, CWE definitions, vendor PSIRTs and CISA advisories with revision history.
- [ ] Add ICS protocol and network exposure context (for example Modbus, OPC UA, PROFINET).
- [ ] Add exploit maturity and patch status from vendor bulletins.
- [ ] Build a reviewed tool knowledge base instead of relying only on title/CWE heuristics.

## P3 — product/UI

- [ ] Move the native dashboard to an optional web UI while keeping the WinForms offline mode.
- [ ] Add filtering by vendor, device type, CWE, year, KEV and alert level.
- [ ] Add search and comparison across CVEs.
- [ ] Add a snapshot export feature that can generate outputs on demand (do not commit generated examples).

## Design guardrails

- Public data only; no active scanning or unauthorized exploitation.
- Model score is a ranking signal, not proof of exploitability.
- Keep deterministic, versioned outputs so analysts can reproduce an alert.
- Prefer simple, auditable rules before adding opaque models.

## Already implemented in this repository

- Clean separation of analysis, dashboard data and static HTML output.
- Native Windows dashboard with clickable navigation.
- Dynamic sidebar metrics from `data/processed/analysis_summary.json`.
- Startup dependency check and automatic installer helper for the desktop launcher.
- Basic pytest suite and GitHub Actions CI.
