import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import dashboard  # noqa: E402


def test_dashboard_contract():
    dashboard.main()
    data = json.loads((ROOT / "output" / "dashboard_data.json").read_text(encoding="utf-8"))

    assert data["kpis"]
    assert data["kpis"][0]["value"] == f"{data['counts']['cves']:,}"
    assert data["vuln_profile"]["total"] == data["counts"]["cves"]
    assert data["counts"]["cves"] > 0
    assert data["all_rules"]
    assert data["top_risks"]
    assert data["model_eval"]["test"]["roc_auc"] > 0
    assert "cwe_top" in data["vuln_profile"]
