"""Build the structured ICS threat-intelligence tables from public sources.

The heavy raw archives are only needed by the optional collection step.  The
processed CSV files written here are the reproducible input of the analysis.
"""
from __future__ import annotations

import json
import math
import re
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

from config import (CWE_GROUPS, CWE_NAMES, DATA_PROCESSED, DATA_RAW, DEVICE_RULES, FIGURES,
                    OUTPUT, ROOT)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------
def read_zip_member(zip_path: Path, pattern: str | None = None):
    """Return a ZipFile and the first member matching *pattern*."""
    zf = zipfile.ZipFile(zip_path)
    names = zf.namelist()
    if pattern:
        names = [n for n in names if re.search(pattern, n)]
    return zf, names


def load_csaf(zip_path: Path) -> pd.DataFrame:
    zf, names = read_zip_member(zip_path, r"/csaf_files/OT/white/\d{4}/[^/]+\.json$")
    rows = []
    for name in names:
        try:
            doc = json.load(zf.open(name))
        except Exception:
            continue
        advisory = Path(name).stem.upper()
        year = int(re.search(r"/white/(\d{4})/", name).group(1))
        title = doc.get("document", {}).get("title", "")
        for vuln in doc.get("vulnerabilities", []):
            cve = (vuln.get("cve") or "").upper()
            if not cve:
                continue
            cwe = (vuln.get("cwe") or {}).get("id") or "CWE-NA"
            cvss = {}
            for score in vuln.get("scores", []) or []:
                for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                    if key in score:
                        cvss = score[key]
                        break
                if cvss:
                    break
            notes = vuln.get("notes", []) or []
            description = " ".join(
                n.get("text", "") for n in notes if n.get("category") == "description"
            )
            refs = " ".join(r.get("summary", "") for r in vuln.get("references", []) or [])
            rows.append(
                {
                    "advisory": advisory,
                    "year": year,
                    "cve": cve,
                    "cwe": cwe,
                    "title": title,
                    "description": description[:2000],
                    "refs": refs[:1000],
                    "score": cvss.get("baseScore"),
                    "severity": (cvss.get("baseSeverity") or "").upper() or None,
                    "attack_vector": cvss.get("attackVector"),
                    "attack_complexity": cvss.get("attackComplexity"),
                    "privileges_required": cvss.get("privilegesRequired"),
                    "user_interaction": cvss.get("userInteraction"),
                }
            )
    return pd.DataFrame(rows).drop_duplicates(["advisory", "cve"])


def load_advisories(path: Path) -> pd.DataFrame:
    adv = pd.read_csv(path, low_memory=False)
    adv["advisory"] = adv["ICS-CERT_Number"].astype(str).str.upper()
    adv["year"] = pd.to_numeric(adv["Year"], errors="coerce").astype("Int64")
    adv["vendor"] = adv["Vendor"].fillna("Unknown").astype(str).str.strip()
    adv["product"] = adv["Product"].fillna("Unknown").astype(str).str.strip()
    adv["sector"] = (
        adv["Critical_Infrastructure_Sector"].fillna("Unknown").astype(str).str.split(";").str[0].str.strip()
    )
    adv["products_affected"] = adv["Products_Affected"].fillna("").astype(str)
    return adv


def classify_device(text: str) -> str:
    t = (text or "").lower()
    for label, keywords in DEVICE_RULES:
        if any(k in t for k in keywords):
            return label
    return "其他"


def cwe_group(cwe: str) -> str:
    num = str(cwe).replace("CWE-", "").strip()
    for group, nums in CWE_GROUPS.items():
        if num in nums:
            return group
    return "其他"


def level_from_score(score, severity) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        s = None
    if s is not None:
        if s >= 9.0:
            return "CRITICAL"
        if s >= 7.0:
            return "HIGH"
        if s >= 4.0:
            return "MEDIUM"
        return "LOW"
    return (str(severity).upper() if severity else "UNKNOWN")


def extract_tool_maps(edb: pd.DataFrame, msf_zip: Path):
    edb = edb.copy()
    edb["cve_list"] = edb["codes"].fillna("").str.findall(CVE_RE)
    edb_map: dict[str, set] = {}
    for _, row in edb.iterrows():
        for cve in row["cve_list"]:
            edb_map.setdefault(cve, set()).add(str(row["type"]))
    msf_map: dict[str, list] = {}
    zf = zipfile.ZipFile(msf_zip)
    for name in zf.namelist():
        if "/modules/exploits/" in name and name.endswith(".rb"):
            text = zf.read(name).decode("utf-8", "ignore")
            for cve in set(CVE_RE.findall(text)):
                msf_map.setdefault(cve, []).append(name.split("/modules/")[1])
    return edb_map, msf_map


TOOL_EVIDENCE = {
    "Metasploit": ("实证", "Rapid7 Metasploit 模块命中该 CVE"),
    "Exploit-DB Web": ("实证", "Exploit-DB 收录该 CVE 的 Web 应用利用代码"),
    "Exploit-DB 远程": ("实证", "Exploit-DB 收录该 CVE 的远程利用代码"),
    "Exploit-DB 本地": ("实证", "Exploit-DB 收录该 CVE 的本地利用代码"),
    "Exploit-DB DoS": ("实证", "Exploit-DB 收录该 CVE 的拒绝服务利用代码"),
    "Exploit-DB 硬件": ("实证", "Exploit-DB 收录该 CVE 的硬件利用代码"),
    "Exploit-DB 其他": ("实证", "Exploit-DB 收录该 CVE 的利用代码"),
    "Burp Suite": ("推断", "Web 类 CWE 的通用测试与利用承载工具"),
    "sqlmap": ("推断", "SQL 注入类 CWE 的自动化利用工具"),
    "Commix": ("推断", "命令注入类 CWE 的自动化利用工具"),
    "pwntools": ("推断", "二进制与内存破坏类漏洞的利用开发工具"),
    "Hydra": ("推断", "认证绕过与弱口令类漏洞的凭据测试工具"),
    "hping3": ("推断", "资源耗尽类漏洞的网络压力测试工具"),
    "PLCScan": ("推断", "PLC/RTU 设备的协议发现与资产探测工具"),
    "s7scan": ("推断", "西门子 S7 设备的 S7 协议探测工具"),
    "modbus-cli": ("推断", "Modbus 设备的寄存器读写与调试工具"),
}

EDB_TYPE_TOOL = {
    "webapps": "Exploit-DB Web",
    "remote": "Exploit-DB 远程",
    "local": "Exploit-DB 本地",
    "dos": "Exploit-DB DoS",
    "hardware": "Exploit-DB 硬件",
}

WEB_CWES = {"79", "80", "83", "87", "89", "94", "22", "352", "434", "611", "918", "601", "74", "116", "564", "639"}
MEMORY_CWES = {"119", "120", "121", "122", "125", "787", "416", "476", "193", "190", "191", "843", "170", "805", "822", "824", "908"}
AUTH_CWES = {"287", "306", "798", "522", "269", "284", "620", "639", "862", "863"}
DOS_CWES = {"400", "770", "835", "401", "404", "405", "1333"}
COMMAND_CWES = {"77", "78", "88"}
SQL_CWES = {"89"}


def candidate_tools(cwe: str, device: str, vendor: str, text: str) -> set[str]:
    num = str(cwe).replace("CWE-", "").strip()
    lower = (text or "").lower()
    tools: set[str] = set()
    if num in WEB_CWES:
        tools.add("Burp Suite")
    if num in SQL_CWES:
        tools.add("sqlmap")
    if num in COMMAND_CWES:
        tools.add("Commix")
    if num in MEMORY_CWES:
        tools.add("pwntools")
    if num in AUTH_CWES:
        tools.add("Hydra")
    if num in DOS_CWES:
        tools.add("hping3")
    if device in {"PLC", "RTU/保护装置", "网络设备/网关"}:
        tools.add("PLCScan")
    if "siemens" in (vendor or "").lower() or any(k in lower for k in ("simatic", "s7-1200", "s7-1500", "s7-300", "s7-400")):
        tools.add("s7scan")
    if "modbus" in lower:
        tools.add("modbus-cli")
    return tools


def parse_attack_events(zip_path: Path) -> pd.DataFrame:
    zf = zipfile.ZipFile(zip_path)
    candidates = sorted(
        [n for n in zf.namelist() if re.search(r"/ics-attack/ics-attack-[\d.]+\.json$", n)],
        key=lambda x: [int(p) for p in re.search(r"ics-attack-([\d.]+)\.json$", x).group(1).split(".")],
    )
    bundle = json.load(zf.open(candidates[-1]))
    objs = {o["id"]: o for o in bundle["objects"]}
    relationships = [o for o in bundle["objects"] if o["type"] == "relationship"]
    used = {}
    for rel in relationships:
        if rel.get("relationship_type") not in {"uses", "targets"}:
            continue
        src, dst = rel.get("source_ref"), rel.get("target_ref")
        if src and dst:
            used.setdefault(src, []).append(dst)
    rows = []
    for obj in bundle["objects"]:
        if obj["type"] != "campaign":
            continue
        software, techniques = set(), set()
        for dst in used.get(obj["id"], []):
            target = objs.get(dst, {})
            if target.get("type") in {"malware", "tool"}:
                software.add(target.get("name", ""))
            elif target.get("type") == "attack-pattern":
                techniques.add(target.get("name", ""))
        rows.append(
            {
                "campaign": obj.get("name", ""),
                "first_seen": (obj.get("first_seen") or "")[:10],
                "software": "；".join(sorted(x for x in software if x)),
                "techniques": "；".join(sorted(x for x in techniques if x)),
                "description": re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", obj.get("description", "")),
            }
        )
    out = pd.DataFrame(rows).drop_duplicates("campaign").sort_values("first_seen")
    return out.reset_index(drop=True)


# ---------------------------------------------------------------------------
# Main construction
# ---------------------------------------------------------------------------
def build_cve_table(csaf: pd.DataFrame, advisories: pd.DataFrame, kev: dict,
                    edb_map: dict, msf_map: dict) -> pd.DataFrame:
    adv_cols = advisories[["advisory", "vendor", "product", "sector", "products_affected", "year"]].copy()
    adv_cols = adv_cols.rename(columns={"year": "advisory_year"})
    df = csaf.merge(adv_cols, on="advisory", how="left")
    df["vendor"] = df["vendor"].fillna("Unknown")
    df["product"] = df["product"].fillna("Unknown")
    df["sector"] = df["sector"].fillna("Unknown")
    df["products_affected"] = df["products_affected"].fillna("")
    df["search_text"] = (
        df["title"].fillna("") + " " + df["product"].fillna("") + " " + df["description"].fillna("")
    )
    df["device_type"] = df["search_text"].map(classify_device)
    df["cvss_level"] = [level_from_score(s, sev) for s, sev in zip(df["score"], df["severity"])]
    df["cwe_group"] = df["cwe"].map(cwe_group)

    # Number of CVEs in the advisory, computed before deduplication.
    per_adv = csaf.groupby("advisory")["cve"].nunique().to_dict()
    df["advisory_cve_count"] = df["advisory"].map(per_adv).fillna(1).astype(int)

    # One row per CVE.  Earliest year is the disclosure year; the most recent
    # advisory supplies the descriptive fields and the highest CVSS supplies
    # the severity feature.
    records = []
    kev_by_cve = {v["cveID"]: v for v in kev.get("vulnerabilities", [])}
    for cve, g in df.groupby("cve", sort=False):
        g = g.sort_values("year")
        latest = g.iloc[-1]
        first_year = int(g["year"].min())
        score = pd.to_numeric(g["score"], errors="coerce").max()
        if pd.notna(score):
            sev = g.loc[pd.to_numeric(g["score"], errors="coerce") == score, "severity"].dropna()
            sev = sev.iloc[0] if len(sev) else latest.get("severity")
        else:
            sev = latest.get("severity")
        cwe = g["cwe"].value_counts().index[0]
        # Prefer the CWE of the latest record when it occurs at least twice.
        if g["cwe"].value_counts().iloc[0] == 1:
            cwe = latest["cwe"]
        vector = next((x for x in g["attack_vector"].tolist()[::-1] if isinstance(x, str) and x), None)
        privilege = next((x for x in g["privileges_required"].tolist()[::-1] if isinstance(x, str) and x), None)
        interaction = next((x for x in g["user_interaction"].tolist()[::-1] if isinstance(x, str) and x), None)
        desc = g.loc[g["description"].fillna("").str.len().idxmax(), "description"] if len(g) else ""
        desc = desc or ""
        text = latest["search_text"]
        lower = text.lower()
        edb_types = edb_map.get(cve, set())
        msf_modules = msf_map.get(cve, [])
        observed = {EDB_TYPE_TOOL.get(t, "Exploit-DB 其他") for t in edb_types}
        if msf_modules:
            observed.add("Metasploit")
        inferred = candidate_tools(cwe, latest["device_type"], latest["vendor"], text)
        kev_rec = kev_by_cve.get(cve)
        records.append(
            {
                "cve": cve,
                "year": first_year,
                "title": latest["title"],
                "vendor": latest["vendor"],
                "product": latest["product"],
                "device_type": latest["device_type"],
                "sector": latest["sector"],
                "cwe": cwe,
                "cwe_group": cwe_group(cwe),
                "cwe_name": CWE_NAMES.get(str(cwe).replace("CWE-", ""), "未归类"),
                "cvss": round(float(score), 1) if pd.notna(score) else np.nan,
                "severity": (str(sev).upper() if isinstance(sev, str) and sev else "UNKNOWN"),
                "cvss_level": level_from_score(score, sev),
                "attack_vector": vector or "UNKNOWN",
                "privileges_required": privilege or "UNKNOWN",
                "user_interaction": interaction or "UNKNOWN",
                "description": desc[:2000],
                "description_len": len(desc),
                "advisory_count": int(g["advisory"].nunique()),
                "advisory_ids": "；".join(sorted(g["advisory"].unique())[:5]),
                "advisory_cve_count": int(g["advisory_cve_count"].max()),
                "affected_product_count": int(g["products_affected"].nunique()),
                "edb_types": "；".join(sorted(edb_types)),
                "edb_count": len(edb_types),
                "msf_count": len(msf_modules),
                "is_kev": bool(kev_rec),
                "known_ransomware": bool(kev_rec and kev_rec.get("knownRansomwareCampaignUse") == "Known"),
                "observed_tools": "；".join(sorted(observed)),
                "candidate_tools": "；".join(sorted(inferred)),
                "is_exploited": bool(observed or kev_rec),
                "has_public_exploit": bool(edb_types or msf_modules),
                "web_keyword": int(any(k in lower for k in ("web", "http", "https", "interface", "browser"))),
                "remote_keyword": int(any(k in lower for k in ("remote", "network", "unauthenticated"))),
                "auth_keyword": int(any(k in lower for k in ("auth", "login", "credential", "password"))),
                "dos_keyword": int(any(k in lower for k in ("denial of service", "denial-of-service", "dos"))),
                "rce_keyword": int(any(k in lower for k in ("remote code", "code execution", "execute arbitrary", "arbitrary code"))),
                "memory_keyword": int(any(k in lower for k in ("buffer", "overflow", "out-of-bounds", "use-after-free", "memory"))),
                "created_from_csaf": True,
            }
        )
    out = pd.DataFrame(records)
    out["year_bucket"] = pd.cut(
        out["year"], bins=[2009, 2014, 2019, 2023, 2026], labels=["2010-2014", "2015-2019", "2020-2023", "2024-2026"]
    ).astype(str)
    return out.sort_values(["year", "cve"]).reset_index(drop=True)


def build_advisory_table(advisories: pd.DataFrame, csaf: pd.DataFrame) -> pd.DataFrame:
    counts = csaf.groupby("advisory")["cve"].nunique().rename("cve_count").reset_index()
    out = advisories.merge(counts, on="advisory", how="left")
    out["cve_count"] = out["cve_count"].fillna(0).astype(int)
    out["device_type"] = (out["title"] if "title" in out.columns else out["ICS-CERT_Advisory_Title"]).fillna("").astype(str)
    # The ICS-Advisory-Project table has no title column named "title".
    out["device_type"] = (
        out["ICS-CERT_Advisory_Title"].fillna("") + " " + out["product"].fillna("")
    ).map(classify_device)
    out = out.rename(columns={"ICS-CERT_Number": "advisory_id", "ICS-CERT_Advisory_Title": "advisory_title"})
    keep = ["advisory_id", "advisory_title", "year", "vendor", "product", "device_type", "sector",
            "CVE_Number", "cve_count", "Cumulative_CVSS", "CVSS_Severity", "CWE_Number"]
    return out[keep].sort_values(["year", "advisory_id"]).reset_index(drop=True)


def write_tool_kb():
    kb = []
    for tool, (evidence, basis) in TOOL_EVIDENCE.items():
        kb.append({"tool": tool, "evidence": evidence, "basis": basis})
    pd.DataFrame(kb).to_csv(DATA_PROCESSED / "tool_knowledge_base.csv", index=False, encoding="utf-8-sig")


def main():
    csaf_path = DATA_RAW / "csaf_develop.zip"
    adv_path = DATA_RAW / "ics_advisory_master.csv"
    kev_path = DATA_RAW / "kev.json"
    edb_path = DATA_RAW / "exploitdb.csv"
    msf_path = DATA_RAW / "msf.zip"
    attack_path = DATA_RAW / "attack_stix.zip"

    csaf = load_csaf(csaf_path)
    advisories = load_advisories(adv_path)
    kev = json.loads(kev_path.read_text(encoding="utf-8"))
    edb = pd.read_csv(edb_path, low_memory=False)
    edb_map, msf_map = extract_tool_maps(edb, msf_path)
    cve_table = build_cve_table(csaf, advisories, kev, edb_map, msf_map)
    advisory_table = build_advisory_table(advisories, csaf)
    events = parse_attack_events(attack_path)
    cve_table.to_csv(DATA_PROCESSED / "cve_intelligence.csv", index=False, encoding="utf-8-sig")
    advisory_table.to_csv(DATA_PROCESSED / "advisory_intelligence.csv", index=False, encoding="utf-8-sig")
    events.to_csv(DATA_PROCESSED / "attack_events.csv", index=False, encoding="utf-8-sig")
    write_tool_kb()

    summary = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "advisories": int(len(advisory_table)),
        "advisories_with_cve": int((advisory_table["cve_count"] > 0).sum()),
        "unique_cves": int(len(cve_table)),
        "cve_years": [int(cve_table["year"].min()), int(cve_table["year"].max())],
        "cves_with_cvss": int(cve_table["cvss"].notna().sum()),
        "cves_with_attack_vector": int((cve_table["attack_vector"] != "UNKNOWN").sum()),
        "cves_with_public_exploit": int(cve_table["has_public_exploit"].sum()),
        "cves_with_observed_tool": int((cve_table["observed_tools"] != "").sum()),
        "cves_in_kev": int(cve_table["is_kev"].sum()),
        "cves_with_exploit_evidence": int(cve_table["is_exploited"].sum()),
        "cves_with_ransomware": int(cve_table["known_ransomware"].sum()),
        "observed_tool_cves": int((cve_table["observed_tools"] != "").sum()),
        "attack_events": int(len(events)),
        "tool_labels": int(len(TOOL_EVIDENCE)),
    }
    (DATA_PROCESSED / "dataset_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("device types:\n", cve_table["device_type"].value_counts())
    print("observed tool distribution:\n", Counter(t for s in cve_table["observed_tools"] if s for t in s.split("；")).most_common())
    print("events:\n", events[["campaign", "first_seen", "software"]].to_string(index=False))


if __name__ == "__main__":
    main()
