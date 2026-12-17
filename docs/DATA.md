# Data Notes

## Sources

| Source | Used for |
|---|---|
| CISA ICS-CERT / CSAF | ICS advisories, CVE identifiers, CWE/CVSS/product context |
| ICS Advisory Project | Additional structured ICS advisory records |
| CISA KEV | Known exploited vulnerability evidence |
| Exploit-DB | Public exploit code evidence and tool type |
| Metasploit Framework | Public module evidence and tool type |
| MITRE ATT&CK for ICS | Attack event/context records |

All sources are public. This repository does not perform scanning, exploitation or any active testing against targets.

## Repository data

- `data/processed/` contains a processed snapshot used by the analysis and dashboard. It is included so the Python pipeline can run without re-downloading hundreds of megabytes.
- `data/raw/` is intentionally empty in Git. It is populated by:

```powershell
python src/collect.py --download
```

- Raw snapshots are large and should stay outside Git. If you re-run collection, keep the checksums/date of the download in your own notes or a data-version file.

## Label definitions

- `has_public_exploit`: whether the CVE has an exact public exploit/module mapping in Exploit-DB or Metasploit at the snapshot date. This is the supervised target.
- `is_kev`: whether the CVE appears in CISA KEV. KEV is not used as a model training label; it is an override/evidence signal at alert time.
- `observed_tools`: tool types supported by public evidence.
- `candidate_tools`: inferred candidates from CWE/device/protocol knowledge. These are not training labels.

## Time boundaries

- Training: 2010–2023.
- Temporal test: 2024–2025.
- 2026: demonstration only; exploit labels are still maturing and are subject to distribution drift.

## Known limitations

- Advisory titles are not a complete device inventory; device type extraction is heuristic.
- Exploit-DB/Metasploit coverage is biased toward tools with public indexing.
- Some CVEs lack complete CVSS, CWE or product metadata.
- Public sources may have duplicate or revised advisories; deduplication is done by CVE key where possible.
