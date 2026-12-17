# Data

- `processed/` is the included public-intelligence snapshot. It lets you run analysis and the dashboard without downloading raw archives.
- `raw/` is intentionally empty. Populate it with:

```powershell
python src/collect.py --download
```

Raw snapshots are large and are ignored by Git. Do not commit downloaded archives or vendor-provided confidential data.

See [../docs/DATA.md](../docs/DATA.md) for sources, label definitions and known limitations.
