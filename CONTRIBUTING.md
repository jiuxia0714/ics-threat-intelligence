# Contributing

Thanks for considering a contribution.

## Development setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
pytest -q
```

## Guidelines

- Keep the public-data-only and defensive-use scope.
- Do not add active scanning, exploitation or credential-harvesting code.
- Add tests for behavior changes in `src/`.
- Keep generated output out of Git. Run `python scripts/run_pipeline.py` to regenerate it locally.
- If you change the data schema, update `docs/DATA.md` and the dashboard JSON contract.
- Do not commit large raw datasets, model binaries, Word/PDF/PPT submissions or personal machine paths.

## Pull requests

Describe the change, the data or model implication, and the tests you ran. For model changes, include temporal validation results, not only random-split metrics.
