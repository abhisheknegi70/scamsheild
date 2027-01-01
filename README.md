# ScamShield AI

*Think before you click. Verify before you trust.*

An academic capstone (PBL) prototype that assesses whether a suspicious message or link may be a scam, explains why using evidence tied to the input, and suggests what to do next. **It is a research prototype, not a substitute for your bank, the police or official advisories.**

Status: **milestones 3.1 and 3.3**: a rules-only baseline (v0) with API, evaluation harness and Streamlit UI. **No ML model yet. No performance numbers yet:** the rules are unvalidated hypotheses until the labelled dataset exists (see `docs/labelling_guidelines.md`).

## Setup
Requires [uv](https://docs.astral.sh/uv/). Python 3.12 is pinned in `.python-version`.

```powershell
uv sync --all-groups
```

## Run the API
```powershell
uv run uvicorn scamshield.api.main:app --host 127.0.0.1 --port 8765 --no-proxy-headers
```
`--no-proxy-headers` matters: by default uvicorn believes `X-Forwarded-For` from local callers, which would let any local program choose its own rate-limit identity. The API answers only to `127.0.0.1`/`localhost` (Host check), refuses other web pages (Origin check) and rate-limits the analysis endpoints (`config/api.yaml`, `docs/threat_model.md`).

The interactive API page (`/docs`) is off by default because it loads JavaScript from a third-party CDN. To use it during development, set `$env:SCAMSHIELD_DEV = "1"` before starting the API, and do not paste real messages into it.

## Run the web UI
Start the API first (above), then in a second terminal:
```powershell
uv run --group ui streamlit run ui/app.py
```
Open http://127.0.0.1:8501. The UI talks to `SCAMSHIELD_API_URL` (default `http://127.0.0.1:8765`) and refuses to send any text unless that address answers `/healthz` as ScamShield. For an offline demo without the API, set `$env:SCAMSHIELD_BACKEND = "local"` before starting the UI.

## Screenshots (OCR)
The UI and `POST /v1/analyze/image` accept a screenshot (PNG/JPEG/WebP, up to 5 MB). Text is read on your computer with RapidOCR (models ship inside the package; nothing is downloaded or stored). To measure OCR on **real** screenshots, put pairs like `kyc_01.png` + `kyc_01.txt` (hand-typed transcription, personal details removed) in a folder and run:
```powershell
uv run python eval/ocr_bakeoff.py data/ocr_eval
```

## QR codes
QR codes inside an uploaded screenshot are decoded with zxing-cpp (chosen by measurement; see `docs/phase3_notes.md`, milestone 3.5), in a separate process that is stopped after 3 seconds, so a hostile image cannot tie up the server. Their content is treated as untrusted text and **never opened**: payment codes (`upi://...`) are parsed to show who they pay and are checked against what the message claims ("scan to receive money" next to a payment request is a scam sign); links are checked like pasted links; plain text is checked like message text. A payment QR code on its own is not called a scam. Settings: `config/qr.yaml`.

## Test
```powershell
uv run pytest
```
```powershell
uv run ruff check src tests eval
```

## Evaluate (once you have labelled data)
1. Fill `data/labelled/core.csv` using the columns in `data/labelled/TEMPLATE.csv` and the rules in `docs/labelling_guidelines.md`.
2. Make leakage-aware splits (near-duplicate grouping, synthetic rows forced to train):
```powershell
uv run python eval/make_splits.py data/labelled/core.csv data/labelled/core_split.csv
```
3. Run the rules-only baseline on the validation split (keep `test` for the very end):
```powershell
uv run python eval/run_rules_baseline.py data/labelled/core_split.csv --split val
```
Reports are written to `reports/`, named with the ruleset version and a config fingerprint.
4. Train and compare the classical ML baselines (fit on train, threshold chosen on validation; add `--final` only once, at the very end, to score the test split):
```powershell
uv run python eval/train_text_baseline.py data/labelled/core_split.csv
```
```powershell
uv run python eval/train_url_baseline.py data/labelled/urls.csv
```
Set the decision costs in `config/costs.yaml` first and write down why. Trained models go to `models/` (git-ignored). They are pickle files, so only ever load models you trained yourself.

## Layout
| Path | What it holds |
|---|---|
| `src/scamshield/` | Library: schemas, normalisation, entity extraction, analysers, fusion, pipeline, API |
| `rules/ruleset.yaml` | Versioned, explainable rules (unvalidated) |
| `config/` | Thresholds, URL heuristics, brand domains (**unverified**), actions, reporting channels, OCR and QR limits |
| `eval/` | Split and baseline scripts |
| `tests/` | Unit and integration tests (fixtures are not data) |
| `docs/` | Phase documents, labelling guidelines |

## Privacy and safety
- Submitted text is not stored or logged; validation errors never echo input.
- Links are **never opened** by the server (no SSRF surface). Analysis is offline: links are parsed with a browser-standard (WHATWG) URL parser, `ada-url`, so the host analysed is the one a browser would open.
- The UI shows message text as plain text only and defangs links (`hxxp`, `[.]`, `[:]`); see `docs/phase3_notes.md` for the exact guarantee.
- Do not commit raw or donated data (`data/raw/` is git-ignored).
- Threat model (STRIDE) and what must change before any network deployment: `docs/threat_model.md`.
