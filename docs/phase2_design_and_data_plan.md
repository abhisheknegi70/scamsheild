# ScamShield AI — Phase 2: Design and Data Plan

Status: DRAFT for the student to review and own. Last updated 2026-12-24.
Scope is the confirmed reduced MVP (under 6 weeks, laptop CPU, English + Hinglish, 4 to 5 scam classes).
Tags: **[Verified]** read from a primary page or measured on this machine on 2026-12-24; **[Secondary]**; **[Hypothesis]**; **[Proposal]**.

---

## 1. Key decisions (assumption, alternatives, choice, why)

### D1. Python environment
- **Facts [Verified on this machine]:** default Python is 3.14.5; uv and Python 3.12.14 / 3.13.15 are installed. A pip dry-run resolved scikit-learn 1.10.0, pandas 3.1.2, opencv-python-headless 5.1.0.95, pytesseract, torch 2.16.0, transformers 5.27.1 and pyzbar for 3.14, but found **no `paddlepaddle` distribution** for 3.14. The Tesseract program itself is **not installed**. (Resolving a wheel does not prove the library works; it only means pip found one.)
- **Alternatives:** (a) Python 3.14, simplest but blocks PaddleOCR; (b) 3.13; (c) 3.12 via uv.
- **Choice:** pin **3.12 with uv** (`uv.lock` committed). **Why:** it matches your spec's "3.11+" intent, keeps PaddleOCR possible (still to verify that 3.12 wheels exist), and `uv sync` gives a one-command reproducible environment without Docker.

### D2. Services and storage
- **Assumption:** one developer, one laptop, no multi-user load, no raw submissions stored.
- **Alternatives:** (a) PostgreSQL + Redis + Docker Compose as in your suggested stack; (b) SQLite + on-disk cache; (c) no database.
- **Choice:** **SQLite** for the URL-lookup cache and evaluation-run logs; no queue. **Why:** Docker is not installed here, and Postgres/Redis add setup and failure modes without helping any metric in section 4 of Phase 1. They become useful only for the analyst dashboard (phase 2 of the product). Revisit then.

### D3. UI
- **Alternatives:** React/Next.js; Streamlit; plain HTML served by FastAPI.
- **Choice:** **Streamlit**, calling the FastAPI backend over HTTP. **Why:** fastest to a demo-able UI, and routing it through the API means the API contract (section 3) is actually exercised by tests and the user study.
- **Cost to be aware of:** Streamlit is awkward for polished Hindi typography and mobile layout. If the user study shows it hurts comprehension, that is a finding to report.

### D4. Core design: library first, web second
All analysis lives in a plain Python package (`scamshield/`) with no web code. FastAPI is a thin wrapper. **Why:** the evaluation scripts can run the exact same code without a server, which keeps results reproducible and tests fast.

### D5. Signal fusion
- **Alternatives:** (a) hand-weighted sum of rule hits; (b) a small calibrated model (logistic regression) over features: rule-hit indicators, text-classifier probability, URL score; (c) end-to-end transformer.
- **Choice:** **(b)**, with calibration fitted on a validation split. **Why:** it is explainable (coefficients are inspectable), cheap on CPU, and gives probabilities you can calibrate and threshold, which M4/M5 require. (a) is the **baseline** to compare against; (c) is deferred.
- **Abstention ("insufficient_info") triggers [Proposal]:** text too short or contains no extractable entities and no rule hits; OCR confidence below a threshold; language not recognised; fused score inside an uncertainty band around the decision threshold. The band width is tuned on the validation set against M5.

### D6. Explanations
**Template-based**, one template per evidence type, filled only from recorded evidence items (rule id, quoted span, URL feature). **Why:** every sentence is traceable, so M6 holds by construction and CPU cost is zero. An LLM rephrasing step is an optional experiment, not a dependency, and would need its own hallucination test.

### D7. Reproducibility tooling
- **Alternatives:** DVC; MLflow; git + data manifest.
- **Choice [Proposal]:** git + a `data/manifest.csv` (file, SHA-256, source, licence, date) + fixed seeds + `uv.lock` + one script per reported result. Add DVC only if the data grows. **Why:** your datasets will be hundreds to a few thousand rows; heavy tooling costs time you do not have.

---

## 2. Architecture and data flow

```mermaid
flowchart LR
  subgraph Input
    T[Text] --> N
    U[URL] --> N
    S[Screenshot] --> O[OCR]
    O --> N
  end
  N[Normalise: Unicode NFKC, homoglyph fold, strip zero-width chars] --> E
  E[Entity extraction: URLs, phones, UPI IDs/VPA, amounts, UPI deep links]
  E --> A1[Message analysis: TF-IDF + linear model]
  E --> A2[URL analysis: lexical features, typosquat/homoglyph, TLD, shortener]
  E --> A3[Rule engine: versioned, per scam class]
  E --> A4[Threat-intel lookup: stretch, cached]
  A1 --> F
  A2 --> F
  A3 --> F
  A4 --> F
  F[Fusion + calibration + abstention] --> X[Template explainer + action lookup]
  X --> R[Pydantic-validated JSON response]
```

**Stage interface (all analysers):** `analyse(doc: NormalisedInput) -> list[Evidence]` plus an optional probability vector. A stage never raises on bad input; it returns no evidence and records a `limitation` string. This makes the "what we could not check" field in the output honest.

**Stage notes:**
- *Normalise* runs first because obfuscation (zero-width characters, look-alike Unicode letters) breaks every later stage. Keep the original text for evidence excerpts and offsets.
- *UPI deep-link parsing* is deterministic (`upi://pay?pa=...&am=...&tn=...`); no ML needed. Check the exact parameter names against NPCI's published linking specification before relying on them [to verify].
- *Threat-intel* is behind a feature flag and cache; if unavailable the response says so under `limitations`.
- *No network fetch of user-supplied URLs in the MVP* (see section 6).

---

## 3. API specification (MVP)

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/analyze` | Analyse text and/or a URL. Image input added in the OCR milestone as `multipart/form-data`. |
| GET | `/v1/meta` | Ruleset version, model version, data manifest hash, reporting channels with `last_verified` dates. |
| GET | `/healthz` | Liveness only. |

**`POST /v1/analyze` request**
```json
{
  "text": "string, optional, max 5000 chars",
  "url": "string, optional, max 2048 chars",
  "language_hint": "en | hi | hinglish | null"
}
```
At least one of `text` or `url` is required (422 otherwise).

**Response** follows your output contract exactly (`risk_level`, `risk_score`, `confidence`, `scam_types`, `evidence`, `extracted_entities`, `recommended_actions`, `limitations`), plus `meta: {ruleset_version, model_version}` so any result can be traced to code and data. Pydantic models enforce ranges (0 to 1) and that `evidence[].source` is one of `rule|model|url|threat_intel`.

**Errors:** 413 oversized input, 422 validation, 429 rate-limited. Errors never echo the submitted content.

**Open design question for you:** `risk_score` and `confidence` are easy to confuse for users. My suggestion is to show users only the four-level outcome and the evidence, and keep the numbers for analysts and evaluation. Test this in the user study.

---

## 4. Repository structure [Proposal]

```
scamsheild/
  README.md                 setup, run, test, reproduce
  pyproject.toml  uv.lock
  docs/                     phase docs, datasheet, model card, threat model
  config/
    reporting_channels.yaml   1930, cybercrime.gov.in, Chakshu + last_verified
    thresholds.yaml
  data/
    manifest.csv            file, sha256, source, licence, synthetic flag
    raw/ (gitignored)  interim/  labelled/
  src/scamshield/
    schemas.py              Pydantic models (the contract)
    normalise.py  entities.py  ocr.py
    analysers/ rules.py  text_model.py  url_features.py  threat_intel.py
    fusion.py  explain.py  pipeline.py
    api/ main.py
  rules/                    versioned rule files (YAML), one per scam class
  ui/ app.py                Streamlit
  eval/                     scripts: splits, baselines, metrics, failure analysis
  tests/ unit/ integration/ adversarial/
  scripts/                  one command per reported result
```

---

## 5. Data plan

### 5.1 Candidate datasets: what I verified (read from each page, 2026-12-24)

| Dataset | Licence (as stated) | Size | Origin (as stated) | Verdict for us |
|---|---|---|---|---|
| UCI SMS Spam Collection | CC BY 4.0 | 5,574 | Real messages from a UK forum, a Singapore corpus, a thesis, a spam corpus; no Indian source listed | Usable as an English **baseline/ham source**. Not India-specific. Expect domain shift. |
| bolewara Hinglish & English Financial Scam/Fraud | CC BY 4.0 | 3,787 | English part derived from UCI SMS Spam; Hinglish part (63 rows) hand-written by the author | The Hinglish rows are a tiny, author-written seed (synthetic). The English part **overlaps UCI**, so using both risks duplicate leakage. |
| haxrits/ScamShield-IN | openrail | ~8.07k | **Not stated**; LLM-style fields; page summary reports a mislabelled example (a sports-poll message labelled fraud) | Use only for exploration and ideas. Audit a random sample before any use. Read the actual licence text (RAIL licences can restrict uses). |
| Shade63 scam-classification-multiclass | "Same as original dataset" (no named licence) | 14,000 | **Not stated**; repo says "Generated by ML Intern"; claims 85 to 92% expected accuracy with no evidence | **Do not use as ground truth.** Unknown licence and unknown provenance. |
| CloveAI india-spam-sms | MIT | 20,010 | **Not stated**; many visible rows look templated | Audit for templates first. Likely high duplication risk. |
| IEEE DataPort Spam SMS in Hindi | CC BY | 3,894 | Real messages collected by students from their own experiences and shared by peers; mainly Hindi | Real data, but **requires an IEEE DataPort subscription** and is Devanagari Hindi, which is outside the MVP language scope. Check whether your university has access. |

**Main finding:** none of these gives India-specific *scam-type* labels with known, real provenance. The labelled core set (your internship-fee, UPI, KYC, delivery, digital-arrest classes) has to be **curated by you**. Public sets can supply English ham and generic spam, and can be used to check domain shift.

### 5.2 Core-set curation plan [Proposal; numbers are planning estimates]
- **Classes:** the 4 to 5 you choose, plus `legit` and `unclear`.
- **Hard negatives are as important as scams.** Genuine bank debit/OTP alerts, delivery updates, real internship/offer letters, telecom notices. Source them from your own and consenting family/friends' inboxes, **redacting PII before saving** (phone numbers, account numbers, names, UPI IDs).
- **Size from the metric requirement:** Phase 1 showed ~150 hard negatives are needed to support a "≤2% false-positive" claim with zero errors, ~300 for 1%. Aim for **≥150 (ideally 300) hard negatives in the *test* set alone**, and ≥50 positives per scam class in test. Total hand-labelled maybe 600 to 1,000. At roughly a minute per item that is 10 to 17 hours of labelling; decide now whether that fits your 6 weeks.
- **Sources for scams:** public advisories and posters (RBI, I4C, CERT-In, banks), news reports quoting messages, consented donations. Paraphrase or quote briefly with attribution; do not bulk-copy copyrighted text.
- **Synthetic data rules:** flag every row `source=synthetic`; allowed in **train only**; never in validation or test; generate from varied templates, and check the model does not just learn template wording.
- **Annotation quality:** write labelling guidelines first. If you are solo, relabel a 20% sample after a gap of several days and report intra-annotator agreement; better, have a peer label that sample and report Cohen's kappa. Record disagreements; they define the `unclear` class.

### 5.3 Split strategy and leakage checks
Never split by random row. Procedure:
1. Exact dedup (normalised text hash).
2. Near-duplicate clustering (character n-gram or MinHash similarity); each cluster is a "campaign".
3. **Group split by cluster** so no campaign spans train/test; for URLs, group by **registered domain**.
4. Time-based split only where real timestamps exist (hand-curated data may not have them; state this limitation).

How to detect leakage (to run, not assume):
- Report the nearest train neighbour similarity for every test item; a pile-up near 1.0 means leakage.
- Train on **entity-masked** text (URLs, numbers, names replaced by tokens); if performance barely drops, the model learns templates, not scam semantics.
- Shuffled-label sanity check: scores must fall to chance.
- Check overlap across UCI and the bolewara English portion before merging.
- Estimate label noise by auditing a random 50 to 100 items per source.

### 5.4 URL data
- **Positives:** URLhaus (malware URLs, not the same as scam-message URLs); OpenPhish only if the academic application is approved.
- **Negatives:** a popular-domain list is easy but produces a model that learns "popular vs obscure", not "malicious vs benign". Add **hard negatives**: long legitimate URLs, legitimate shorteners, real bank login paths. A Tranco-style list is a candidate; **I did not verify its licence**.
- Group by registered domain in splits (5.3).

### 5.5 Threat-intelligence sources: terms read 2026-12-24
| Source | Free for a non-commercial student project? | Limits / conditions as stated |
|---|---|---|
| URLhaus (abuse.ch) | Yes, "fair use"; not-for-profit use | Free Auth-Key required. No numeric limits stated. Do not fetch dumps more often than every 5 minutes. **Licence for URLhaus data not stated** and copying/modifying the platform is barred, so do not republish dumps. |
| VirusTotal public API | Yes | 500 requests/day, 4/min; multiple accounts to evade limits prohibited; must not be used in commercial products. |
| OpenPhish (Academic Use Program) | Yes if approved | Email application from an academic address; limited seats; 60-day access; must cite and give access date; **no redistribution**; no commercial use. |
| PhishTank | Unclear | Application key needed; whether new registrations are open is **not stated**; storage terms not stated (links to a Cisco EULA I did not read). Treat as unavailable unless you confirm. |
| Google Safe Browsing | Non-commercial only | The **v4 page says v4 is deprecated**; v5 terms not read. Verify before planning on it. |

**Policy [Proposal]:** MVP works with zero threat-intel; add **URLhaus + VirusTotal (public)** as a stretch. Cache only `(url hash, verdict, source, timestamp)`; never commit feed data to a public repo. Where caching terms are "not stated", be conservative and re-read the terms before the demo. These were summarised by a fetch agent from the pages named; re-open them yourself before relying on them.

---

## 6. Security and privacy design (full hardening is Phase 5; decide the shape now)

**No live fetch of user-submitted URLs in the MVP.** Analysis uses lexical features, string comparison against a brand list, and (optionally) cached threat-intel verdicts. **Why:** a server that fetches attacker-chosen URLs is the SSRF risk in your own spec. If you later add redirect-chain or TLS analysis, it must go through one sandboxed fetcher module that: allows only http/https; resolves DNS itself and rejects private, loopback, link-local and cloud-metadata addresses; re-validates after **every** redirect; caps redirects, time and response size; and runs with no credentials in its environment.

**Domain age (WHOIS)** is optional: it is a third-party lookup, but coverage is uneven and rate-limited [to verify], so do not make it a required feature.

**Privacy defaults:** no raw text or screenshots stored; logs hold only a salted hash and the result; PII redaction applied before anything is written; retention stated in the README; explicit consent text for any donated data.

**STRIDE sketch for the platform itself [Proposal]:**
| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Fake "ScamShield" site | Warn users to use only the official demo URL |
| Tampering | Poisoned rule files or labels | Rules/data hashed in the manifest; review changes |
| Repudiation | No record of what version gave a verdict | `meta` versions in every response |
| Information disclosure | Logs leak PII | Redact before logging; no raw storage |
| Denial of service | Huge uploads, regex blow-up | Size limits, rate limits, timeouts, avoid catastrophic-backtracking regexes |
| Elevation / SSRF | URL fetch hits internal hosts | No fetch in MVP; sandboxed fetcher later |

**Prompt injection:** not applicable while no LLM is in the loop. If you add one, treat all submitted text as hostile data and verify the explanation against recorded evidence.

**Misuse:** the tool only classifies and explains; it must not generate scam text, and rule files should be described, not shipped as "evasion hints". Think about whether publishing the exact rules helps scammers; I would publish categories and examples, not a tuned bypass list.

---

## 7. Risks and what you should verify yourself

1. **Data is the critical path.** Hand-labelling 600 to 1,000 items plus hard negatives is the largest time cost. Decide your real labelling budget this week.
2. **Hard-negative realism:** genuine bank messages from only your own inbox may be one or two banks; say so as a limitation.
3. **Dataset licences** are as stated on listing pages; the actual licence text (especially RAIL) should be read before use. Provenance of three of the six sets is unstated.
4. **Threat-intel terms** may change; re-read before the demo. PhishTank access is unconfirmed.
5. **OCR** is not yet decided: Tesseract (needs the Windows installer and Hindi/English language data; **not installed**) vs PaddleOCR (needs the 3.12 environment; wheel availability for 3.12 **not yet checked**). Decide in a small bake-off in Phase 3 on real WhatsApp screenshots.
6. **NPCI UPI link parameters** should be checked against the official spec.
7. **Ethics approval** question from Phase 0 is still unanswered.

## 8. Phase 2 exit checklist
- [ ] Approve or change decisions D1 to D7
- [ ] Confirm the 4 to 5 scam classes and write labelling guidelines
- [ ] Decide labelling budget (hours) and who labels
- [ ] Apply for OpenPhish academic access and get a URLhaus Auth-Key (only if you want the stretch goal)
- [ ] Answer the ethics/consent and team-size questions
