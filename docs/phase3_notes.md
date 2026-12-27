# Phase 3 notes: milestone 3.1 (rules baseline, API, evaluation harness)

Date: 2026-12-24. Status: built and tested (45 tests pass, lint clean). **No performance claims**: no labelled data exists yet.

## What was built
- Pipeline: normalise -> extract entities -> rules + URL analysis -> fusion v0 -> fixed-text actions -> Pydantic-validated JSON.
- FastAPI: `POST /v1/analyze`, `GET /v1/meta`, `GET /healthz`; 16 KB body cap; 422 errors strip the input.
- Evaluation harness: Wilson intervals, zero-error FPR bound, ECE, recall at fixed FPR, per-class report; near-duplicate grouping and group-stratified splits; leakage report; rules-baseline runner.
- Labelling guidelines and CSV template.

## Component decisions (assumptions, alternatives, choice)
| Component | Alternatives | Choice and reason |
|---|---|---|
| Rules format | Python if/else; rules-engine library; YAML (AND of OR-groups + negation guard) | YAML: versioned data, one id per explanation line, readable in a viva |
| Obfuscation handling | Lowercase + strip; full Unicode confusables table; small 1:1 homoglyph map | 1:1 map keeps match offsets valid for excerpts; full table is future work |
| Brand look-alikes | Whole-domain edit distance; visual-similarity model; token keyword + "skeleton" 1-edit check | Token check catches `hdfc-kyc-update.top`; skeleton catches `paytrn`/`amaz0n` that plain edit distance missed (found by a failing test) |
| Fusion v0 | Weighted sum; noisy-OR; learned model | Noisy-OR as the rules-only **baseline**; learned calibrated fusion comes with data (D5) |
| "No match" outcome | Return `low`; return `insufficient_info` | `insufficient_info`: rules only know what they encode. `low` needs positive legit evidence |
| Explanations | LLM text; templates from evidence | Templates: every line maps to a rule id or URL feature |

## Contract extensions to approve
`Evidence.direction` (`scam`/`legit`) and `Evidence.rule_id` were added. Both are optional and backwards compatible. They make counter-evidence visible and make every explanation line traceable.

## Known weaknesses (each is a Phase 4 failure-analysis item)
1. **Scam-awareness messages trigger digital-arrest rules** (pinned by a test).
2. Groups can match far apart in long text (no proximity window).
3. Hinglish negation ("share mat karein") is not detected.
4. Noisy-OR assumes independent signals; overlapping rules inflate scores.
5. Brand official domains are **unverified**; a wrong entry causes false positives on genuine sites.
6. Rule weights and thresholds are hand-set placeholders.
7. `confidence` and scam-type "probability" are not calibrated (stated in every response's `limitations`).
8. English-only output; Devanagari not covered.

## Not done in 3.1 (next milestones)
- 3.2: TF-IDF + logistic regression / linear SVM baseline, and URL-lexical + gradient boosting baseline. **Blocked on labelled data.**
- 3.3: Streamlit UI.
- 3.4: OCR bake-off (Tesseract not installed; PaddleOCR on 3.12 unverified).

---

# Milestone 3.3: Streamlit UI (2026-12-24)

## What was built
- `ui/app.py`: one-page form (message and/or link) -> verdict banner, likely scam type, "why we think so" with quoted evidence, "signs it may be genuine", numbered next steps, collapsible limitations and analyst details, and an always-visible "lost money?" line.
- `src/scamshield/ui/presenter.py`: pure, unit-tested mapping from `AnalysisResult` to display text (wording rules, defanging).
- `src/scamshield/ui/client.py`: backend access over HTTP (default) or in-process (`SCAMSHIELD_BACKEND=local`, for tests and as an offline demo fallback).
- `.streamlit/config.toml`: usage statistics off, error details hidden from the browser.

## Decisions (assumptions, alternatives, choice)
| Question | Alternatives | Choice and reason |
|---|---|---|
| How to render user-derived text | `st.markdown` with escaping; `st.text`/`st.code` | Plain text only. Escaping Streamlit Markdown (links, HTML, LaTeX `$`, `:colour[]`, emoji codes) is easy to get wrong; plain text cannot be. Tested with a Markdown-link injection. |
| Showing links | As-is; hidden; defanged (`hxxp://`, `[.]`) | Defanged: users still see where a link points, but cannot click or paste it by accident. |
| Showing numbers | Score and confidence up front; outcome only | Outcome and evidence up front; numbers labelled "uncalibrated" in an analyst section (open question from Phase 2, to test in the user study). |
| "Low" wording | "Safe"; "Low risk"; "Low-risk indicators, not a guarantee" | The last one, shown in neutral blue (`info`), never green "success". |
| UI to API connection | Import library directly; HTTP | HTTP by default (decision D3), with an explicit local mode for tests and demos. |

## Found by running it live (not by unit tests)
1. **Port 8000 on the development machine belongs to Splunk (`splunkd`).** With the original default API address, a user running the UI without the API would have sent pasted messages to Splunk. Fixes: default port moved to 8765, and the client now checks `GET /healthz` returns `service: scamshield` before sending any text (tested: the analyze endpoint is never called otherwise).
2. Excerpt cut marker "..." was swallowed into a URL and rendered as `top/[.][.][.]`. Fixed; regression test added.

## Known limitations
- English only; Hinglish UI after native-speaker review.
- No screenshot/QR upload yet (stated on the page).
- Overlapping rules can show near-duplicate evidence lines (e.g. BK-002 and CM-003 on the same phrase). Same root cause as fusion weakness 4.

## Adversarial review (4 lenses: security/privacy, correctness, UX honesty, test quality)
29 findings, each checked by a separate verifier that tried to refute it. All 29 were confirmed, and each was also read and judged by hand before fixing. Main themes and fixes:

| Theme | What was wrong | Fix |
|---|---|---|
| Link defanging (high) | `defang()` reused the extraction regex (about 30 known TLDs). `.ru`/`.cn` domains, IPs, look-alike hosts, `tez://` links and hosts cut by an excerpt's "..." were shown live, with a copy button | Separate recall-oriented `defang()`: any dot before a letter, IPv4, any `scheme://`. Applied to signals, excerpts, links and limitations. A notice on the page explains `[.]` and `hxxp` |
| Parser differential (medium, high impact) | `https://sbi-kyc.top\@sbi.co.in/` is `sbi.co.in` to Python but `sbi-kyc.top` to browsers, and was shown as "official" | URLs are parsed the way a browser does (tabs/newlines removed, backslash becomes slash). No "official" evidence when the authority has `@` or a backslash. A backslash warning is added |
| Identity check (medium) | Cached per process, so a service swap on the same port would receive text. Non-object JSON crashed it | Checked before **every** request; dict type check; `trust_env=False` (no proxies); malformed or CRLF `SCAMSHIELD_API_URL` handled |
| Honesty of wording (high) | "Low-risk indicators" said "no strong scam signs" even when a scam rule fired (a scam with one official link scores **low 0.33** in fusion v0) | New "Mixed signs" banner (amber) when scam evidence exists at `low`. Evidence heading depends on level. Type-specific advice kept at all levels |
| Uncalibrated numbers in main view | "relative strength 100%" shown to users | Labels only ("Looks most like"); percentages moved to analyst details |
| False claim | Links typed without `http://` were called "not encrypted", which changed the verdict | Only flagged for an explicit `http://` |
| Hidden reason for abstaining | Hindi script and UPI links in the link box explained only in a collapsed panel | "Why we could not decide" shown up front; UPI links in the link box are now checked |
| Jargon / duplication | "baseline (v0)", "calibrated" in user text; 1930 advice twice; "do not call any number" then "call 1930" | Plain-language limitations; footer only if not already shown; reworded action |
| Network exposure | Streamlit listened on all interfaces | `server.address = 127.0.0.1` |
| Body limit | 16 KB rejected valid 5,000-character Hindi input over HTTP only | Limit derived from field limits (6 bytes/char worst case) |
| Tests | Tests that could pass without checking their claim; a network-dependent test; Markdown check covered one element type only | Assertions on the exact field; all Markdown-rendering element types checked; hermetic API-down test; constructed (not pipeline-dependent) mixed-signs test |

### Decision: the legit discount (decided 2026-12-24)
Fusion v0 lets one piece of legit evidence (an official link) discount a scam signal from suspicious to low. Example: a delivery-scam message with one genuine amazon.in link scores 0.55 on its scam signals alone but **low (0.33)** after the discount. The UI reports this honestly as "Mixed signs".

**Decision: measure it in Phase 4 before changing it.** Reason: changing the baseline without data would be tuning by intuition, and a cap could also raise false alarms on genuine messages that contain official links. To make the measurement possible, `eval/run_rules_baseline.py` now reports `legit_discount_effect`: per true label, how many messages had legit evidence and how many the discount pulled below "suspicious" although the scam signals alone were above it (with a 95% interval). Flips on true scams are missed scams caused by the discount; flips on legit messages are false alarms it prevented. Compare the two on the validation split, then choose: keep, cap ("never below suspicious when a scam rule of weight 0.5 or more fired"), or remove the discount.

### Round 2: re-verification of the fixes
A second workflow re-ran every original reproduction against the fixed code (17 fixed, 12 partially fixed), and a fresh reviewer looked for regressions introduced by the fixes (8 found). The main lesson:

**Defanging by recognising URLs is an arms race we lose.** Browsers accept `http:/host`, `https:host`, `%2E` for a dot, decimal or hex IPs (`http:3232235786`) and invisible characters after a dot. `defang()` was redesigned to not recognise URLs at all. Inside every whitespace-separated token it breaks every dot and colon, except a leading run of dots (the excerpt cut marker) and trailing punctuation. Cost: `10:30` shows as `10[:]30`. It is checked by a randomised idempotence and "no live separator" test (5,000 random strings).

Other round-2 fixes:
- A Cyrillic look-alike of an official domain (`һdfcbank.com`) was labelled **official**, because the official check used the homoglyph-folded host. Official evidence now requires an ASCII host with no `xn--` label. Look-alikes of official domains get an "imitates the official website" warning.
- Browser-style parsing extended: `https:` followed by any slashes or backslashes, percent-decoded hosts, IDNA-ignored invisible characters removed, numeric hosts treated as IP addresses. The backslash warning now fires only for the real trick (a backslash followed by `@` in the authority), not for a backslash in a genuine URL's path.
- A UPI link pasted alone into the link box was "Not enough information" (it did not count as a link). The same link in both boxes was counted twice (Suspicious became High). Both fixed.
- "Mixed signs" now keeps the scam type and the Chakshu reporting line.
- Client: hostile deeply nested JSON, and IDNA errors in the API address, show the friendly message. Operator hints go to the server console, never the page.
- Streamlit config moved to `ui/.streamlit/` (script-level, applies from any working directory; verified by starting it from `ui/`: bound to 127.0.0.1). Copy buttons on code and JSON blocks are hidden (`disableDataExport`). Streamlit's docs say this is not a security control; here it only removes a one-click path to the clipboard.
- Body limit raised to 12 bytes per character (emoji sent with `ensure_ascii=True`).

### Round 3 (found while the final verification was being re-run)
- A tab inside a link pasted into the link box (`sbi-kyc-update.<TAB>top`) was shown with a live dot, because the defanger treated the tab as a word break while browsers delete tabs from URLs. `defang()` now deletes ASCII tab/CR/LF first (message text never contains them after cleaning), brackets `%2E`/`%3A`, and breaks the slash after a bare numeric host (`3232235786[/]login`).
- Process note: the first run of the final verification failed for all agents with a network error (`ENOTFOUND`), so it returned no findings. An empty result from a failed run is not evidence that nothing is wrong; it was re-run.

### Round 3: verification results and the two principled fixes
The re-run verification (3 agents) confirmed the round-2 fixes for the backslash and look-alike-official vectors, the client, the pipeline and most UX items. It also found that both remaining weak points were the same mistake one level down: **hand-written emulation of how browsers read links.**

1. **URL analysis now uses a real WHATWG parser (`ada-url`, the parser inside Node.js).** An exhaustive code-point sweep by the verifier showed browsers map 1,361 characters to ASCII in hosts and drop 294 invisible ones; the hand-written emulation covered a handful. Alternatives considered: keep emulating (rejected: three rounds of misses), shell out to Node (rejected: extra runtime and process latency), ada-url (chosen). Python's own reading is kept only to detect deception: if it points at a different registered domain than the browser would open, the user is told so in plain words. Hosts a browser refuses (`sbi-kyc.top|.sbi.co.in`) are never called official, and a genuine official domain written with a fullwidth dot is correctly official.
2. **Defanging has an explicit guarantee, checked against the same parser.** No output token opens as a website with a dotted host or as a routable IP address, except a token that is just a number with ordinary punctuation around it (OTPs, account numbers, amounts). Those are left readable on purpose, and opening one would need the user to type `http://` themselves. A property test checks this with ada-url on 20,000 random strings in the suite, and on 180,000 in a one-off run (0 violations). A **mutation check** confirmed the test is not vacuous: disabling dot-breaking, or the numeric-host rule, makes it fail.

Threat model for display (for the viva): the user already has the live link in their own messaging app. The UI must never be more dangerous than that: no clickable links (plain-text rendering, the primary control), no one-click copy (copy buttons hidden), no casually pasteable link (defanging, defence in depth).

Smaller round-3 fixes: invisible characters are stripped in one shared function (`normalise.strip_invisible`: Unicode Cf plus the extra code points found in review); a link pasted into the link box with the sentence's full stop is not double counted; weak-signal abstentions now say why; a text that cannot be encoded gets a text error, not a misleading "not set up correctly"; our own sentences ending in ".)" are no longer altered.

Final state: 162 tests pass, ruff clean, verified live in the browser at desktop and phone width.

---

# Milestone 3.2: classical ML baselines (harness ready; no results yet) (2026-12-24)

**Status:** code and tests only. Every test runs on a **synthetic fixture** (`tests/fixtures_synthetic.py`) that checks mechanics, never performance. No ML number may be reported until the labelled core set exists.

## What was built
- `src/scamshield/models/text_baseline.py`: baseline (2), TF-IDF (word 1-2-grams plus character 3-5-grams) with logistic regression or linear SVM, sigmoid-calibrated. Also a scam-type classifier trained on true scams only.
- `src/scamshield/models/url_lexical.py`: baseline (3), 19 lexical URL features (host via the WHATWG parser) with histogram gradient boosting.
- `src/scamshield/evaluation/thresholds.py`: cost-based threshold choice with a hard-negative false-positive ceiling (`config/costs.yaml`).
- `eval/train_text_baseline.py`, `eval/train_url_baseline.py`: one command each, writing a JSON report tagged with the data hash and config fingerprint.

## Decisions (assumptions, alternatives, choice)
| Question | Alternatives | Choice and reason |
|---|---|---|
| Text features | words only; characters only; both | Both (union). Character n-grams survive obfuscation and Hinglish spelling variation. Word-only and char-only are reported as ablations |
| Classifier | logistic regression; linear SVM | Both, as the brief asks. Logistic regression is the primary because it gives probabilities directly |
| Calibration | none; isotonic; sigmoid | Sigmoid, by group-aware cross-validation on **train**. Isotonic overfits small data. Calibrating on validation would reuse the rows that set the threshold |
| Threshold | 0.5; best F1; cost-based | Cost-based on **validation** (FN:FP cost ratio is a placeholder the student must justify), subject to the hard-negative FPR ceiling (metric M1). If no threshold meets the ceiling, the report says so (`feasible: false`) |
| Test set | used freely; used once | Only with `--final`, after everything is frozen. Validation metrics are labelled optimistic because the threshold was tuned there |
| Leakage checks | none; reported every run | Entity-masked variant (template reliance) and shuffled-label sanity check (PR-AUC should be near prevalence) in every report. Synthetic rows outside train make the script refuse to run |
| URL split | by row; by registered domain | By registered domain, asserted in code: the same website never appears in two splits |
| Model files | joblib pickle; ONNX/skops | joblib for now, with a warning in code: loading a pickle can run code, so only load files you trained yourself. `models/` is git-ignored |

## Deferred
- Baseline (4) fine-tuned multilingual transformer: CPU-only laptop. Possible on Colab later if time allows.
- Baseline (5) LLM zero/few-shot: needs an API key and budget; and per the brief, an LLM must never be the sole decision-maker.
- Wiring the best model into the API (fusion decision D5): only after baselines are compared on real validation data.

---

# Milestone 3.4 (OCR): feasibility only, not built (2026-12-24)
Checked with dry-run installs on this machine (Python 3.12, uv); nothing installed:
| Option | Install path | Notes / to verify |
|---|---|---|
| Tesseract (`pytesseract`) | Needs the Tesseract **Windows installer** plus English/Hindi language data. Not installed here | Mature, small. Hindi (`hin`) data exists for Devanagari. A manual install step for every machine that runs the demo |
| RapidOCR (`rapidocr-onnxruntime` 1.4.4) | pip only: onnxruntime 1.32, opencv-python, shapely, pyclipper | Runs PaddleOCR detection/recognition models through ONNX on CPU. **To verify:** whether models ship inside the wheel (no runtime download), the licence, and Latin/Devanagari model coverage |
| PaddleOCR 3.8 | pip resolves, but the `paddlepaddle` engine is **not** among its dependencies and needs a separate install (no wheel found earlier for 3.14; 3.12 not checked) | Heavier; downloads models at runtime by default, which needs internet and a check of where models come from |

**Proposed plan (for the student to approve):** start with RapidOCR (no installer, CPU), keep an engine interface so Tesseract can be compared, and run the bake-off on **real** low-quality WhatsApp screenshots (character/word error rate, latency). The bake-off needs 20-30 real screenshots with PII removed and transcribed by hand. Synthetic rendered text would overstate OCR quality.

Security design to carry into the build: validate images by decoding them (not by file extension), cap file size (5 MB) and pixel count (decompression bombs), re-encode to strip EXIF/GPS metadata, never store the image, and run OCR with a timeout.

## ML harness review (2026-12-24): 21 findings, 19 confirmed, 2 refuted
**Fixed before handover:**
- The hard-negative ceiling (M1) is now checked on the **upper 95% bound** (exact Clopper-Pearson), as Phase 1 defines it, not the point estimate.
- With no hard negatives in validation the result says `feasible: null` plus a note, instead of a silent "met".
- "Infeasible" can now actually happen (too few hard negatives to prove the ceiling), and is reported.
- Training scripts no longer crash when the optional `hard_negative` column is missing.
- Near-duplicate grouping normalises text exactly as the model does, so zero-width and look-alike copies of one campaign share a group and cannot cross splits.

**Fixed in the follow-up session (same day):**
1. Splits are stratified on `hard_negative` as well; `make_splits.py` warns if validation or test still has no hard-negative campaign. (Shown on the fixture: the old rule gave validation 0 hard negatives, the new rule 6.)
2. Bare links and shorteners (`sbi-kyc.top/x`, `bit.ly/x`) are masked in grouping and in the masked ablation.
3. Reports count **campaigns** (groups) next to rows and add group-bootstrap 95% intervals (`cluster_bootstrap_ci`), with a note that Wilson/exact intervals assume independent rows. Fewer than 2 campaigns gives `null`, because no honest interval exists then.
4. The shuffled-label check is now a **permutation test**: 30 permutations by default (`--permutations`), labels shuffled at campaign level, reporting the null mean, 95th percentile and p-value. The note states it does not detect split overlap; the reports now include `leakage_report` for validation and test.
5. Metric M2 (per-class detection recall at the operating threshold, with campaign counts and intervals) is reported on validation, and on test with `--final`. Scam-type accuracy is reported both as "oracle" (gold scams, optimistic, labelled so) and end-to-end (scams the detector flagged).
6. Every report carries `data_sha256` (line-ending independent), `config_fingerprint` (line-ending independent), `code_fingerprint` and library `versions`, and all three are in the file name. A second `--final` (test) run with the same code, data and config is refused unless `--overwrite-final` is given. `--out-dir` lets tests write to a temp folder, so the test suite no longer touches the real `reports/` or `models/`. `.gitattributes` keeps data and config LF.
7. URL baseline: defanged URLs are refanged before parsing; unparseable URLs are grouped by a lenient host guess and counted (`parse_failed`); reports are strictly valid JSON (no NaN/Infinity); a class with a single campaign gives a clear error instead of a solver crash; `scikit-learn>=1.10,<1.12` pinned.

Refuted by the verifier: "model files embed PII n-grams" (tokens from redacted text only, and models/ is git-ignored, though still worth remembering) and "latency breaks reproducibility" (expected to vary; compare reports ignoring latency).

### Verification round 2 of the ML harness (same day)
11 items were confirmed fixed and 8 partial. The regression hunter found 1 high-severity regression introduced by round 1, plus 7 smaller issues. Fixed:
- **Regression (high):** the new bare-link mask ran before the handle mask, so `ravi.kumar@okicici` was half-masked and template copies with different UPI IDs stopped grouping (cross-split leakage). Handles are now masked first. A token now counts as a link only if it has a scheme or `www.`, or a dotted host ending in a **real public suffix** (offline public-suffix list), so `ok.thanks`, `Mr.Sharma` and `report.pdf` stay as words. The whole token is masked, covering `?query`, `#fragment`, `。`, `[.]` and underscores.
- **Threshold (M1):** checked at **campaign level** as well as row level, using the stricter bound. 150 copies of 3 templates no longer "prove" <= 3%. When the ceiling cannot be proven, the report gives the best available threshold marked `feasible: false` with an `UNPROVEN` note and a console warning, instead of "never flag" (which zeroed every downstream metric). Degenerate thresholds (flag nothing) are flagged.
- Intervals note rewritten: the group bootstrap is unreliable with fewer than about 10 campaigns and collapses at zero errors. Reports add `hard_negative_campaign_fpr_upper95` (exact bound over campaigns) for M1.
- **Permutation test** now uses the same estimator for the null as for the real statistic (calibrated primary model).
- **Provenance:** the code fingerprint hashes the package that was actually imported plus the running script, excluding the UI and API. The `--final` check runs **before** training, so a refused run leaves no new files. The data hash ignores a UTF-8 BOM.
- `--final` with an empty or one-class test split is reported (`test_skipped` / `test_note` plus a console warning), not silently skipped. M2 is still computed on one-class test sets.
- Scam type: `type_accuracy_given_detected` (conditional) and `detected_and_correct_share` (true end-to-end) replace the misleading "end_to_end_type_accuracy".
- URL baseline: real schemes need `//` (so `user:pass@evil.com` is a host); more defang forms (`[://]`, `[dot]`); **all** lexical features computed on the refanged URL (so a feed's defang style cannot become a feature); guessed hosts drop characters a host cannot contain; parse failures are reported by label; console warning when val/test lack hard negatives.
- The rules baseline now reports M2 with campaign counts.

**Known limits that stay** (stated, not hidden): stratifying on hard negatives is best effort, so small datasets can still leave val or test without them (warned and reported). Proving a 3% false-alarm ceiling at 95% needs about 99 hard-negative **campaigns** with zero errors, which is likely more than this project can collect, so the honest outcome may be "unproven" with a point estimate. That is a finding to discuss in the viva, not a bug.

### Final verification round of the ML harness (2026-12-25)
Confirmed fixed by the verifier: the masking-order regression, the permutation estimator, both provenance issues (code fingerprint of the imported code; final check before training), URL features on refanged text, the silent test-split skips, and the "flag nothing" fallback. Every remaining reproduction from that run is now a regression test:
- **Links glued to text** are masked: `here:bit.ly/x`, WhatsApp `*sbi-kyc.top*`, an emoji or `>>` before a link, ALL-CAPS `SBI.CO.IN`. A host is searched anywhere in a token.
- **Not links:** a digit-only domain part (`Rs.950.Call` is an amount, so it now masks the same as `Rs.12,950.Call`), and `word.Capitalised` with no path (`home.Call`, a missing space after a full stop).
- **Threshold fallback** uses row **and** campaign point estimates. A threshold that flags nothing **or everything** is marked `degenerate` with a note.
- **Rules baseline M1** now reports campaigns, campaigns with a false alarm and the campaign-level upper bound, matching the ML baselines. Its scam-type metric is labelled oracle.
- **URL keys:** `http//x` and `https;//x` are repaired; `mailto:`/`tel:`/`upi:` are keyed as non-web; a host is cut at its first invalid character, so `sbi-kyc.top|.sbi.co.in` is grouped as `sbi-kyc.top`, never with the bank; broken URLs no longer collapse into one `http` group; empty URLs are dropped.
- `--final` warns if the test split was already evaluated for the same data and config **with other code**, and lists those reports. (The refusal still applies only to identical code; the warning makes any earlier use visible.)

**Accepted limitations (documented, not fixed):**
- Links with non-ASCII top-level domains (`.рф`, `.भारत`) are not masked; out of MVP scope (English/Hinglish).
- A link with a capitalised top-level domain and no path (`Sbi-kyc.Top`) is read as a sentence break.
- Stratifying on hard negatives is best effort; small data can leave val/test without them (warned, reported).
- Proving a 3% false-alarm ceiling needs about 99 hard-negative campaigns with zero errors. Expect "unproven" or "degenerate" with this project's data size, and present that honestly in the viva.


---

# Milestone 3.4: screenshot OCR, built (2026-12-27)
Approved plan: RapidOCR first, engine interface for a later Tesseract comparison.

## Verified before building (not assumed)
- `rapidocr-onnxruntime` 1.4.4 is **Apache-2.0**. Its models are **bundled** in the package (PP-OCRv4 detection 4.7 MB, recognition 10.9 MB, angle classifier 0.6 MB). Its source makes **no network calls**: URLs appear only in comments and one error message. Dependencies: onnxruntime 1.32 (MIT), opencv-python (Apache-2.0), Pillow (MIT-CMU).
- RapidOCR treats NumPy arrays as BGR; Pillow gives RGB, so the engine converts explicitly.

## Decisions (assumptions, alternatives, choice)
| Question | Alternatives | Choice and evidence |
|---|---|---|
| Engine threads | auto (12); 1; 2; 4; 6 | **2**, measured on this laptop: 1.2 s per image at 2 threads, about 7 s at 4-6 (oversubscription on a hybrid CPU). In `config/ocr.yaml`; re-measure on the demo machine |
| Angle classifier | on; off | **Off**: screenshots are upright, and phone photo rotation is applied from EXIF |
| Small images | as is; upscale | **Upscale 1.5x below 1,500 px**, measured: a 720 px WhatsApp-style image gave 2 word spaces at 1x and 16 at 1.5x, with no further gain at 2x; costs about 1.3 s. Found in live testing (words ran together) |
| Upload transport | multipart; raw body; JSON + base64 | **JSON + base64**: Starlette spools multipart files over 1 MB to a **temp file on disk**, which breaks "screenshots are not stored"; a raw body would push the optional text into the URL, which ends up in logs. Base64 costs +33% size |
| Image validation | trust extension; decode | **Decode with Pillow**: PNG/JPEG/WebP allowlist; size cap 5 MB; pixel cap 25 MP checked from the header **before** decoding (a 64 MP "bomb" PNG under 200 KB is refused in under a second, below Pillow's own 89 MP threshold); animated images refused; EXIF orientation applied; rebuilt as plain RGB pixels so GPS and other metadata cannot travel on |
| Runaway OCR | none; thread + timeout; process pool | **Single worker thread with a 30 s timeout**: bounds CPU (one OCR at a time) and returns a friendly 503. A Python thread cannot be killed, so a timed-out job finishes in the background; a process pool would add Windows start-up cost |
| Showing what was read | hide; show | **Show** the OCR text (plain text, defanged) under the verdict so users can spot misreadings, plus a warning when mean confidence is below 0.80 |

## What was built
- `src/scamshield/ocr.py`: safe loader, `RapidOcrEngine`, reading order, timeout runner.
- `pipeline.analyze_image`: OCR text plus any pasted text, then the normal analysis. Limitations say the text came from OCR; an image with no readable text gives `insufficient_info`, not an error.
- API `POST /v1/analyze/image` (JSON `image_base64`, optional `text`): 413 too large, 422 invalid image (safe message), 503 OCR timeout; per-path body limit (the text endpoint keeps its small limit).
- UI: screenshot upload in the form, "Text we read from your screenshot" panel; the client uses a 60 s timeout for images and the same identity check before sending.
- `eval/ocr_bakeoff.py`: for folders of real screenshots with hand-typed transcriptions: CER/WER, latency, **verdict agreement** (does OCR change the risk level compared with the transcription?) and link recall. Compares Tesseract automatically if it is installed.

## Found in live testing (not by the automated tests)
1. **Defang deleted newlines** (browsers drop newlines inside URLs), which glued OCR lines together. Defang now keeps line breaks, and breaks a line-final dot only when the next line continues a host in lowercase/digits (`evil.` + newline + `top`). The fuzz test then caught an idempotence bug in that rule (tabs removed after it ran); fixed by removing tabs first.
2. **Words ran together** at small text sizes (an OCR model limitation); fixed by the measured upscaling above.

## Known limitations
- All OCR tests use **synthetic rendered images**, which are much easier than real screenshots. OCR quality on real WhatsApp/SMS screenshots is **unmeasured** until the bake-off is run on 20-30 real, redacted screenshots.
- `I`/`l` confusion is visible (`SBl`). It does not affect URL brand checks, which read the link, but it is one reason the UI shows the OCR text.
- Devanagari: the bundled recognition model targets Chinese/English, so Hindi screenshots are not read (same scope limit as the text rules).
- First screenshot after start-up takes several seconds (engine load).
- An uppercase host split across lines (`EVIL.` + newline + `TOP`) stays readable in the OCR panel.

## OCR review (4 lenses: upload security, correctness, UX honesty, tests): 29 findings, all confirmed
Every finding was fixed and has a regression test. Main themes:

| Finding | Fix |
|---|---|
| **Thin-image memory bomb (high):** an 87-byte 1x2000 PNG made the OCR library request a ~12 GB tensor (it blows short sides up internally) | Images with a side under 32 px are refused; a wide banner that would scale below 32 px is refused; width is capped, height is handled by strips |
| **Progressive JPEG padded with empty scans (high):** ~8 ms per scan, up to an hour of CPU, and the decode ran outside the timeout | JPEGs with more than 32 scan markers are refused before decoding (FF DA cannot appear inside entropy-coded data). Decoding now runs **inside** the bounded OCR worker |
| **Unbounded OCR queue (high):** timed-out jobs were never cancelled and the timeout included queue time | Admission control: one running + one waiting, anything more gets an immediate "busy" (503). A waiting job whose caller gives up is cancelled. The timeout counts execution only |
| Pillow tried **every format parser** first (a 5 MB fake EPS took ~10 s to reject) | `Image.open(..., formats=[PNG, JPEG, WEBP])` |
| **Chunked uploads** bypassed the body limit | POST/PUT/PATCH without Content-Length get **411** |
| Malformed EXIF raised an uncaught 500 | Orientation read by hand with named exceptions; any decoder surprise becomes a safe 422 |
| **Transparent PNGs** became black-on-black; 16-bit images turned white | Alpha composited onto a background chosen by contrast; 16-bit scaled to 8-bit |
| **Phone screenshots were shrunk** (longest side capped at 2000), so words ran together again | Width-only cap; tall screenshots read in **overlapping strips at native width** (max 6, then "only the top part was read"); upscaling gated on width. Verified live: a 1080x2400 screenshot read top and bottom correctly |
| **Link typed with a screenshot was dropped**; **old screenshot silently merged** into the next check | `url` field on the image request; the page states "Checked: your pasted text + your link + your screenshot"; the uploader is cleared after each check |
| Mean confidence only, so dropped/misread lines gave no warning | Dropped lines counted (engine returns all lines; we filter), run-together words detected, partial reads reported; all shown in the OCR panel and limitations |
| Privacy copy "not saved" was inaccurate (Streamlit spools uploads over 1 MB to a temp file) | Copy states that exactly, verified in Streamlit's source |
| Size limits disagreed (wrong message just over 5 MB; widget said 200 MB) | Schema limit above the decoded cap; oversized base64 mapped to 413; `max_upload_size=5`; client-side size check |
| Hindi screenshot told to "retake"; "read by OCR" note shown when nothing was read | No-text message lists likely causes including Hindi script; uploader says "English or Hinglish"; the OCR note appears only when text was read |
| Defang: chat timestamps looked broken (`10[:]42`); a host split before the dot across lines stayed live | Clock times left readable (a host of `10` is 0.0.0.10, not routable); mirror line-break rule; link notice shown in the OCR panel |
| Reading order used fixed 12 px buckets | Rows grouped by vertical overlap |
| Bake-off crashed on one failed read | Failures recorded per image and counted as verdict disagreements |
| Tests that could not fail (bomb timing, EXIF direction, client payload prefix, single-job timeout) | Decode-never-called assertion; comparison with the upright image; full payload validated against the API schema; concurrency tests (5 simultaneous: exactly 2 run, 3 get "busy"; a cancelled job never runs) |

Found in the live check after these fixes: a timestamp inside the strip overlap was read twice with different spacing ("10:42 am" / "10:42am"); duplicate removal now ignores spacing and case.

### OCR verification round (fresh agents re-ran all 29 reproductions; one regression hunter)
20 of 29 confirmed fixed. The partial fixes and the regression hunter's 7 new findings were then fixed:
- **Fake Content-Length plus `Transfer-Encoding: chunked` (high, new):** uvicorn's h11 parser framed the body as chunked and read it in full while the middleware trusted the declared length. Any request with a Transfer-Encoding header now gets 411.
- **Timed-out jobs ran on:** a deadline (set when the job *starts*) is checked between strips, and recognition is capped at 60 text boxes per strip (`det_max_candidates`).
- **Strip edges:** a line straddling a strip boundary was read twice (whole + garbled). Lines touching an internal cut are now dropped; the 120 px overlap, taller than a line of text, guarantees each line is read whole in one strip. Duplicate removal now only compares lines in the overlap with the *previous* strip (fuzzy match), so genuine repeats ("Yes", "Yes") survive.
- **Strips not truly native:** RapidOCR shrinks inputs over 2,000 px internally; strip height is now capped so that, after upscaling, no strip exceeds 2,000 px.
- **Crafted PNG/JPEG padding:** a cheap structural pre-scan refuses PNGs with >512 chunks before image data and JPEGs with >512 segments or >64 fill bytes before Pillow parses them (refused in ~1-6 ms instead of 2-3.5 s of GIL-holding Python parsing).
- **Transparency:** colour-key transparency (`tRNS` on RGB/greyscale) is now composited too. The background decision uses a 128 px thumbnail instead of a full-resolution float copy (the earlier code needed ~45 bytes/pixel).
- **Run-together words:** detection now covers tokens with punctuation and digits (e.g. `yourKYChas` + glued link) and texts with almost no spaces. A token counts as a link only if the whole token is one.
- **Smaller:** tilted photos no longer scramble line order (rows anchored on their first line); the size limit is 5 MiB to match Streamlit's uploader; the screenshot is cleared after a *failed* check too; privacy copy states that the page keeps the upload in memory until it is closed or reloaded; the hard-to-read note mentions Hindi script; the defang line-start rule covers non-ASCII hosts.
- **Tests added for properties no test could fail on:** timeout counts execution not queue time; image requests use the 60 s client timeout; the image-path body cap is enforced by the middleware; the tautological EXIF assertion was removed.

### Residual risks (stated for the viva, not hidden)
1. **A running OCR job cannot be killed.** The deadline stops it between strips and recognition is capped per strip, but one dense strip can still occupy the single worker for well over the 30 s timeout on this laptop (measured ~1.8 s per recognised line under load). Other users then see "busy, try again". The complete fix is a separate OCR worker **process** that is killed and restarted on timeout; that is future work.
2. **OCR quality on real screenshots is unmeasured.** All OCR tests use synthetic images. The bake-off script is ready for 20-30 real, redacted screenshots with hand-typed transcriptions.
3. **Hindi (Devanagari) screenshots are not read** by the bundled recognition model; the app says so but cannot detect it reliably, because the model outputs Latin garbage rather than nothing.
4. **Single-process prototype:** no rate limiting or authentication (Phase 5).
