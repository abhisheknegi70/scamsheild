# ScamShield AI: threat model (STRIDE)

Status: written for milestone 3.6 (2027-01-01) against the code on branch `feature/security-hardening`, then corrected after an adversarial fact-check (13 findings, all reproduced; section 7). Every mitigation listed as **in place** names the code or test that provides it; a claim without one is marked as not verified. Update this file whenever a trust boundary changes.

## 1. Scope and deployment assumed
A **local demo**: one laptop runs the API (`uvicorn --host 127.0.0.1 --port 8765 --no-proxy-headers`) and the Streamlit UI (bound to `127.0.0.1:8501`, `ui/.streamlit/config.toml`). There is no database, no account system, no cloud service and no outbound network call at analysis time. Putting ScamShield on a network or the internet is **out of scope** and would need the items in section 6 first.

## 2. Assets
| Asset | Why it matters |
|---|---|
| A1 Submitted content: message text, links, screenshots | Contains personal data of the user and of third parties (names, numbers, OTPs, UPI IDs) |
| A2 Verdict integrity | A wrong "low" can cost a user money; a wrong "high" on a genuine bank alert erodes trust |
| A3 Availability of the check | A user mid-scam needs an answer now |
| A4 Rules, thresholds and config | Decide every verdict; tampering silently changes results |
| A5 The host machine | The server parses hostile images and runs a native decoder |
| A6 Evaluation integrity | Reported numbers must be reproducible and not leak test data (Phase 4) |

## 3. Data flow and trust boundaries
```
 [User] --(B1: browser, localhost)--> [Streamlit UI] --(B2: HTTP, localhost)--> [FastAPI API]
                                                                                  |
                                              +-------------------------------+---+
                                              |                               |
                                      [Rules / URL / fusion]        [OCR worker thread]
                                      (pure Python, no I/O          (RapidOCR, in process)
                                       except reading config)              |
                                              |                    (B3: pipe) [QR child process]
                                      [config/*.yaml, rules/*.yaml]        (zxing-cpp, killable)
                                       (B4: files on disk, in git)
```
- **B1** user to UI: everything the user submits is untrusted, including text written to trick the tool.
- **B2** UI to API: the UI refuses to send anything unless `/healthz` answers as ScamShield (`ui/client.py`, tests `test_wrong_or_odd_service_never_receives_user_text`, `test_identity_is_checked_before_every_request_even_after_success`). Port 8000 on the dev laptop is another product (splunkd), which is why this check exists.
- **B3** API to QR child process: the child receives raw gray pixels and returns JSON; it is started with `python -I` (isolated imports) and killed on timeout.
- **B4** config and rules on disk: trusted, versioned in git, fingerprinted in reports.

## 4. STRIDE analysis
Legend: **In place** = implemented and tested; **Partial** = implemented with a known gap; **Gap** = not addressed.

### Spoofing
| Threat | Status | Mitigation / evidence |
|---|---|---|
| S1 A different local service on the API port receives the user's text | Partial | `/healthz` identity check before every request (`ui/client.py`; tests above). It guards against a **misconfigured** address (the splunkd case), not against a malicious local program that answers `/healthz` the same way; a shared token would not help much either, because a program running as the same user can read it. Accepted for a single-user demo |
| S2 Anyone on the machine calls the API directly (no authentication) | Partial | API and UI bind to 127.0.0.1 only. The per-client limit **cannot tell local callers apart** (any local program can use another 127.x source address), so only the global caps bound local traffic. No authentication: acceptable only for a single-user local demo |
| S3 A message impersonates a bank or police (the scam itself) | In place, by design | This is what the rules detect (BK-*, DA-*, URL brand checks); it is not a threat to the platform |
| S4 A client forges `X-Forwarded-For` to get fresh rate-limit buckets | In place (if run as documented) | ScamShield never reads the header (`client_key(peer)`; `test_forwarded_for_header_is_never_read`). uvicorn itself believes it from 127.0.0.1 by default, hence `--no-proxy-headers` in the README and launch config |
| S5 A web page the user visits calls the localhost API (cross-site request, DNS rebinding) | In place | Host allowlist for every request (400), Origin allowlist (403) and JSON-only bodies (415) on the analysis endpoints, all before rate limiting (`api/main.py` `guard`; `test_foreign_host_header_is_refused`, `test_other_origins_and_non_json_bodies_are_refused_before_counting`). No CORS headers are sent, so browsers cannot read responses cross-origin |

### Tampering
| Threat | Status | Mitigation / evidence |
|---|---|---|
| T1 Edited rules/thresholds change verdicts unnoticed | Partial | Files are in git; `/v1/meta` and evaluation reports carry a config fingerprint (`config.config_fingerprint`, excluding the operational `api.yaml`); each analysis result carries only the ruleset and schema versions. The fingerprint is computed once per process, and config files are read when first needed, so editing a file while the server runs is not reflected reliably: restart after any change. No signature check |
| T2 Adversarial input steers the analysis (obfuscation, homoglyphs, invisible characters, look-alike domains, URL parser confusion) | Partial | NFKC + invisible-character removal + homoglyph folding (`normalise.py`); browser-standard URL parsing with `ada-url`; decoy-host checks; tests in `test_text_processing.py`, `test_rules_and_urls.py`. Rewording to dodge regex rules is a known gap (Phase 4 failure analysis) |
| T3 Prompt injection into an LLM | Not applicable yet | No LLM is used. If one is added, it may only rephrase evidence already found and must be evaluated for unsupported claims (spec) |
| T4 A QR code whose content lies about itself (harmless first link, invisible prefix, repeated payee keys) | In place | `qr.classify_payload` (single-token rule, invisible-character stripping), conflicting-key warning; tests in `test_qr.py` |
| T5 Tampered or hostile model file | In place (by policy) | Models are joblib pickles; only self-trained models are loaded (`models/__init__.py` warning, `models/` git-ignored). No analysis code loads models yet |

### Repudiation
| Threat | Status | Mitigation / evidence |
|---|---|---|
| R1 No record of who submitted what | Accepted | Deliberate privacy choice: no request bodies are logged (`api/main.py` docstring). For an analyst dashboard (future) an audit log of *labels changed*, not of content, would be needed |

### Information disclosure
| Threat | Status | Mitigation / evidence |
|---|---|---|
| I1 Submitted text or screenshots stored or logged | In place | Nothing is written to disk by ScamShield; the image is decoded in memory and rebuilt as pixels (metadata dropped) (`ocr.load_image_safely`). The UI client logs only the failing address or exception type, never user text (`ui/client.py`) |
| I2 Streamlit keeps uploads | Partial | Streamlit holds the upload in memory for the session, and uploads over 1 MB pass through a temporary file it deletes; stated in the UI privacy text (`ui/app.py`). Not controllable from our code |
| I3 Error responses echo the input or leak internals | In place | 422 responses carry no input values, and unexpected key names (which could hold user text) are replaced by `<unexpected field>` (`validation_handler`; `test_unexpected_field_names_are_not_echoed`); OCR/QR failures become fixed friendly messages; zxing error strings (C++ source locations) never reach users; Streamlit `showErrorDetails = "none"`; tests in `test_api.py`, `test_api_image.py` |
| I4 The UI makes a scam link clickable or copyable | In place | Untrusted text rendered with `st.text`/`st.code` only, defanged (`ui/presenter.py` defang guarantee, fuzz-tested against `ada-url`); copy buttons disabled |
| I5 Usage statistics sent to third parties | In place | `gatherUsageStats = false` |
| I6 The server fetches a submitted link (SSRF) | In place | No link is ever opened, fetched or resolved; URL analysis is offline (README, `url_features.py`). A future sandboxed fetcher must block internal IPs, limit redirects and schemes, and set timeouts (spec) |
| I8 The interactive API page (`/docs`) loads third-party JavaScript and invites pasting real messages | In place | `/docs`, `/redoc` and `/openapi.json` are off unless `SCAMSHIELD_DEV=1` (`test_interactive_docs_are_off_by_default`); README warns not to paste real messages there |
| I9 The Streamlit UI's own protections (its XSRF and WebSocket origin checks) | Not verified | Relies on Streamlit defaults, which this project has not tested |
| I7 Test data leaks into training (evaluation integrity) | In place (harness) | Campaign-grouped, near-duplicate-aware splits; a test split is refused a second time (`evaluation/splits.py`, `train_*` scripts). No real data exists yet |

### Denial of service
| Threat | Status | Mitigation / evidence |
|---|---|---|
| D1 Huge bodies or chunked uploads | In place | Per-path Content-Length caps; chunked bodies refused (411) (`limit_body_size`; tests) |
| D2 Decompression bombs and hostile image structure | In place | 5 MiB cap, header pixel cap (25 MP) before decoding, format allowlist, JPEG scan and PNG chunk limits, thin-image refusal (`ocr.load_image_safely`; `test_ocr.py`) |
| D3 Slow OCR jams the server | Partial | One OCR worker with bounded admission (1 running + 1 waiting, others get 503 "busy") and strip caps. A running OCR thread cannot be killed (residual risk, milestone 3.4) |
| D4 Adversarial image makes the QR decoder run for minutes (measured 208 s) | In place | Decoder in a child process killed after 3 s; restart back-off (`qr._DecoderProcess`; `test_adversarial_image_is_stopped_at_the_time_limit`) |
| D5 Regular-expression blow-up on crafted text | In place (tested inputs) | Text capped at 5,000 characters; claim-search digit runs anchored (`test_claim_search_is_fast_on_long_digit_runs`). Not every rule has a worst-case test |
| D6 Request flooding | Partial | Per-client token buckets (text 20/min, screenshots 5/min), global caps (120 and 20/min), IPv6 grouped by /64, bounded memory, 429 with Retry-After; strictly validated config; requests refused before analysis (411/413/415/422) refund their global token so junk cannot starve real users (`api/ratelimit.py`; `test_ratelimit.py`). Gaps: local callers share the global cap only (S2), so a local flood of **valid** requests can still lock the UI out; buckets are per process; numbers are placeholders, not load-tested |

### Elevation of privilege
| Threat | Status | Mitigation / evidence |
|---|---|---|
| E1 Input reaches a shell, `eval` or a file path | In place | No shell, `eval` or `exec`; the only subprocess is the fixed QR worker command with no user-controlled arguments (`qr.py`) |
| E2 Native-code bugs in image/QR libraries exploited by a crafted file | Partial | Pillow limited to three parsers; QR decoding isolated in a separate process (crash or hang cannot take the API down). Library vulnerabilities themselves are not mitigated beyond keeping dependencies current (`uv.lock`) |
| E3 Malicious dependency (supply chain) | Partial | Pinned lockfile (`uv.lock`); licences and network behaviour of RapidOCR and zxing-cpp checked by reading their source (phase 3 notes). No automated vulnerability scan |

## 5. Misuse of the tool itself
The spec requires that ScamShield must not help someone craft better scams. **Honest assessment:** the rules are public in this repository, and every response explains which sign fired, so a scammer could iterate a message until it scores "low". Mitigations: the explanation names *signs*, not weights or thresholds, in the main view; rate limiting slows automated probing; the tool never generates or rewrites messages. **Residual risk:** an open, explainable detector is inherently a testing oracle. This is a trade-off in favour of explainability for users, to be stated in the ethics section.

## 6. Before any network deployment (not done)
1. Authentication or at least an access token between UI and API; TLS.
2. A shared rate-limit store (or a reverse proxy) if more than one worker runs; set `trust_forwarded_for` only behind a proxy you control.
3. Run OCR in a killable worker process too (like the QR decoder).
4. Dependency vulnerability scanning in CI; container with a non-root user.
5. A privacy notice and retention statement reviewed by the university; consent flow for any donated data.
6. Load-test and re-set the rate limits.

## 7. Fact-check of the first version (corrected above)
An adversarial review checked every row against the code; all 13 findings reproduced (some partly). The most important: the ML baseline package `src/scamshield/models/` had **never been committed** (the `.gitignore` pattern `models/` matched it), so row T5 cited a file missing from the repository; the pattern is now `/models/`. Others fixed in code: limits switched off under `--root-path`; junk requests drained the global budget; forgeable `X-Forwarded-For` handling; quoted `"false"` and other unchecked config values; no Host check (DNS rebinding); `/docs` loading CDN JavaScript; unexpected field names echoed in 422s. Rows S1, S2, T1 and D6 were overstated and have been reworded.
