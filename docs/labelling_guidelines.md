# Labelling guidelines (v0.2, draft)

Read this before labelling a single row, and re-read it when unsure. Changes to it are versioned; note the version in your data manifest.

## 1. File format
Save labelled rows as UTF-8 CSV in `data/labelled/` (template: `data/labelled/TEMPLATE.csv`).

| Column | Values | Notes |
|---|---|---|
| `id` | unique string | e.g. `cur-0001` |
| `text` | message text | **PII redacted** (section 4) |
| `url` | optional | when a link is the main item |
| `label` | `scam`, `legit`, `unclear` | `unclear` rows are kept but excluded from metrics |
| `scam_class` | `internship_fee`, `upi_collect`, `bank_kyc`, `delivery`, `digital_arrest`, `other_scam`, `none` | `none` for legit |
| `hard_negative` | `1` / `0` | `1` = genuine message that *looks* like a scam class (section 3) |
| `source` | `advisory`, `news`, `donation`, `own_inbox`, `synthetic`, `public_dataset:<name>` | where it came from |
| `synthetic` | `1` / `0` | generated rows: **train only**, enforced by `eval/make_splits.py` |
| `language` | `en`, `hinglish`, `hi`, `mixed` | |
| `consent` | `yes` / `n/a` | `yes` required for donations |
| `notes` | free text | why you were unsure, etc. |

## 2. Class definitions
- **internship_fee**: a job/internship offer that demands money (registration, training, "refundable" deposit, kit) or promises unrealistic pay for trivial tasks.
- **upi_collect**: tricks around UPI: asks for a PIN to "receive" money, asks to approve a collect request for a refund/prize, sends a payment link while claiming to pay you.
- **bank_kyc**: impersonates a bank/wallet; KYC/PAN/account "expiry" or blocking threats pushing a link, call or app download.
- **delivery**: fake courier/post/customs message: parcel held, address problem, small fee.
- **digital_arrest**: impersonates police, CBI, customs, courts, RBI, TRAI etc.; alleges a crime, demands secrecy, video-call "custody" or money for "verification".
- **other_scam**: clearly a scam but none of the above (investment, lottery, sextortion...). Kept for realism; not a target class in the MVP.

Label by **what the message does**, not by keywords. If it fits two classes, pick the one whose demand (pay, share, click) is central and note the other.

## 3. Hard negatives (collect as carefully as scams)
Genuine messages that share surface features with scams. These measure false positives (metric M1).
- Real bank OTP and debit/credit alerts; real KYC reminders that point to branch/official app
- Real courier and e-commerce delivery updates, including failed-delivery notices
- Real internship/offer emails from known companies (no fees)
- Real UPI payment confirmations and collect requests you initiated
- **Scam-awareness messages** ("Beware of digital arrest scams! Police never...") — these contain scam keywords but are not scams
- News forwards mentioning police, CBI, arrests

## 4. PII redaction (before saving, never after)
Replace with typed placeholders, keeping the structure visible:
- Phone numbers -> `<PHONE>`; account/card/transaction numbers -> `<ACCOUNT>`; Aadhaar/PAN -> `<ID>`; personal names -> `<NAME>`; OTPs and PINs -> `<OTP>`
- UPI IDs -> `<UPI_ID>@handle` and e-mails -> `<EMAIL>@domain` (v0.2): the personal part goes, the payment app handle (`@ybl`) or the domain (`@fake-jobs.in`) stays, because it is evidence and identifies no one
- **Keep** scam-side URLs and domains as they are (they are the evidence). Do not click them.
- **Keep** amounts (they are signals), but remove anything that identifies the victim.
- Never store screenshots or raw donated files in the repository (`data/raw/` is git-ignored).

## 5. Quality control
- Label a 20% random sample again after at least 3 days (or have a peer label it) and report agreement (Cohen's kappa).
- Write a one-line `notes` entry for every `unclear` row.
- Do not label while looking at model outputs.

## 6. Synthetic data
Allowed only to add variety to **training** data. Flag every row `synthetic=1`, keep the generation prompt or template in `data/synthetic/README.md`, and never evaluate on it.

## 7. Tooling (v0.2)
`eval/intake.py add` does a **first pass** of section 4 on a text file of collected messages (separated by lines `---`) and writes unlabelled rows to `data/interim/` (git-ignored). It finds structured details (numbers, IDs, UPI IDs, e-mails) and names only after greetings or titles. **You still read every row** for other names and details, fill `label`, `scam_class` and `hard_negative`, delete the `REVIEW:` note, and only then move rows to `data/labelled/`. Before committing labelled data, run `eval/intake.py check data/labelled/*.csv`; it exits with an error if structured details or `REVIEW:` notes remain.
