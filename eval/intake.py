"""Prepare collected messages for labelling, and check saved rows for leftover PII.

Milestone 3.7. Two commands:

  add    raw messages -> redacted rows in data/interim/ for you to review and label
         uv run python eval/intake.py add data/raw/batch1.txt --source own_inbox --language en

  check  scan labelled CSVs for personal details that are still there (exit code 1 if any)
         uv run python eval/intake.py check data/labelled/core.csv

Input for `add`: a UTF-8 text file, messages separated by a line made only of three or more
dashes (`---`, `----`, or the long dashes phones and Word turn them into).
Keep raw files in data/raw/ (git-ignored). This script never prints message text (the
terminal may be screenshotted or logged); it prints counts and row ids only.

The output is NOT ready to save: label, scam_class and hard_negative are left empty for
you, and every row must be read for names and other details the patterns cannot find.
Rows that are near-duplicates of already labelled rows (same campaign/template) are
flagged in `notes`; exact duplicates are skipped.
"""

from __future__ import annotations

import argparse
import csv
import glob
import os
import re
import sys
import tempfile
from collections import Counter
from datetime import date
from pathlib import Path

from scamshield.config import repo_root
from scamshield.evaluation.splits import near_duplicate_groups
from scamshield.redact import NAME_WARNING, find_pii, redact

COLUMNS = ["id", "text", "url", "label", "scam_class", "hard_negative", "source", "synthetic",
           "language", "consent", "notes"]
SOURCES = ("advisory", "news", "donation", "own_inbox", "synthetic")
LANGUAGES = ("en", "hinglish", "hi", "mixed")
# Three or more dashes, or two when long dashes are involved (phones turn "---" into "—-").
SEPARATOR = re.compile(r"^[ \t\u00a0]*(?:-{3,}|[-\u2013\u2014\u2015]*[\u2013\u2014\u2015]"
                       r"[-\u2013\u2014\u2015]+|[-\u2013\u2014\u2015]+[\u2013\u2014\u2015])"
                       r"[ \t\u00a0]*$", re.MULTILINE)
_ID_SHAPE = re.compile(r"[A-Za-z]{1,10}-\d{1,6}")


class IntakeError(Exception):
    """A problem with an input or output file. Reported in one line; never shows text."""


def read_messages(path: Path) -> list[str]:
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (FileNotFoundError, IsADirectoryError):
        raise IntakeError(f"No such file: {path}") from None
    except UnicodeDecodeError as exc:
        raise IntakeError(f"{path.name} is not UTF-8 (byte {exc.start}). Save it as UTF-8.") from None
    return [m.strip() for m in SEPARATOR.split(raw.replace("\r\n", "\n")) if m.strip()]


def read_csv(path: Path) -> tuple[list[str], list[dict]]:
    """Header and rows. Missing cells become "" (hand-edited files); errors name the file and
    line, never the content (review)."""
    try:
        with path.open(encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh, restkey="__extra__")
            rows = []
            for row in reader:
                if row.get("__extra__"):
                    # An unquoted comma shifted cells past the header; silently dropping them
                    # hid REVIEW notes and lost data on the next rewrite (verification round).
                    raise IntakeError(f"{path.name}: line {reader.line_num} has more cells than "
                                      f"the header (an unquoted comma?). Fix it first.")
                rows.append({k: (v or "") for k, v in row.items() if k is not None})
            return list(reader.fieldnames or []), rows
    except PermissionError:
        raise IntakeError(f"{path.name} is open in another program (Excel?). Close it.") from None
    except UnicodeDecodeError as exc:
        raise IntakeError(f"{path.name} is not UTF-8 (byte {exc.start}).") from None
    except csv.Error as exc:
        raise IntakeError(f"{path.name}: CSV problem near line {reader.line_num}: "
                          f"{type(exc).__name__}.") from None


def read_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for p in paths:
        if p.name != "TEMPLATE.csv" and p.exists():
            rows += read_csv(p)[1]
    return rows


def _dedupe_key(text: str) -> str:
    """EXACT duplicates only (after redaction, whitespace and case). Messages that differ in
    amount, scam domain or look-alike letters are different evidence and are kept: masking
    and homoglyph folding here dropped them (review and verification round)."""
    return " ".join(text.casefold().split())


def _next_id(prefix: str, existing: list[dict]) -> int:
    nums = [int(m.group(1)) for r in existing
            if (m := re.fullmatch(re.escape(prefix) + r"-(\d+)", r.get("id", "")))]
    return max(nums, default=0) + 1


def _check_output_path(out: Path) -> None:
    root = repo_root().resolve()
    allowed = root / "data" / "interim"
    out_r = out.resolve()
    if out_r.is_relative_to(root) and not out_r.is_relative_to(allowed):
        sys.exit(f"Refusing to write unreviewed rows to {out}: inside the repository they must "
                 f"go to data/interim/ (git-ignored).")


def _write_atomically(out: Path, rows: list[dict]) -> None:
    """Write to a temporary file next to `out`, then replace it in one step: a failure half
    way can no longer leave an empty file (verification round). UTF-8 with BOM, so Excel
    shows ₹ and Hindi correctly."""
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".intake-", suffix=".csv", dir=out.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=COLUMNS)
            w.writeheader()
            w.writerows(rows)
        os.replace(tmp, out)
    except PermissionError:
        Path(tmp).unlink(missing_ok=True)
        raise IntakeError(f"{out.name} is open in another program (Excel?). Close it.") from None
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def cmd_add(args: argparse.Namespace) -> int:
    if args.source == "donation" and args.consent != "yes":
        sys.exit("Donated messages need consent: pass --consent yes only if the donor agreed "
                 "(labelling guidelines, section 1).")
    src = Path(args.input)
    root = repo_root().resolve()
    if src.resolve().is_relative_to(root) and not src.resolve().is_relative_to(root / "data" / "raw"):
        print("Warning: keep raw messages in data/raw/ (git-ignored), not elsewhere in the "
              "repository.", file=sys.stderr)
    messages = read_messages(src)
    labelled_dir = root / "data" / "labelled"
    existing = read_rows(sorted(labelled_dir.glob("*.csv")))
    out = Path(args.out or root / "data" / "interim" / f"intake_{date.today():%Y%m%d}.csv")
    _check_output_path(out)
    if out.exists():
        header, _ = read_csv(out)
        if header != COLUMNS:  # an edited file: appending would shift every column (review)
            raise IntakeError(f"{out.name} has different columns than expected; not appending. "
                              f"Use a new --out file.")
    # Every interim file counts for ids and duplicates, not only today's (review).
    interim = sorted((root / "data" / "interim").glob("**/*.csv"))
    already = read_rows(sorted(set(interim) | ({out} if out.exists() else set())))

    seen = {_dedupe_key(r.get("text", "")) for r in existing + already}
    redactions, skipped = [], 0
    for msg in messages:
        r = redact(msg)
        key = _dedupe_key(r.text)
        if key in seen:
            skipped += 1
            continue
        seen.add(key)
        redactions.append(r)

    # Near-duplicates of labelled rows: same campaign, different numbers or names.
    old_texts = [r.get("text", "") for r in existing]
    groups = (near_duplicate_groups(old_texts + [r.text for r in redactions])
              if redactions and old_texts else [])
    first_id_in_group: dict[int, str] = {}
    for i, row in enumerate(existing):
        first_id_in_group.setdefault(int(groups[i]) if len(groups) else -1, row.get("id", ""))

    n = _next_id(args.id_prefix, existing + already)
    rows, totals = [], Counter()
    for j, r in enumerate(redactions):
        totals.update(r.counts)
        notes = ["REVIEW: auto-redacted, read for names and other details before saving"]
        notes += r.warnings
        if len(groups):
            match = first_id_in_group.get(int(groups[len(existing) + j]))
            if match:
                notes.append(f"near-duplicate of {match} (same campaign? keep both in one split)")
        rows.append({"id": f"{args.id_prefix}-{n:04d}", "text": r.text, "url": "", "label": "",
                     "scam_class": "", "hard_negative": "", "source": args.source,
                     "synthetic": "1" if args.source == "synthetic" else "0",
                     "language": args.language, "consent": args.consent,
                     "notes": "; ".join(notes)})
        n += 1

    # Rewrite the whole file: appending after a last line without a newline glued the first
    # new row onto the old last row (review).
    previous = read_csv(out)[1] if out.exists() else []
    _write_atomically(out, previous + rows)

    print(f"{len(messages)} message(s) read; {len(rows)} row(s) written to {out}; "
          f"{skipped} exact duplicate(s) skipped.")
    print("Placeholders inserted: " + (", ".join(f"{k} x{v}" for k, v in sorted(totals.items()))
                                       or "none"))
    flagged = sum(1 for row in rows if "near-duplicate" in row["notes"])
    if flagged:
        print(f"{flagged} row(s) look like variants of already labelled rows (see notes).")
    print("Next: open the file, read every row, fill label / scam_class / hard_negative, remove "
          "the REVIEW note, then move the rows to data/labelled/. " + NAME_WARNING)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    # Expand wildcards ourselves: PowerShell passes "*.csv" through unexpanded, and the first
    # version then checked nothing and reported success (review).
    paths: list[Path] = []
    for arg in args.files:
        # A real file name containing "[" is used as is; "**" searches subfolders too.
        matches = ([arg] if Path(arg).is_file() or not glob.has_magic(arg)
                   else sorted(glob.glob(arg, recursive=True)))
        if not matches or not all(Path(m).is_file() for m in matches):
            print(f"No such file: {arg}", file=sys.stderr)
            return 2
        paths += [Path(m) for m in matches if Path(m).name != "TEMPLATE.csv"]
    found = checked = 0
    for path in paths:
        header, rows = read_csv(path)
        missing = {"id", "text", "notes"} - set(header)
        if missing:
            print(f"{path.name}: missing columns {sorted(missing)}; cannot check it.",
                  file=sys.stderr)
            return 2
        for n, row in enumerate(rows, start=2):  # line numbers as a spreadsheet shows them
            checked += 1
            # The id is shown only if it looks like one: a shifted cell could hold text.
            rid = row.get("id", "")
            where = f"{path.name}: line {n}" + (f" (id {rid})" if _ID_SHAPE.fullmatch(rid) else "")
            for col, value in row.items():  # every column, not only text/url/notes
                leftovers = find_pii(value)
                if leftovers:
                    found += 1
                    print(f"{where} may still contain in {col}: {', '.join(sorted(leftovers))}")
            if any("REVIEW:" in v for v in row.values()):
                found += 1
                print(f"{where} still has its REVIEW note")
    if not checked:
        print("No rows to check.", file=sys.stderr)
        return 2
    if found:
        print(f"{found} problem(s) found. " + NAME_WARNING)
        return 1
    print("No structured personal details found. " + NAME_WARNING)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add", help="redact raw messages into rows for labelling")
    a.add_argument("input", help="UTF-8 text file, messages separated by a line '---'")
    a.add_argument("--source", required=True, choices=SOURCES)
    a.add_argument("--language", required=True, choices=LANGUAGES)
    a.add_argument("--consent", default="n/a", choices=("yes", "n/a"))
    a.add_argument("--id-prefix", default="cur")
    a.add_argument("--out", help="default: data/interim/intake_<date>.csv")
    c = sub.add_parser("check", help="scan labelled CSV files for leftover personal details")
    c.add_argument("files", nargs="+")
    args = ap.parse_args(argv)
    try:
        return cmd_add(args) if args.cmd == "add" else cmd_check(args)
    except IntakeError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
