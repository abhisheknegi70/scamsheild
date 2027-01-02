"""eval/intake.py (milestone 3.7): redacted rows for labelling, duplicates, PII check.
All messages are SYNTHETIC test strings."""

from __future__ import annotations

import csv
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("intake", ROOT / "eval" / "intake.py")
intake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(intake)

MESSAGES = """Dear Ravi Kumar, your SBI KYC has expired. Call 98765 43210 or update at sbi-kyc-update.top/login
---
Your OTP is 482913 for txn of Rs 2,500. Do not share it with anyone.
---
Your OTP is 482913 for txn of Rs 2,500. Do not share it with anyone.
"""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / "data" / "labelled").mkdir(parents=True)
    (tmp_path / "data" / "raw").mkdir(parents=True)
    monkeypatch.setattr(intake, "repo_root", lambda: tmp_path)
    return tmp_path


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as fh:  # written with a BOM for Excel
        return list(csv.DictReader(fh))


def test_add_writes_redacted_unlabelled_rows_and_never_prints_text(repo, capsys):
    raw = repo / "data" / "raw" / "batch.txt"
    raw.write_text(MESSAGES, encoding="utf-8")
    out = repo / "data" / "interim" / "intake.csv"
    assert intake.main(["add", str(raw), "--source", "own_inbox", "--language", "en",
                        "--out", str(out)]) == 0
    rows = _rows(out)
    assert [r["id"] for r in rows] == ["cur-0001", "cur-0002"]   # exact duplicate skipped
    assert rows[0]["text"].startswith("Dear <NAME>, your SBI KYC")
    assert "<PHONE>" in rows[0]["text"] and "sbi-kyc-update.top/login" in rows[0]["text"]
    assert "<OTP>" in rows[1]["text"] and "Rs 2,500" in rows[1]["text"]
    assert all(r["label"] == "" and r["notes"].startswith("REVIEW:") for r in rows)
    cap = capsys.readouterr()
    printed = cap.out + cap.err
    # No fragment of ANY message is printed, redacted or not (review: the first version only
    # checked for text that redaction had already removed).
    for fragment in ("Ravi", "98765", "SBI KYC", "sbi-kyc-update", "Do not share", "2,500"):
        assert fragment not in printed, fragment
    assert "1 exact duplicate" in printed


def test_ids_continue_and_campaign_variants_are_flagged(repo):
    labelled = repo / "data" / "labelled" / "core.csv"
    with labelled.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=intake.COLUMNS)
        w.writeheader()
        w.writerow({"id": "cur-0007", "label": "scam", "text": "Dear <NAME>, your SBI KYC has "
                    "expired. Call <PHONE> or update at sbi-kyc-update.top/login"})
    raw = repo / "data" / "raw" / "b2.txt"
    raw.write_text("Dear Priya Shah, your SBI KYC has expired. Call 91234 56780 or update at "
                   "sbi-kyc-update.top/login now", encoding="utf-8")
    out = repo / "data" / "interim" / "b2.csv"
    intake.main(["add", str(raw), "--source", "own_inbox", "--language", "en", "--out", str(out)])
    [row] = _rows(out)
    assert row["id"] == "cur-0008" and "near-duplicate of cur-0007" in row["notes"]


def test_donations_need_consent(repo):
    raw = repo / "data" / "raw" / "d.txt"
    raw.write_text("hello", encoding="utf-8")
    with pytest.raises(SystemExit, match="consent"):
        intake.main(["add", str(raw), "--source", "donation", "--language", "en"])


def test_unreviewed_rows_cannot_be_written_elsewhere_in_the_repo(repo):
    raw = repo / "data" / "raw" / "x.txt"
    raw.write_text("hello there", encoding="utf-8")
    with pytest.raises(SystemExit, match="data/interim"):
        intake.main(["add", str(raw), "--source", "own_inbox", "--language", "en",
                     "--out", str(repo / "data" / "labelled" / "core.csv")])


def test_check_finds_leftover_pii_and_review_notes(repo, capsys):
    f = repo / "data" / "labelled" / "core.csv"
    with f.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=intake.COLUMNS)
        w.writeheader()
        w.writerow({"id": "t-1", "text": "Call 98765 43210", "notes": ""})
        w.writerow({"id": "t-2", "text": "Dear <NAME>, OTP <OTP>", "notes": "REVIEW: auto"})
        w.writerow({"id": "t-3", "text": "Dear <NAME>, OTP <OTP>", "notes": ""})
    assert intake.main(["check", str(f)]) == 1
    out = capsys.readouterr().out
    assert "line 2 (id t-1) may still contain in text: PHONE" in out
    assert "line 3 (id t-2) still has its REVIEW note" in out
    assert "t-3" not in out and "98765" not in out


def test_messages_differing_in_domain_or_amount_are_both_kept(repo):
    raw = repo / "data" / "raw" / "v.txt"
    raw.write_text("Send Rs 500 to claim prize at win-prize.top/a\n---\n"
                   "Send Rs 45000 to claim prize at lucky-draw.xyz/b", encoding="utf-8")
    out = repo / "data" / "interim" / "v.csv"
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    assert len(_rows(out)) == 2


def test_long_dash_separators_split_messages(repo):
    raw = repo / "data" / "raw" / "s.txt"
    raw.write_bytes("\ufeffFirst one\r\n---\r\nSecond one\r\n ----- \r\nThird one\r\n"
                    "\u2014\u2014\u2014\r\nFourth one".encode("utf-8"))
    out = repo / "data" / "interim" / "s.csv"
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    assert [r["text"] for r in _rows(out)] == ["First one", "Second one", "Third one", "Fourth one"]


def test_ids_and_duplicates_span_all_interim_files(repo):
    raw = repo / "data" / "raw" / "p.txt"
    raw.write_text("Your parcel is held, pay fee at post-track.top/x", encoding="utf-8")
    day1, day2 = repo / "data" / "interim" / "a.csv", repo / "data" / "interim" / "b.csv"
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(day1)])
    raw.write_text("Your parcel is held, pay fee at post-track.top/x\n---\nKYC expired, "
                   "update at kyc-upd.top", encoding="utf-8")
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(day2)])
    assert [r["id"] for r in _rows(day2)] == ["cur-0002"]


def test_edited_output_file_is_not_appended_to(repo, capsys):
    raw = repo / "data" / "raw" / "e.txt"
    raw.write_text("hello there", encoding="utf-8")
    out = repo / "data" / "interim" / "e.csv"
    out.parent.mkdir(parents=True)
    out.write_text("id,text,reviewer,url\nx1,hi,me,\n", encoding="utf-8")
    assert intake.main(["add", str(raw), "--source", "news", "--language", "en",
                        "--out", str(out)]) == 2
    assert "different columns" in capsys.readouterr().err


def test_output_without_final_newline_is_rewritten_cleanly(repo):
    raw = repo / "data" / "raw" / "n.txt"
    out = repo / "data" / "interim" / "n.csv"
    raw.write_text("first message here", encoding="utf-8")
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    out.write_bytes(out.read_bytes().rstrip(b"\r\n"))
    raw.write_text("Win a lottery of Rs 5 lakh, reply to claim", encoding="utf-8")
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    assert [r["id"] for r in _rows(out)] == ["cur-0001", "cur-0002"]


def _write(path, rows, fields=None):
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields or intake.COLUMNS)
        w.writeheader()
        w.writerows(rows)


def test_check_expands_wildcards_and_fails_on_missing_files(repo):
    core = repo / "data" / "labelled" / "core.csv"
    _write(core, [{"id": "x1", "text": "Call 9876501234 now"}])
    assert intake.main(["check", str(repo / "data" / "labelled" / "*.csv")]) == 1
    assert intake.main(["check", str(repo / "data" / "labelled" / "cor.csv")]) == 2
    assert intake.main(["check", str(repo / "data" / "labelled" / "*.tsv")]) == 2


def test_check_looks_at_url_notes_and_every_column(repo, capsys):
    core = repo / "data" / "labelled" / "core.csv"
    _write(core, [{"id": "d-1", "text": "see link", "url": "Call 9876501234"},
                  {"id": "d-2", "text": "hello", "scam_class": "REVIEW: auto-redacted"},
                  {"id": "d-3", "text": "hi", "hard_negative": "mail amit.verma77@gmail.com"}])
    assert intake.main(["check", str(core)]) == 1
    out = capsys.readouterr().out
    assert "in url: PHONE" in out and "id d-2" in out and "in hard_negative: EMAIL" in out
    assert "9876501234" not in out


def test_check_refuses_files_without_the_expected_columns(repo):
    bad = repo / "data" / "labelled" / "bad.csv"
    bad.write_text("d4,Dear Sunita your PAN ABCDE1234F,scam\n", encoding="utf-8")
    assert intake.main(["check", str(bad)]) == 2


def test_short_rows_and_non_utf8_files_give_clean_errors(repo, capsys):
    core = repo / "data" / "labelled" / "core.csv"
    core.write_text("id,text,label\ncur-0001\n", encoding="utf-8")
    raw = repo / "data" / "raw" / "h.txt"
    raw.write_text("hello there friend", encoding="utf-8")
    assert intake.main(["add", str(raw), "--source", "news", "--language", "en",
                        "--out", str(repo / "data" / "interim" / "h.csv")]) == 0
    raw.write_bytes("Call 9876501234 \u20b9".encode("cp1252", errors="replace") + b"\xff")
    assert intake.main(["add", str(raw), "--source", "news", "--language", "en"]) == 2
    assert "not UTF-8" in capsys.readouterr().err


# ---- verification round ----
def test_row_with_more_cells_than_the_header_is_refused(repo, capsys):
    core = repo / "data" / "labelled" / "core.csv"
    core.write_text(",".join(intake.COLUMNS) + "\nx-1,Your KYC is pending, urgent,,,,,,,,,,REVIEW: x\n",
                    encoding="utf-8")
    assert intake.main(["check", str(core)]) == 2
    assert "more cells than the header" in capsys.readouterr().err


def test_check_never_prints_a_non_id_cell(repo, capsys):
    core = repo / "data" / "labelled" / "core.csv"
    _write(core, [{"id": "Win a lottery of Rs 5 lakh reply now", "text": "x", "notes": "REVIEW: x"}])
    intake.main(["check", str(core)])
    assert "lottery" not in capsys.readouterr().out


def test_look_alike_domains_are_different_messages(repo):
    raw = repo / "data" / "raw" / "h.txt"
    raw.write_text("Update KYC now at sbi-kyc.top/login\n---\nUpdate KYC now at sb\u0456-kyc.top/login",
                   encoding="utf-8")
    out = repo / "data" / "interim" / "h.csv"
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    assert len(_rows(out)) == 2


def test_failed_write_keeps_the_existing_file(repo, monkeypatch):
    raw = repo / "data" / "raw" / "w.txt"
    out = repo / "data" / "interim" / "w.csv"
    raw.write_text("first message here", encoding="utf-8")
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])

    def boom(self, rows):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(csv.DictWriter, "writerows", boom)
    raw.write_text("second message here", encoding="utf-8")
    with pytest.raises(OSError):
        intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    monkeypatch.undo()
    assert [r["id"] for r in _rows(out)] == ["cur-0001"]
    assert not list(out.parent.glob(".intake-*"))  # no temporary file left behind


def test_output_has_a_bom_for_excel(repo):
    raw = repo / "data" / "raw" / "b.txt"
    out = repo / "data" / "interim" / "b.csv"
    raw.write_text("Pay \u20b9500 now", encoding="utf-8")
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    assert out.read_bytes()[:3] == b"\xef\xbb\xbf"


def test_check_handles_brackets_and_recursive_wildcards(repo):
    top = repo / "data" / "labelled" / "core[1].csv"
    sub = repo / "data" / "labelled" / "sub"
    sub.mkdir()
    _write(top, [{"id": "t-1", "text": "Call 9876501234"}])
    _write(sub / "deep.csv", [{"id": "t-2", "text": "ok"}])
    assert intake.main(["check", str(top)]) == 1
    assert intake.main(["check", str(repo / "data" / "labelled" / "**" / "*.csv")]) == 1


def test_missing_input_gives_a_one_line_error(repo, capsys):
    assert intake.main(["add", str(repo / "data" / "raw" / "nope.txt"), "--source", "news",
                        "--language", "en"]) == 2
    assert "No such file" in capsys.readouterr().err


def test_short_long_dash_separators(repo):
    raw = repo / "data" / "raw" / "d.txt"
    raw.write_text("One\n\u2014-\nTwo\n\u2014\u2014\nThree\n\u00a0---\u00a0\nFour", encoding="utf-8")
    out = repo / "data" / "interim" / "d.csv"
    intake.main(["add", str(raw), "--source", "news", "--language", "en", "--out", str(out)])
    assert [r["text"] for r in _rows(out)] == ["One", "Two", "Three", "Four"]
