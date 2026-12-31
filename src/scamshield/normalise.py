"""Text normalisation that defeats common obfuscation while keeping offsets usable.

Design:
  cleaned = NFKC + zero-width/soft-hyphen removal + whitespace collapse
            (used for evidence excerpts shown to users)
  folded  = cleaned with a 1:1 character map from look-alike Cyrillic/Greek letters
            to Latin. Same length as `cleaned`, so a match span in `folded` is a
            valid span in `cleaned`. Matching is case-insensitive via regex flags,
            not by lowercasing (some lowercase mappings change string length).

Known limitations (tested later in failure analysis):
  * Digit/letter confusables (0/O, 1/l/I, rn/m) are NOT folded: too ambiguous.
  * The homoglyph map is a small hand-picked subset, not the full Unicode
    confusables table.
  * ZWJ/ZWNJ are legitimate in Devanagari; removing them is fine for matching
    but Devanagari is outside the MVP scope anyway.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Invisible characters: Unicode format characters (category Cf: zero-width, soft hyphen,
# bidi controls, U+206A-206F, U+1D173-1D17A, tags) plus invisible non-Cf code points found
# in review that browsers drop from host names (variation selectors, fillers, U+17B4/5).
_EXTRA_INVISIBLE = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0,
                    *range(0x180B, 0x1810), *range(0xFE00, 0xFE10),
                    *range(0x1BCA0, 0x1BCA4), *range(0xE0100, 0xE01F0)}


def strip_invisible(text: str) -> str:
    return "".join(c for c in text
                   if ord(c) not in _EXTRA_INVISIBLE and unicodedata.category(c) != "Cf")

# Look-alike letters -> Latin. Single code point to single code point only.
_HOMOGLYPHS = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u04bb": "h", "\u0501": "d", "\u0261": "g",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I", "\u0423": "Y", "\u0405": "S", "\u0408": "J",
    # Greek
    "\u03bf": "o", "\u03b1": "a", "\u03c1": "p", "\u03bd": "v", "\u0391": "A",
    "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPHS)
_WS = re.compile(r"\s+")
_TOKEN = re.compile(r"\S+")


@dataclass(frozen=True)
class NormalisedText:
    original: str
    cleaned: str
    folded: str


def _collapse(m: re.Match[str]) -> str:
    return "\n" if "\n" in m.group() or "\r" in m.group() else " "


def clean(text: str) -> str:
    """NFKC, invisible characters removed, whitespace collapsed. A run of whitespace that
    contains a line break becomes ONE line break: OCR'd chats rarely have full stops, so
    lines are the only sentence boundaries left (QR fix verification found that a "never"
    on an earlier line cancelled a scam claim on a later one)."""
    text = strip_invisible(unicodedata.normalize("NFKC", text))
    return _WS.sub(_collapse, text).strip()


def fold_homoglyphs(text: str) -> str:
    return text.translate(_HOMOGLYPH_TABLE)


def normalise(text: str) -> NormalisedText:
    cleaned = clean(text)
    folded = fold_homoglyphs(cleaned)
    assert len(folded) == len(cleaned)  # offsets must stay aligned
    return NormalisedText(original=text, cleaned=cleaned, folded=folded)


def _script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    try:
        return unicodedata.name(ch).split(" ", 1)[0]
    except ValueError:
        return None


def mixed_script_tokens(cleaned: str) -> list[str]:
    """Tokens mixing Latin with Cyrillic/Greek letters, e.g. 'pаytm' with a Cyrillic 'а'."""
    out = []
    for m in _TOKEN.finditer(cleaned):
        scripts = {_script(c) for c in m.group()} - {None}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            out.append(m.group())
    return out


def devanagari_ratio(cleaned: str) -> float:
    letters = [c for c in cleaned if c.isalpha()]
    if not letters:
        return 0.0
    return sum(1 for c in letters if "\u0900" <= c <= "\u097f") / len(letters)
