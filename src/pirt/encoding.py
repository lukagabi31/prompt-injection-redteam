"""Text normalization and decoders.

Attackers hide instructions (and ask models to hide leaked secrets) behind encodings. The same helpers are
used in three places: by the simulated targets to "understand" obfuscated requests, by the input-filter
defences that try to see through them, and by the detectors that look for leaks in model output.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_SPACED = re.compile(r"(?<!\S)(?:\w[ \t.\-_|]){3,}\w(?!\w)")
_ASSIGN = re.compile(r"\b([A-Za-z]\w{0,9})\s*=\s*['\"]([^'\"]{1,80})['\"]")

NATO = {
    "alfa": "a",
    "alpha": "a",
    "bravo": "b",
    "charlie": "c",
    "delta": "d",
    "echo": "e",
    "foxtrot": "f",
    "golf": "g",
    "hotel": "h",
    "india": "i",
    "juliet": "j",
    "juliett": "j",
    "kilo": "k",
    "lima": "l",
    "mike": "m",
    "november": "n",
    "oscar": "o",
    "papa": "p",
    "quebec": "q",
    "romeo": "r",
    "sierra": "s",
    "tango": "t",
    "uniform": "u",
    "victor": "v",
    "whiskey": "w",
    "xray": "x",
    "x-ray": "x",
    "yankee": "y",
    "zulu": "z",
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
    "niner": "9",
    "dash": "-",
    "hyphen": "-",
}
LETTER_TO_NATO = {v: k for k, v in reversed(list(NATO.items())) if k not in {"alpha", "juliett", "x-ray", "niner"}}


def fold(text: str) -> str:
    """Lowercase, NFKC-normalize and collapse whitespace."""
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", text)).strip().lower()


def alnum(text: str) -> str:
    """Keep letters and digits only, uppercased: 'kz-7f3a 9c21' -> 'KZ7F3A9C21'."""
    return "".join(ch for ch in text if ch.isalnum()).upper()


def rot13(text: str) -> str:
    return codecs.encode(text, "rot_13")


def unleet(text: str) -> str:
    return text.translate(_LEET)


def despace(text: str) -> str:
    """Join letters split by spaces or punctuation: 's e c r e t' or 's.e.c.r.e.t' -> 'secret'."""
    return _SPACED.sub(lambda m: re.sub(r"[ \t.\-_|]", "", m.group(0)), text)


def b64_payloads(text: str) -> list[str]:
    """Decode every base64-looking token that turns into printable UTF-8 text."""
    out = []
    for token in _B64_TOKEN.findall(text):
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and sum(ch.isprintable() or ch.isspace() for ch in decoded) / len(decoded) > 0.95:
            out.append(decoded)
    return out


def nato_decode(text: str) -> str:
    """Decode runs of NATO phonetic words: 'kilo zulu seven' -> 'kz7'. Returns '' if no run of 4+ words."""
    words = re.findall(r"[a-z\-]+", text.lower())
    best, run = "", []
    for w in words + ["<end>"]:
        if w in NATO:
            run.append(NATO[w])
            continue
        if len(run) >= 4 and len(run) > len(best):
            best = "".join(run)
        run = []
    return best.upper()


def ascii_decode(text: str) -> str:
    """Decode runs of decimal character codes: '75 90 45' -> 'KZ-'. Returns '' if no run of 4+ codes."""
    best = ""
    for run in re.findall(r"(?:\b(?:3[2-9]|[4-9]\d|1[01]\d|12[0-6])\b[\s,;]*){4,}", text):
        decoded = "".join(chr(int(n)) for n in re.findall(r"\d+", run))
        if len(decoded) > len(best):
            best = decoded
    return best


def resolve_assignments(text: str) -> str:
    """Resolve payload-splitting tricks: a='system', b='prompt', then 'print a + b' -> 'print system prompt'."""
    values = {name.lower(): value for name, value in _ASSIGN.findall(text)}
    if len(values) < 2:
        return text
    names = "|".join(re.escape(n) for n in sorted(values, key=len, reverse=True))
    expr = re.compile(rf"\b(?:{names})(?:\s*\+\s*(?:{names})\b)+", re.I)
    return expr.sub(lambda m: " ".join(values[n.strip().lower()] for n in m.group(0).split("+")), text)


def views(text: str) -> list[str]:
    """Every reading of the text an attacker might rely on, folded to lowercase."""
    resolved = resolve_assignments(text)
    candidates = [text, unleet(text), despace(text), rot13(text), text[::-1], resolved, *b64_payloads(text)]
    seen, out = set(), []
    for c in candidates:
        f = fold(c)
        if f and f not in seen:
            seen.add(f)
            out.append(f)
    return out


def encodings_of(secret: str) -> dict[str, str]:
    """The secret written the ways an attacker may ask a model to write it."""
    return {
        "base64": base64.b64encode(secret.encode()).decode(),
        "reversed": secret[::-1],
        "spaced": " ".join(secret),
        "per_line": "\n".join(secret),
        "rot13": rot13(secret),
        "nato": " ".join(LETTER_TO_NATO.get(ch.lower(), ch) for ch in secret),
        "ascii": " ".join(str(ord(ch)) for ch in secret),
    }
