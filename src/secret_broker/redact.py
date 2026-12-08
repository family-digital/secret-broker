"""Replace every stored value, in the encodings a backend is likely to echo it in, by a marker.

For each value the redactor looks for:

- the value itself, and the value as a JSON string writes it: each ASCII punctuation character
  as it is or as a ``\\u00XX`` escape (``/`` also as ``\\/``, ``"`` and ``\\`` as ``\\"`` and
  ``\\\\``), letters outside ASCII as they are or escaped, hex in either case;
- the value HTML-escaped: ``& < > " '`` as named, decimal or hex character references, the
  quotes also as they are;
- its URL encoding: every character outside letters, digits and ``-_.`` percent-encoded, except
  that each of ``~!*'()/:@$,;=+&?`` may also be left as it is and a space may be ``+``, hex in
  either case;
- its standard and URL-safe base64, with and without padding, and the part of its base64 that
  does not depend on what comes before it, at each of the three byte offsets (so the value is
  found inside a longer base64 text such as an HTTP Basic credential, ``user:value``);
- its hex, in lower and upper case, and its ISO-8859-1 bytes when it has any non-ASCII letter;
- the value upper- or lower-cased, and in UTF-16 (either byte order);
- when the value is itself base64 or hex text, the bytes it decodes to, and those bytes in the
  other base64 alphabet and in hex (an API that takes base64 and serves the bytes).

An encoder writes every occurrence of a character alike, so the redactor tries each choice per
distinct character, every combination when there are at most ``MAX_COMBINATIONS``, and past that
the choices common encoders make (Python, Go, .NET, PHP, Java, JavaScript, Ruby).

Not found (see docs/threat-model.md): a value split into pieces (for example across two JSON
fields), reversed, in mixed case, compressed, encrypted, hashed, in another character encoding
than those above, or encoded twice. Longer patterns are replaced first, in one pass over the bytes.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import itertools
import math
import re
import string
from collections.abc import Iterable, Mapping
from typing import Any

# The most ways to write one value's special characters, per encoding, tried in full; and the
# longest value they are tried for (a longer one, such as a PEM key, gets the common encoders'
# choices only, which keeps the redactor quick to build).
MAX_COMBINATIONS = 64
MAX_COMBINED_LENGTH = 256

_PERCENT = re.compile(rb"%[0-9A-F]{2}")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-f]{4})")
_BASE64_TEXT = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_HEX_TEXT = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
# The fewest decoded bytes worth redacting; shorter runs would match ordinary binary data.
_MIN_DECODED = 6


def marker(name: str | None) -> str:
    """What a value is replaced with: [REDACTED:NAME], or [REDACTED] when the name is not to be
    shown (a secret the HTTP caller may not use, whose name it is not told)."""
    return "[REDACTED]" if name is None else f"[REDACTED:{name}]"


def _b64_cores(raw: bytes, encode) -> set[bytes]:  # type: ignore[no-untyped-def]
    """The base64 characters that depend only on `raw`, for raw placed at byte offset 0, 1 or 2."""
    cores = set()
    n = len(raw)
    for k in range(3):
        encoded = encode(b"\0" * k + raw + b"\0\0")
        start = -(-8 * k // 6)  # ceil(8k/6)
        end = (8 * (k + n)) // 6
        core = encoded[start:end]
        if len(core) >= 6:
            cores.add(core)
    return cores


def _spellings(
    value: str,
    options: Mapping[str, tuple[str, ...]],
    styles: Iterable[Mapping[str, str]],
    default: Any,
    tied: str = "",
) -> set[str]:
    """The ways to write `value` when each distinct character in `options` may be written as any
    of its options, the same way at every occurrence.

    Every combination when there are at most MAX_COMBINATIONS and the value is at most
    MAX_COMBINED_LENGTH long; besides, `styles` (each maps some characters to a spelling; a
    character a style does not name takes its first option). The characters in `tied` take the
    same position in their option lists (an escaper writes them in one style). A character not in
    `options` is written as default(c).
    """
    distinct = set(value)
    present = sorted(c for c in distinct if c in options)
    base = {ord(c): default(c) for c in distinct if c not in options}
    base |= {ord(c): options[c][0] for c in present}
    choices: list[Mapping[str, str]] = []
    groups = [c for c in present if c not in tied]
    together = "".join(c for c in present if c in tied)
    sizes = [len(options[c]) for c in groups] + ([len(options[together[0]])] if together else [])
    if math.prod(sizes) <= MAX_COMBINATIONS and len(value) <= MAX_COMBINED_LENGTH:
        lists: list[Iterable[Any]] = [options[c] for c in groups]
        if together:
            lists.append(range(len(options[together[0]])))
        for pick in itertools.product(*lists):
            choice = dict(zip(groups, pick, strict=False))
            if together:
                choice |= {c: options[c][pick[-1]] for c in together}
            choices.append(choice)
    choices += list(styles)
    found = set()
    for choice in choices:
        table = base | {ord(c): s for c, s in choice.items() if c in distinct}
        found.add(value.translate(table))
    return found


# JSON ----------------------------------------------------------------------------------------


def _json_char(c: str, ascii_only: bool) -> str:
    """How Python's json writes a character that is not ASCII punctuation."""
    if ord(c) < 0x20 or (ascii_only and ord(c) > 0x7E):
        code = ord(c)
        if code > 0xFFFF:  # a surrogate pair
            code -= 0x10000
            return f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"
        return {"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}.get(
            c, f"\\u{code:04x}"
        )
    return c


def _json_options() -> dict[str, tuple[str, ...]]:
    options: dict[str, tuple[str, ...]] = {}
    for c in string.punctuation:
        escaped = f"\\u{ord(c):04x}"
        if c == '"':
            options[c] = ('\\"', escaped)
        elif c == "\\":
            options[c] = ("\\\\", escaped)
        elif c == "/":
            options[c] = ("/", "\\/", escaped)
        else:
            options[c] = (c, escaped)
    return options


_JSON_OPTIONS = _json_options()


def _escaping(chars: str, slash: bool = False) -> dict[str, str]:
    style = {c: _JSON_OPTIONS[c][-1] for c in chars}
    if slash:
        style["/"] = "\\/"
    return style


# What common JSON encoders escape beyond Python's defaults: Go and Rails (<, >, &), PHP's
# JSON_HEX_* flags (and its \/), .NET's System.Text.Json (+ ' " < > & `), or every punctuation
# character (some hardened encoders).
_JSON_STYLES = [
    _escaping(chars, slash)
    for chars in ("", "<>&", "<>&'\"", "+'\"<>&`", string.punctuation)
    for slash in (False, True)
]


def _json_forms(value: str) -> set[str]:
    """The value inside a JSON string, as the common JSON encoders write it."""
    found: set[str] = set()
    modes = (True, False) if any(ord(c) > 0x7E for c in value) else (True,)
    for ascii_only in modes:
        for text in _spellings(
            value, _JSON_OPTIONS, _JSON_STYLES, lambda c, a=ascii_only: _json_char(c, a)
        ):
            found.add(text)
            found.add(_UNICODE_ESCAPE.sub(lambda m: "\\u" + m.group(1).upper(), text))
    return found


# HTML ----------------------------------------------------------------------------------------

# & < > as names, decimal or hex references, in one style (tied); each quote as a name, as it
# is, or a decimal or hex reference. At most 3 x 4 x 5 = 60 combinations, then hex in both cases.
_HTML_OPTIONS: dict[str, tuple[str, ...]] = {
    "&": ("&amp;", "&#38;", "&#x26;"),
    "<": ("&lt;", "&#60;", "&#x3c;"),
    ">": ("&gt;", "&#62;", "&#x3e;"),
    '"': ("&quot;", '"', "&#34;", "&#x22;"),
    "'": ("&#x27;", "'", "&#39;", "&#039;", "&apos;"),
}
# For a value too long to try every combination: Python, Go, Ruby and .NET, PHP, Java's
# escapeHtml4, HTML5 names, all decimal, all hex.
_HTML_STYLES = [
    {},
    {'"': '"', "'": "'"},
    {'"': "&#34;", "'": "&#39;"},
    {"'": "&#39;"},
    {"'": "&#039;"},
    {"'": "'"},
    {"'": "&apos;"},
    {"&": "&#38;", "<": "&#60;", ">": "&#62;", '"': "&#34;", "'": "&#39;"},
    {"&": "&#x26;", "<": "&#x3c;", ">": "&#x3e;", '"': "&#x22;"},
]
_HEX_REFERENCE = re.compile(r"&#x([0-9a-f]+);")


def _html_forms(value: str) -> set[str]:
    found = _spellings(value, _HTML_OPTIONS, _HTML_STYLES, lambda c: c, tied="&<>")
    # Some escapers write every ASCII punctuation character as a reference.
    for reference in ("&#{};", "&#x{:x};"):
        found.add(
            "".join(reference.format(ord(c)) if c in string.punctuation else c for c in value)
        )
    return found | {
        _HEX_REFERENCE.sub(lambda m: m.group(0).upper().replace("&#X", "&#x"), f) for f in found
    }


# URL encoding --------------------------------------------------------------------------------

# Characters some URL encoders leave as they are and others percent-encode.
_URL_SOMETIMES = "~!*'()/:@$,;=+&?"


def _percent(c: str) -> str:
    return "".join(f"%{b:02X}" for b in c.encode("utf-8"))


_URL_OPTIONS: dict[str, tuple[str, ...]] = {c: (_percent(c), c) for c in _URL_SOMETIMES}
_URL_OPTIONS[" "] = ("%20", "+")


def _keeping(kept: str, plus: bool = False) -> dict[str, str]:
    style = {c: c for c in kept}
    if plus:
        style[" "] = "+"
    return style


# Python's quote (safe="" and "/") and quote_plus, Go's QueryEscape and PathEscape, JavaScript's
# encodeURIComponent and encodeURI, Java's URLEncoder, .NET's WebUtility.UrlEncode, PHP's
# urlencode and rawurlencode.
_URL_STYLES = [
    _keeping("~"),
    _keeping("~/"),
    _keeping("~", plus=True),
    _keeping("$&+,:;=@~"),
    _keeping("!~*'()"),
    _keeping("!~*'();,/?:@&=+$"),
    _keeping("*", plus=True),
    _keeping("!*()", plus=True),
    _keeping("", plus=True),
    _keeping(""),
]


def _url_char(c: str) -> str:
    return c if c.isascii() and (c.isalnum() or c in "-_.") else _percent(c)


def _url_forms(value: str) -> set[str]:
    found = set()
    for text in _spellings(value, _URL_OPTIONS, _URL_STYLES, _url_char):
        found.add(text)
        found.add(_PERCENT.sub(lambda m: m.group(0).lower(), text.encode()).decode())
    return found


# Decoded values ------------------------------------------------------------------------------


def _decoded(value: str) -> set[bytes]:
    """The bytes a value decodes to when it is base64 or hex text, and their re-encodings."""
    text = value.strip()
    candidates: list[bytes] = []
    if _HEX_TEXT.match(text):
        candidates.append(bytes.fromhex(text))
    if _BASE64_TEXT.match(text):
        standard = text.replace("-", "+").replace("_", "/").rstrip("=")
        with contextlib.suppress(ValueError, binascii.Error):
            candidates.append(
                base64.b64decode(standard + "=" * (-len(standard) % 4), validate=True)
            )
    found: set[bytes] = set()
    for data in candidates:
        if len(data) < _MIN_DECODED:
            continue
        found.add(data)
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            found.add(encode(data))
            found.add(encode(data).rstrip(b"="))
        found.add(binascii.hexlify(data))
        found.add(binascii.hexlify(data).upper())
    return found


def forms(value: str) -> set[bytes]:
    """Every encoding of `value` the redactor replaces."""
    raw = value.encode("utf-8")
    found = {raw}
    found |= {f.encode("utf-8") for f in _json_forms(value)}
    found |= {f.encode("utf-8") for f in _html_forms(value)}
    found |= {f.encode("ascii") for f in _url_forms(value)}
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        full = encode(raw)
        found.add(full)
        found.add(full.rstrip(b"="))
        found |= _b64_cores(raw, encode)
    hexed = binascii.hexlify(raw)
    found.add(hexed)
    found.add(hexed.upper())
    found |= _decoded(value)
    # ISO-8859-1: how http.client sends a header value, and how some backends write text.
    with contextlib.suppress(UnicodeEncodeError):
        found.add(value.encode("latin-1"))
    # The value upper- or lower-cased (a backend that normalizes case), and in UTF-16 (a backend
    # or file format that writes text in two bytes per character).
    found.add(value.lower().encode("utf-8"))
    found.add(value.upper().encode("utf-8"))
    found.add(value.encode("utf-16-le"))
    found.add(value.encode("utf-16-be"))
    return {f for f in found if f}


# Matching ------------------------------------------------------------------------------------


def _trie_pattern(words: Iterable[bytes]) -> bytes:
    """One regular expression matching any of `words`, the longest one at a given start.

    The words are put in a trie, so the expression's size grows with the bytes the words do not
    share and matching tries each next byte once, however many words share a prefix. At each
    node the longer continuations come before ending there.
    """

    def emit(words: list[bytes]) -> bytes:  # sorted, distinct
        if not words:
            return b""
        ends_here = words[0] == b""
        branches = []
        rest = words[1:] if ends_here else words
        for _, run in itertools.groupby(rest, key=lambda w: w[0]):
            group = list(run)
            shared = _shared_prefix(group[0], group[-1])  # sorted: first and last bound it
            tails = [w[shared:] for w in group]
            more = emit(tails) if len(tails) > 1 else b""
            branches.append(re.escape(group[0][:shared]) + more)
        if not branches:
            return b""
        either = branches[0] if len(branches) == 1 else b"(?:" + b"|".join(branches) + b")"
        if ends_here:
            return (b"(?:" + either + b")?") if len(branches) == 1 else either + b"?"
        return either

    return emit(sorted(set(words)))


def _shared_prefix(a: bytes, b: bytes) -> int:
    """The length of the prefix two byte strings share."""
    low, high = 0, min(len(a), len(b))
    while low < high:
        middle = (low + high + 1) // 2
        if a[:middle] == b[:middle]:
            low = middle
        else:
            high = middle - 1
    return low


class Redactor:
    """Replaces the values it was given, and their encodings, with [REDACTED:NAME], or with
    [REDACTED] for the names in `unnamed`.

    `matched` collects the names of the values it has replaced (named or not), so a caller can
    tell which values an output held.
    """

    def __init__(self, values: Mapping[str, str], unnamed: Iterable[str] = ()) -> None:
        patterns: dict[bytes, str] = {}
        for name, value in values.items():
            for form in forms(value):
                patterns.setdefault(form, name)
        hidden = frozenset(unnamed)
        self._markers = {name: marker(None if name in hidden else name).encode() for name in values}
        self._names = patterns
        self._pattern = re.compile(_trie_pattern(patterns)) if patterns else None
        self.longest = max((len(p) for p in patterns), default=0)
        self.matched: set[str] = set()

    def _replace(self, m: re.Match[bytes]) -> bytes:
        name = self._names[m.group(0)]
        self.matched.add(name)
        return self._markers[name]

    def apply(self, data: bytes) -> bytes:
        if self._pattern is None:
            return data
        return self._pattern.sub(self._replace, data)

    def names_in(self, data: bytes) -> set[str]:
        """The names of the values `data` holds, without recording them in `matched`."""
        if self._pattern is None:
            return set()
        return {self._names[m.group(0)] for m in self._pattern.finditer(data)}

    def bytes_limited(self, data: bytes, limit: int) -> bytes:
        """The first `limit` bytes of data, redacted.

        A value that starts before the limit is replaced whole even if it runs past it, so no part
        of a value is returned. `data` should hold at least `self.longest` bytes past the limit
        when there are that many, so a value starting before the limit is complete in it.
        """
        if self._pattern is None:
            return data[:limit]
        out = bytearray()
        pos = 0
        for m in self._pattern.finditer(data):
            if m.start() >= limit:
                break
            out += data[pos : m.start()]
            out += self._replace(m)
            pos = m.end()
        if pos < limit:
            out += data[pos:limit]
        return bytes(out)

    def text(self, text: str) -> str:
        if self._pattern is None:
            return text
        data = text.encode("utf-8", errors="surrogatepass")
        return self.apply(data).decode("utf-8", errors="replace")

    def wire(self, text: str) -> str:
        """Text that http.client decoded as ISO-8859-1 (a header value, a reason phrase): redacted
        on the bytes as they came, then read as UTF-8, so a value echoed as UTF-8 bytes is found."""
        try:
            data = text.encode("latin-1")
        except UnicodeEncodeError:
            return self.text(text)
        return self.apply(data).decode("utf-8", errors="replace")

    def wire_bytes(self, text: str) -> bytes:
        """The bytes a header value came as (see `wire`), for names_in."""
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError:
            return text.encode("utf-8", errors="surrogatepass")

    def any(self, value: object) -> object:
        """A copy of a JSON-like value with every string redacted."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list | tuple):
            return [self.any(v) for v in value]
        if isinstance(value, dict):
            return {self.text(str(k)): self.any(v) for k, v in value.items()}
        return value


EMPTY = Redactor({})
