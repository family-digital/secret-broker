"""Replace every stored value, in the encodings a backend is likely to echo it in, by a marker.

For each value the redactor looks for:

- the value itself, and the value as a JSON string would escape it (with or without ``\\/``,
  with ``<``, ``>`` and ``&`` as ``\\u003c``, ``\\u003e`` and ``\\u0026`` as Go writes them, and
  with upper- or lower-case hex in ``\\u`` escapes);
- its standard and URL-safe base64, with and without padding, and the part of its base64 that
  does not depend on what comes before it, at each of the three byte offsets (so the value is
  found inside a longer base64 text such as an HTTP Basic credential, ``user:value``);
- its URL encoding (``quote``, ``quote_plus``, with upper- or lower-case hex);
- its hex, in lower and upper case, and its ISO-8859-1 bytes when it has any non-ASCII letter;
- the value upper- or lower-cased, HTML-escaped, and in UTF-16 (either byte order);
- when the value is itself base64 or hex text, the bytes it decodes to, and those bytes in the
  other base64 alphabet and in hex (an API that takes base64 and serves the bytes).

Not found (see docs/threat-model.md): a value split into pieces (for example across two JSON
fields), reversed, in mixed case, compressed, encrypted, hashed, in another character encoding
than those above, or encoded twice. Longer patterns are replaced first, in one pass over the bytes.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import html
import json
import re
from collections.abc import Mapping
from urllib.parse import quote, quote_plus

_PERCENT = re.compile(rb"%[0-9A-F]{2}")


def marker(name: str) -> str:
    return f"[REDACTED:{name}]"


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


_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-f]{4})")
_BASE64_TEXT = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_HEX_TEXT = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
# The fewest decoded bytes worth redacting; shorter runs would match ordinary binary data.
_MIN_DECODED = 6


def _json_forms(value: str) -> set[str]:
    """The value inside a JSON string, as the common JSON encoders write it."""
    found: set[str] = set()
    for text in (json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]):
        for slash in (False, True):
            for html_safe in (False, True):
                t = text.replace("/", "\\/") if slash else text
                if html_safe:
                    t = t.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
                found.add(t)
                found.add(_UNICODE_ESCAPE.sub(lambda m: "\\u" + m.group(1).upper(), t))
    return found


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
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        full = encode(raw)
        found.add(full)
        found.add(full.rstrip(b"="))
        found |= _b64_cores(raw, encode)
    for quoted in (quote(value, safe=""), quote(value), quote_plus(value)):
        q = quoted.encode("ascii")
        found.add(q)
        found.add(_PERCENT.sub(lambda m: m.group(0).lower(), q))
    hexed = binascii.hexlify(raw)
    found.add(hexed)
    found.add(hexed.upper())
    found |= _decoded(value)
    # ISO-8859-1: how http.client sends a header value, and how some backends write text.
    with contextlib.suppress(UnicodeEncodeError):
        found.add(value.encode("latin-1"))
    # The value upper- or lower-cased (a backend that normalizes case), HTML-escaped, and in
    # UTF-16 (a backend or file format that writes text in two bytes per character).
    found.add(value.lower().encode("utf-8"))
    found.add(value.upper().encode("utf-8"))
    found.add(html.escape(value, quote=True).encode("utf-8"))
    found.add(html.escape(value, quote=False).encode("utf-8"))
    found.add(html.escape(value, quote=True).replace("&#x27;", "&#39;").encode("utf-8"))
    found.add(value.encode("utf-16-le"))
    found.add(value.encode("utf-16-be"))
    return {f for f in found if f}


class Redactor:
    """Replaces the values it was given, and their encodings, with [REDACTED:NAME]."""

    def __init__(self, values: Mapping[str, str]) -> None:
        patterns: dict[bytes, str] = {}
        for name, value in values.items():
            for form in forms(value):
                patterns.setdefault(form, name)
        self._names = patterns
        ordered = sorted(patterns, key=len, reverse=True)
        self._pattern = re.compile(b"|".join(re.escape(p) for p in ordered)) if ordered else None
        self.longest = max((len(p) for p in ordered), default=0)

    def apply(self, data: bytes) -> bytes:
        if self._pattern is None:
            return data
        return self._pattern.sub(lambda m: marker(self._names[m.group(0)]).encode(), data)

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
            out += marker(self._names[m.group(0)]).encode()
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
