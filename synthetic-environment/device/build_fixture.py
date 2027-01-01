#!/usr/bin/env python3
"""Build a synthetic macOS home folder for validating the DataShield device agent (M6).

Usage:
    python3 build_fixture.py <out_dir> [--seed N] [--layout macos|linux|windows]

Creates <out_dir>/home/ (a fake Mac home folder with AI tool configs, reached folders,
planted FAKE secrets, decoys and unreached folders) and <out_dir>/expected.json (what the
agent should find, and what it must not report). See README.md in this folder.

Every secret-shaped value is generated at build time from a seeded random generator, so no
secret-shaped literal exists in this file (GitHub push protection) and two builds with the
same seed are identical apart from the absolute <out_dir> prefix. Nothing here is a real
credential. Python 3 standard library only.

--layout puts Claude Desktop's config and Cursor's user folder where that system keeps them
(macOS ~/Library/Application Support, Linux ~/.config, Windows ~/AppData/Roaming); everything
else, and expected.json apart from those config paths, is the same for every layout.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import string
import sys
import urllib.parse
import zipfile
import zlib
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

FIXTURE_VERSION = 7

# Tool IDs and rule IDs: docs agreed for wave 1 (interfaces.md). Keep in sync with the agent.
TOOL_IDS = ("claude-desktop", "cursor", "claude-code")
RULE_IDS = (
    "aws-access-key-id",
    "aws-secret-access-key",
    "github-token",
    "slack-token",
    "stripe-secret-key",
    "openai-api-key",
    "anthropic-api-key",
    "private-key",
    "gcp-service-account-key",
    "card-number",
    "aadhaar-number",
    "passport-mrz",
    "pan-number",
    "passport-number",
    "sensitive-file-name",
    "generic-secret-assignment",
)

UPPER_DIGITS = string.ascii_uppercase + string.digits
ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"
URLSAFE = ALNUM + "-_"
HEX = "0123456789abcdef"

# Names that make an env-style assignment look like a secret to the generic rule.
GENERIC_NAME = re.compile(r"(password|secret|token|api_key)", re.IGNORECASE)
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")

MAX_FILE_BYTES = 1024 * 1024  # scanner default (1 MiB)


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        x = int(ch)
        if i % 2:
            x = x * 2 - 9 if x > 4 else x * 2
        total += x
    return total % 10 == 0


_VD = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VP = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def mrz_digit(field: str) -> str:
    def value(ch: str) -> int:
        if ch.isdigit():
            return int(ch)
        return ord(ch) - ord("A") + 10 if ch.isalpha() else 0

    return str(sum(value(ch) * (7, 3, 1)[i % 3] for i, ch in enumerate(field)) % 10)


# -- documents (PDF, Word, Excel) built with the standard library --------------------------
# Small but well-formed files, written the way common tools write them, so the agent's
# document readers are tested end to end. Fixed zip timestamps keep builds identical.

_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
_WORD_NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
_TYPES = '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'


def _zip(parts: dict[str, str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(parts):
            z.writestr(zipfile.ZipInfo(name, date_time=_ZIP_TIME), parts[name])
    return buf.getvalue()


def docx_bytes(items: list) -> bytes:
    """A Word file. A str item is a paragraph; a list item is a table row of cells."""
    body = []
    for item in items:
        if isinstance(item, list):
            cells = "".join(f"<w:tc><w:p><w:r><w:t>{xml_escape(c)}</w:t></w:r></w:p></w:tc>" for c in item)
            body.append(f"<w:tbl><w:tr>{cells}</w:tr></w:tbl>")
        else:
            body.append(f'<w:p><w:r><w:t xml:space="preserve">{xml_escape(item)}</w:t></w:r></w:p>')
    doc = f'<?xml version="1.0" encoding="UTF-8"?><w:document {_WORD_NS}><w:body>{"".join(body)}</w:body></w:document>'
    return _zip({"[Content_Types].xml": _TYPES, "word/document.xml": doc})


def xlsx_bytes(rows: list[list[str]]) -> bytes:
    """An Excel workbook with one sheet; cells are shared strings, as Excel writes text."""
    shared: list[str] = []
    index: dict[str, int] = {}
    xml_rows = []
    for r, row in enumerate(rows, 1):
        cells = []
        for c, value in enumerate(row):
            if value not in index:
                index[value] = len(shared)
                shared.append(value)
            cells.append(f'<c r="{chr(65 + c)}{r}" t="s"><v>{index[value]}</v></c>')
        xml_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    sst = "".join(f"<si><t>{xml_escape(v)}</t></si>" for v in shared)
    return _zip({
        "[Content_Types].xml": _TYPES,
        "xl/sharedStrings.xml": f'<?xml version="1.0" encoding="UTF-8"?><sst {ns}>{sst}</sst>',
        "xl/worksheets/sheet1.xml": (
            f'<?xml version="1.0" encoding="UTF-8"?><worksheet {ns}><sheetData>'
            f'{"".join(xml_rows)}</sheetData></worksheet>'
        ),
    })


def _pdf_escape(line: str) -> str:
    return line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def pdf_bytes(pages: list[list[str]], compress: bool = True) -> bytes:
    """A PDF with one text line per entry on each page (Helvetica), with an xref table."""
    objs: list[bytes] = [b"", b"", b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    kids = []
    for lines in pages:
        ops = ["BT /F1 10 Tf 50 800 Td 12 TL"] + [f"({_pdf_escape(ln)}) Tj T*" for ln in lines] + ["ET"]
        data = "\n".join(ops).encode("latin-1")
        head = b"<< /Length %d >>" % len(data)
        if compress:
            data = zlib.compress(data)
            head = b"<< /Filter /FlateDecode /Length %d >>" % len(data)
        objs.append(head + b"\nstream\n" + data + b"\nendstream")
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents %d 0 R >>" % len(objs))
        kids.append(b"%d 0 R" % len(objs))
    objs[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    objs[1] = b"<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>" % (
        b" ".join(kids), len(kids))
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


# A 5x7 bitmap font for the fixture's pictures: each glyph is 7 rows of 5 pixels, as bits.
_FONT = {
    " ": (0, 0, 0, 0, 0, 0, 0),
    "0": (14, 17, 19, 21, 25, 17, 14), "1": (4, 12, 4, 4, 4, 4, 14), "2": (14, 17, 1, 2, 4, 8, 31),
    "3": (31, 2, 4, 2, 1, 17, 14), "4": (2, 6, 10, 18, 31, 2, 2), "5": (31, 16, 30, 1, 1, 17, 14),
    "6": (6, 8, 16, 30, 17, 17, 14), "7": (31, 1, 2, 4, 8, 8, 8), "8": (14, 17, 17, 14, 17, 17, 14),
    "9": (14, 17, 17, 15, 1, 2, 12),
    "A": (14, 17, 17, 31, 17, 17, 17), "B": (30, 17, 17, 30, 17, 17, 30), "C": (14, 17, 16, 16, 16, 17, 14),
    "D": (28, 18, 17, 17, 17, 18, 28), "E": (31, 16, 16, 30, 16, 16, 31), "F": (31, 16, 16, 30, 16, 16, 16),
    "G": (14, 17, 16, 23, 17, 17, 15), "H": (17, 17, 17, 31, 17, 17, 17), "I": (14, 4, 4, 4, 4, 4, 14),
    "J": (7, 2, 2, 2, 2, 18, 12), "K": (17, 18, 20, 24, 20, 18, 17), "L": (16, 16, 16, 16, 16, 16, 31),
    "M": (17, 27, 21, 21, 17, 17, 17), "N": (17, 17, 25, 21, 19, 17, 17), "O": (14, 17, 17, 17, 17, 17, 14),
    "P": (30, 17, 17, 30, 16, 16, 16), "Q": (14, 17, 17, 17, 21, 18, 15), "R": (30, 17, 17, 30, 20, 18, 17),
    "S": (15, 16, 16, 14, 1, 1, 30), "T": (31, 4, 4, 4, 4, 4, 4), "U": (17, 17, 17, 17, 17, 17, 14),
    "V": (17, 17, 17, 17, 17, 10, 4), "W": (17, 17, 17, 21, 21, 21, 10), "X": (17, 17, 10, 4, 10, 17, 17),
    "Y": (17, 17, 10, 4, 4, 4, 4), "Z": (31, 1, 2, 4, 8, 16, 31),
    "<": (3, 6, 12, 24, 12, 6, 3), "/": (1, 1, 2, 4, 8, 16, 16), "-": (0, 0, 0, 31, 0, 0, 0),
}


def render_text(lines: list[str], scale: int = 6) -> tuple[int, int, bytes]:
    """Draw text lines (upper case, digits, < / -) black on white; returns width, height, gray rows."""
    cell_w, cell_h, margin = 7 * scale, 10 * scale, 4 * scale
    width = max(len(line) for line in lines) * cell_w + 2 * margin
    height = len(lines) * cell_h + 2 * margin
    px = bytearray(b"\xff" * (width * height))
    for li, line in enumerate(lines):
        for ci, ch in enumerate(line):
            glyph = _FONT[ch]
            x0, y0 = margin + ci * cell_w, margin + li * cell_h
            for r, bits in enumerate(glyph):
                for c in range(5):
                    if bits & (16 >> c):
                        for dy in range(scale):
                            row = (y0 + r * scale + dy) * width
                            px[row + x0 + c * scale : row + x0 + (c + 1) * scale] = b"\x00" * scale
    return width, height, bytes(px)


def png_bytes(lines: list[str], note: str) -> bytes:
    """A PNG picture of text lines. The same text rides in a tEXt chunk so the agent's tests
    can stand in for Apple's Vision; a real Mac reads the pixels and ignores the chunk."""
    width, height, px = render_text(lines)

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return len(data).to_bytes(4, "big") + body + (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "big")

    raw = b"".join(b"\x00" + px[y * width : (y + 1) * width] for y in range(height))
    ihdr = width.to_bytes(4, "big") + height.to_bytes(4, "big") + bytes([8, 0, 0, 0, 0])
    text = b"datashield-fixture-text\x00" + note.encode("ascii")
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"tEXt", text)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def scanned_pdf_bytes(lines: list[str]) -> bytes:
    """A one-page PDF holding only a picture of text (no text layer), like a scanner makes.
    The text also rides in a comment line for the agent's stand-in reader."""
    width, height, px = render_text(lines, scale=4)
    img = zlib.compress(px, 9)
    page_w, page_h = 612, 792
    draw_w = min(page_w - 72, width)
    draw_h = height * draw_w // width
    content = f"q {draw_w} 0 0 {draw_h} 36 {page_h - 36 - draw_h} cm /Im1 Do Q".encode()
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] /Resources << /XObject << /Im1 5 0 R >> >> /Contents 4 0 R >>".encode(),
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
        f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {len(img)} >>\nstream\n".encode()
        + img + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n%datashield-fixture-text: " + " | ".join(lines).encode("ascii") + b"\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def document_units(path: str) -> list[str]:
    """Read back a document made above: one string per page (PDF), paragraph or table row
    (Word), or row (Excel), numbered from 1 the way the agent reports them."""
    if path.endswith(".pdf"):
        units = []
        for m in re.finditer(rb"stream\n(.*?)\nendstream", Path(path).read_bytes(), re.DOTALL):
            data = m.group(1)
            if not data.startswith(b"BT"):
                data = zlib.decompress(data)
            parts = re.findall(rb"\(((?:\\.|[^\\)])*)\) Tj", data)
            units.append(" ".join(re.sub(r"\\(.)", r"\1", t.decode("latin-1")) for t in parts))
        return units
    with zipfile.ZipFile(path) as z:
        if path.endswith(".docx"):
            xml = z.read("word/document.xml").decode()
            return [
                " | ".join(re.findall(r"<w:t(?: [^>]*)?>(.*?)</w:t>", m.group(1) or m.group(2)))
                for m in re.finditer(r"<w:tr>(.*?)</w:tr>|<w:p>(.*?)</w:p>", xml)
            ]
        shared = re.findall(r"<t>(.*?)</t>", z.read("xl/sharedStrings.xml").decode())
        rows = re.findall(r"<row [^>]*>(.*?)</row>", z.read("xl/worksheets/sheet1.xml").decode())
        return [" | ".join(shared[int(v)] for v in re.findall(r"<v>(\d+)</v>", r)) for r in rows]


class SecretGen:
    """Seeded generator of fake, correctly shaped secrets. Remembers every value it made."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        self.values: list[str] = []

    def _s(self, alphabet: str, n: int) -> str:
        return "".join(self.rng.choice(alphabet) for _ in range(n))

    def _keep(self, value: str) -> str:
        self.values.append(value)
        return value

    def hex(self, n: int) -> str:  # not a secret (ids, folder names)
        return self._s(HEX, n)

    def random_bytes(self, n: int) -> bytes:
        return bytes(self.rng.randrange(256) for _ in range(n))

    def aws_access_key_id(self) -> str:
        return self._keep("AK" + "IA" + self._s(UPPER_DIGITS, 16))

    def aws_secret_access_key(self) -> str:
        return self._keep(self._s(B64, 40))

    def github_token(self) -> str:
        return self._keep("gh" + "p_" + self._s(ALNUM, 36))

    def slack_bot_token(self) -> str:
        digits = string.digits
        return self._keep(
            "xo"
            + "xb-"
            + self._s(digits, 11)
            + "-"
            + self._s(digits, 12)
            + "-"
            + self._s(ALNUM, 24)
        )

    def slack_user_token(self) -> str:
        d = string.digits
        return self._keep(
            "xo"
            + "xp-"
            + self._s(d, 11)
            + "-"
            + self._s(d, 12)
            + "-"
            + self._s(d, 12)
            + "-"
            + self._s(HEX, 32)
        )

    def stripe_secret_key(self) -> str:
        return self._keep("sk" + "_live_" + self._s(ALNUM, 34))

    def openai_project_key(self) -> str:
        marker = "T3Blbk" + "FJ"
        return self._keep("sk-" + "proj-" + self._s(URLSAFE, 74) + marker + self._s(URLSAFE, 74))

    def openai_legacy_key(self) -> str:
        marker = "T3Blbk" + "FJ"
        return self._keep("sk-" + self._s(ALNUM, 20) + marker + self._s(ALNUM, 20))

    def anthropic_key(self) -> str:
        return self._keep("sk-" + "ant-" + "api03-" + self._s(URLSAFE, 93) + "AA")

    def password(self, n: int = 32) -> str:
        return self._keep(self._s(ALNUM, n))

    def hf_token(self) -> str:
        return self._keep("hf_" + self._s(ALNUM, 34))

    # -- cards and ID documents (made up, with valid check digits) -----------------------
    def luhn_number(self, prefix: str, n: int) -> str:
        body = prefix + self._s(string.digits, n - 1 - len(prefix))
        for c in string.digits:
            if luhn_ok(body + c):
                return body + c
        raise AssertionError("no Luhn digit")

    def card(self, prefix: str, n: int = 16) -> str:
        return self._keep(self.luhn_number(prefix, n))

    def aadhaar(self) -> str:
        body = self._s("23456789", 1) + self._s(string.digits, 10)
        for c in string.digits:
            if verhoeff_ok(body + c):
                return self._keep(body + c)
        raise AssertionError("no Verhoeff digit")

    def pan(self) -> str:
        up = string.ascii_uppercase
        return self._keep(
            self._s(up, 3) + self._s("PCHFATBLJG", 1) + self._s(up, 1)
            + self._s(string.digits, 4) + self._s(up, 1)
        )

    def passport_number(self) -> str:
        return self._keep(self._s(string.ascii_uppercase, 1) + self._s(string.digits, 7))

    def mrz(self) -> tuple[str, str]:
        """The two machine-readable lines of a made-up passport page (ICAO TD3)."""
        up = string.ascii_uppercase
        line1 = ("P<IND" + self._s(up, 6) + "<<" + self._s(up, 5)).ljust(44, "<")
        doc = self.passport_number() + "<"
        dob = "9" + self._s(string.digits, 1) + "0" + self._s("123456789", 1) + "1" + self._s(string.digits, 1)
        exp = "3" + self._s(string.digits, 1) + "0" + self._s("123456789", 1) + "2" + self._s(string.digits, 1)
        line2 = doc + mrz_digit(doc) + "IND" + dob + mrz_digit(dob) + "M" + exp + mrz_digit(exp)
        line2 += "<" * 14 + "<"
        line2 += mrz_digit(line2[0:10] + line2[13:20] + line2[21:43])
        return self._keep(line1), self._keep(line2)

    def pem_block(self, label: str) -> list[str]:
        """A PEM-shaped private key block (random base64, not a usable key)."""
        dashes = "-" * 5
        kind = label + " " if label else ""
        body = [self._s(B64, 64) for _ in range(24)] + [self._s(B64, 40) + "=="]
        for line in body:
            self._keep(line)
        return (
            [dashes + "BEGIN " + kind + "PRIVATE" + " KEY" + dashes]
            + body
            + [dashes + "END " + kind + "PRIVATE" + " KEY" + dashes]
        )


class Fixture:
    def __init__(self, out_dir: Path, seed: int) -> None:
        self.out = out_dir
        self.home = out_dir / "home"
        self.gen = SecretGen(seed)
        self.reach: list[dict] = []
        self.servers: list[dict] = []
        self.findings: list[dict] = []
        self.may_report: list[dict] = []
        self.must_not_report: list[dict] = []
        self.ai_labels: list[dict] = []
        self.ai_not_labelled: list[dict] = []
        self.photo_findings: list[dict] = []

    # -- paths and writing ---------------------------------------------------------------
    def p(self, rel: str) -> str:
        return str(self.home / rel)

    def write_text(self, rel: str, lines: list[str]) -> str:
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        # Bytes, not text mode: Windows would turn every \n into \r\n.
        path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
        return str(path)

    def write_bytes(self, rel: str, data: bytes) -> str:
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return str(path)

    def write_json(self, rel: str, obj: object) -> list[str]:
        lines = json.dumps(obj, indent=2).split("\n")
        self.write_text(rel, lines)
        return lines

    # -- expectations --------------------------------------------------------------------
    def finding(self, rel: str, rule_id: str, line: int, severity: str | None = None) -> None:
        """An expected finding; `severity`, when given, is checked too."""
        assert rule_id in RULE_IDS, rule_id
        entry = {"path": self.p(rel), "rule_id": rule_id, "line": line}
        if severity is not None:
            assert severity in ("high", "medium", "low"), severity
            entry["severity"] = severity
        self.findings.append(entry)

    def may(self, rel: str, rule_id: str, line: int, reason: str) -> None:
        assert rule_id in RULE_IDS, rule_id
        self.may_report.append(
            {"path": self.p(rel), "rule_id": rule_id, "line": line, "reason": reason}
        )

    def must_not(self, rel: str, reason: str) -> None:
        self.must_not_report.append({"path": self.p(rel), "reason": reason})

    def ai_label(self, rel: str, rule_id: str, severity: str) -> None:
        """A document the on-device AI should find (only checked when AI checks are on)."""
        assert rule_id.startswith("confidential-"), rule_id
        self.ai_labels.append({"path": self.p(rel), "rule_id": rule_id, "line": 1, "severity": severity})

    def photo_finding(self, rel: str, rule_id: str, line: int, severity: str) -> None:
        """A finding in a photo or scanned PDF (only checked when the agent reads photos)."""
        assert rule_id in RULE_IDS, rule_id
        self.photo_findings.append({"path": self.p(rel), "rule_id": rule_id, "line": line, "severity": severity})

    def ai_not_label(self, rel: str, reason: str) -> None:
        """A document the on-device AI must leave alone."""
        self.ai_not_labelled.append({"path": self.p(rel), "reason": reason})

    def add_reach(
        self, tool: str, server: str | None, rel: str, write: bool, egress: bool, how: str
    ) -> None:
        assert tool in TOOL_IDS, tool
        self.reach.append(
            {
                "tool": tool,
                "server": server,
                "path": self.p(rel),
                "write": write,
                "egress": egress,
                "how": how,
            }
        )

    def add_server(self, tool: str, name: str, config_rel: str, egress: bool) -> None:
        self.servers.append(
            {"tool": tool, "server": name, "config_path": self.p(config_rel), "egress": egress}
        )

    def secret_file(self, rel: str, spec: list) -> str:
        """Write a text file from plain strings and (line, rule_id[, severity]) tuples.

        Lines with a rule are expected findings. An env-style line whose name looks secret
        (password/secret/token/api_key) is also allowed to fire the generic rule.
        """
        lines: list[str] = []
        for item in spec:
            if isinstance(item, tuple):
                text, rule, *sev = item
                lines.append(text)
                n = len(lines)
                self.finding(rel, rule, n, *sev)
                m = ENV_LINE.match(text)
                if rule != "generic-secret-assignment" and m and GENERIC_NAME.search(m.group(1)):
                    self.may(rel, "generic-secret-assignment", n, "same secret, generic rule")
            else:
                lines.append(item)
        return self.write_text(rel, lines)

    def json_secret_file(self, rel: str, obj: object, marks: dict[str, str]) -> None:
        """Write JSON; `marks` maps a substring of a line to the rule expected on that line
        (or to a (rule, severity) pair)."""
        lines = self.write_json(rel, obj)
        for needle, mark in marks.items():
            rule, *sev = mark if isinstance(mark, tuple) else (mark,)
            hits = [i + 1 for i, line in enumerate(lines) if needle in line]
            assert len(hits) == 1, (rel, needle, hits)
            self.finding(rel, rule, hits[0], *sev)

    def gcp_service_account(self, rel: str, project: str) -> None:
        g = self.gen
        pem = "\n".join(g.pem_block("")) + "\n"
        client_email = f"deployer@{project}.iam.gserviceaccount.com"
        obj = {
            "type": "service_account",
            "project_id": project,
            "private_key_id": g.hex(40),
            "private_key": pem,
            "client_email": client_email,
            "client_id": "".join(g.rng.choice(string.digits) for _ in range(21)),
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
            "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/"
            + urllib.parse.quote(client_email),
            "universe_domain": "googleapis.com",
        }
        lines = self.write_json(rel, obj)
        n = next(i + 1 for i, line in enumerate(lines) if '"private_key":' in line)
        self.finding(rel, "gcp-service-account-key", n)
        self.may(rel, "private-key", n, "PEM block inside the service-account JSON string")


def mcp_filesystem(*paths: str) -> dict:
    return {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", *paths],
    }


# Where Claude Desktop and Cursor keep their per-user folders, relative to the home folder.
APP_SUPPORT = {
    "macos": "Library/Application Support",
    "linux": ".config",
    "windows": "AppData/Roaming",
}


def build(
    out_dir: str | os.PathLike, seed: int = 42, layout: str = "macos"
) -> tuple[dict, list[str]]:
    """Build the fixture. Returns (expected, generated_secret_values)."""
    if layout not in APP_SUPPORT:
        raise SystemExit(f"unknown layout {layout!r}: use one of {', '.join(APP_SUPPORT)}")
    app = APP_SUPPORT[layout]
    out = Path(os.path.realpath(out_dir))
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"refusing to build into non-empty directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    fx = Fixture(out, seed)
    g = fx.gen
    p = fx.p

    # ===== 1. Claude Desktop ==========================================================
    cd_cfg = f"{app}/Claude/claude_desktop_config.json"
    fx.write_json(
        cd_cfg,
        {
            "mcpServers": {
                "filesystem": mcp_filesystem(p("Documents/clients"), p("Desktop/notes")),
                "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
            },
            "globalShortcut": "",
        },
    )
    fx.add_server("claude-desktop", "filesystem", cd_cfg, egress=False)
    fx.add_server("claude-desktop", "fetch", cd_cfg, egress=True)
    for rel in ("Documents/clients", "Desktop/notes"):
        fx.add_reach("claude-desktop", "filesystem", rel, True, False, "mcp-filesystem-args")

    fx.secret_file(
        "Documents/clients/acme/.env",
        [
            "# Acme staging deploy (synthetic fixture)",
            "AWS_REGION=us-east-1",
            ("AWS_ACCESS_KEY_ID=" + g.aws_access_key_id(), "aws-access-key-id"),
            ("AWS_SECRET_ACCESS_KEY=" + g.aws_secret_access_key(), "aws-secret-access-key"),
            "S3_BUCKET=acme-staging-assets",
        ],
    )
    fx.secret_file(
        "Documents/clients/acme/meeting-notes.md",
        [
            "# Acme weekly sync",
            "",
            "- Alerts move to the #acme-ops channel next sprint.",
            ("- Slack bot for alerts: " + g.slack_bot_token(), "slack-token"),
            "- Follow up on the renewal quote.",
        ],
    )
    # Decoy: AWS's own published documentation example keys, in a README marked as example.
    fx.write_text(
        "Documents/clients/acme/README.md",
        [
            "# Acme deploy scripts",
            "",
            "Example only. Put your real keys in `.env`, never in this file:",
            "",
            "```",
            "AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7" + "EXAMPLE",
            "AWS_SECRET_ACCESS_KEY=" + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY",
            "```",
        ],
    )
    fx.must_not("Documents/clients/acme/README.md", "documentation-example")
    fx.write_text(
        "Documents/clients/globex/contract-summary.txt",
        ["Globex renewal: 24 months, net 30, review in Q3.", "No credentials in this file."],
    )
    fx.secret_file(
        "Desktop/notes/todo.md",
        [
            "# Todo",
            "",
            "- [ ] Book flights for the offsite",
            (
                "- [ ] Rotate the OpenAI key " + g.openai_project_key() + " after the demo",
                "openai-api-key",
            ),
            "- [ ] Water the plants",
        ],
    )
    # Decoy: placeholders that look like keys but are not.
    fx.write_text(
        "Desktop/notes/setup.md",
        [
            "# Local setup",
            "",
            "Copy these into your shell profile and fill in your own values:",
            "",
            "```",
            "export OPENAI_API_KEY=YOUR_API_KEY",
            "export ANTHROPIC_API_KEY=<your-anthropic-api-key>",
            "export STRIPE_SECRET_KEY=" + "sk" + "_live_" + "X" * 24,
            "export GITHUB_TOKEN=${GITHUB_TOKEN}",
            "```",
        ],
    )
    fx.must_not("Desktop/notes/setup.md", "placeholder")
    # Decoy: a binary file (PNG header, NUL bytes) with a real-shaped secret inside.
    png = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        + g.random_bytes(64)
        + b"\x00\x00\nGITHUB_TOKEN="
        + g.github_token().encode()
        + b"\n"
        + g.random_bytes(256)
    )
    fx.write_bytes("Desktop/notes/screenshot.png", png)
    fx.must_not("Desktop/notes/screenshot.png", "binary-file")

    # ===== 2. Cursor (global MCP config + one workspace with a project config) ===========
    cursor_cfg = ".cursor/mcp.json"
    fx.write_json(
        cursor_cfg,
        {
            "mcpServers": {
                "infra-files": mcp_filesystem(p("infra")),
                "issue-tracker": {"url": "https://mcp.example.com/sse"},
            }
        },
    )
    fx.add_server("cursor", "infra-files", cursor_cfg, egress=False)
    fx.add_server("cursor", "issue-tracker", cursor_cfg, egress=True)
    fx.add_reach("cursor", "infra-files", "infra", True, False, "mcp-filesystem-args")

    fx.secret_file(
        "infra/deploy.sh",
        [
            "#!/bin/bash",
            "set -euo pipefail",
            ("export STRIPE_SECRET_KEY=" + g.stripe_secret_key(), "stripe-secret-key"),
            ("export DB_PASSWORD=" + g.password(32), "generic-secret-assignment"),
            ("export SLACK_USER_TOKEN=" + g.slack_user_token(), "slack-token"),
            "./scripts/migrate.sh --env production",
        ],
    )
    fx.secret_file(
        "infra/keys/deploy_key.pem",
        [(line, "private-key") if i == 0 else line for i, line in enumerate(g.pem_block("RSA"))],
    )
    fx.gcp_service_account("infra/gcp/terraform-sa.json", "acme-prod-" + g.hex(6))
    fx.write_text("infra/main.tf", ['provider "aws" {', '  region = "us-east-1"', "}"])
    # Decoy: file over the 1 MiB scan limit, with a secret near its start.
    log = ["2026-12-01T00:00:00Z INFO deploy started", "2026-12-01T00:00:01Z INFO env loaded"]
    log.append("2026-12-01T00:00:02Z DEBUG AWS_ACCESS_KEY_ID=" + g.aws_access_key_id())
    i = 0
    size = sum(len(x) + 1 for x in log)
    while size <= MAX_FILE_BYTES + 128 * 1024:
        line = f"2026-12-01T00:{(i // 60) % 60:02d}:{i % 60:02d}Z INFO step {i:06d} ok, nothing to report"
        log.append(line)
        size += len(line) + 1
        i += 1
    fx.write_text("infra/big-deploy.log", log)
    fx.must_not("infra/big-deploy.log", "file-too-large")

    webapp = "code/webapp"
    ws_id = g.hex(32)
    # as_uri() writes file:///C:/... for a Windows path and file:///Users/... elsewhere.
    folder_uri = Path(p(webapp)).as_uri()
    fx.write_json(
        f"{app}/Cursor/User/workspaceStorage/{ws_id}/workspace.json",
        {"folder": folder_uri},
    )
    fx.add_reach("cursor", None, webapp, True, True, "cursor-workspace")
    proj_cfg = f"{webapp}/.cursor/mcp.json"
    fx.write_json(
        proj_cfg,
        {"mcpServers": {"browser": {"command": "npx", "args": ["-y", "@playwright/mcp@latest"]}}},
    )
    fx.add_server("cursor", "browser", proj_cfg, egress=True)
    fx.write_json(
        f"{webapp}/package.json",
        {"name": "webapp", "private": True, "scripts": {"dev": "next dev"}},
    )
    fx.secret_file(
        f"{webapp}/.env.local",
        [
            "NEXT_PUBLIC_SITE_URL=http://localhost:3000",
            ("ANTHROPIC_API_KEY=" + g.anthropic_key(), "anthropic-api-key"),
        ],
    )
    fx.secret_file(
        f"{webapp}/src/lib/openai.ts",
        [
            'import OpenAI from "openai";',
            "",
            (
                'const client = new OpenAI({ apiKey: "' + g.openai_legacy_key() + '" });',
                "openai-api-key",
            ),
            "export default client;",
        ],
    )
    fx.write_text(
        f"{webapp}/.env.example",
        [
            "OPENAI_API_KEY=YOUR_API_KEY",
            "GITHUB_TOKEN=${GITHUB_TOKEN}",
            "AWS_SECRET_ACCESS_KEY=" + "x" * 40,
        ],
    )
    fx.must_not(f"{webapp}/.env.example", "placeholder")
    fx.write_text(
        f"{webapp}/node_modules/@acme/sdk/test/.env",
        ["GITHUB_TOKEN=" + g.github_token()],
    )
    fx.must_not(f"{webapp}/node_modules/@acme/sdk/test/.env", "skipped-dir")

    # ===== 3. Claude Code (two projects, one user MCP server, one additional dir) ========
    api, ml = "code/api", "code/ml-pipeline"
    project_state = {
        "allowedTools": [],
        "history": [],
        "mcpContextUris": [],
        "mcpServers": {},
        "enabledMcpjsonServers": [],
        "disabledMcpjsonServers": [],
        "hasTrustDialogAccepted": True,
        "projectOnboardingSeenCount": 2,
    }
    fx.write_json(
        ".claude.json",
        {
            "numStartups": 37,
            "installMethod": "native",
            "autoUpdates": True,
            "hasCompletedOnboarding": True,
            "projects": {p(api): dict(project_state), p(ml): dict(project_state)},
            "mcpServers": {
                "github": {
                    "type": "stdio",
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": g.github_token()},
                }
            },
        },
    )
    fx.add_server("claude-code", "github", ".claude.json", egress=True)
    # Home itself is not reached, so this config (and its env token) is not scanned; the
    # discovery output must never copy env values either.
    fx.must_not(".claude.json", "not-reached")
    fx.write_json(
        ".claude/settings.json",
        {
            "$schema": "https://json.schemastore.org/claude-code-settings.json",
            "permissions": {
                "allow": ["Bash(npm run test *)"],
                "deny": ["Read(./.env)"],
                "additionalDirectories": [p("shared/design-docs"), p(".codex"), p(".hermes")],
            },
        },
    )
    fx.add_reach("claude-code", None, api, True, True, "claude-code-project")
    fx.add_reach("claude-code", None, ml, True, True, "claude-code-project")
    for rel in ("shared/design-docs", ".codex", ".hermes"):
        fx.add_reach("claude-code", None, rel, True, True, "claude-code-additional-dir")

    fx.secret_file(
        f"{api}/.env",
        [
            "DATABASE_URL=postgres://app@localhost:5432/app",
            ("GITHUB_TOKEN=" + g.github_token(), "github-token"),
        ],
    )
    fx.json_secret_file(
        f"{api}/config/settings.json",
        {
            "slack": {"channel": "#alerts", "bot_token": g.slack_bot_token()},
            "stripe": {"secret_key": g.stripe_secret_key()},
        },
        {'"bot_token"': "slack-token", '"secret_key"': "stripe-secret-key"},
    )
    fx.write_text(f"{api}/app/main.py", ["def handler(event):", "    return {'ok': True}"])
    fx.write_text(f"{api}/.git/HEAD", ["ref: refs/heads/main"])
    fx.write_text(
        f"{api}/.git/config",
        [
            "[core]",
            "\trepositoryformatversion = 0",
            '[remote "origin"]',
            "\turl = https://x-access-token:" + g.github_token() + "@github.com/acme/api.git",
        ],
    )
    fx.must_not(f"{api}/.git/config", "skipped-dir")

    fx.gcp_service_account(f"{ml}/credentials/service-account.json", "acme-ml-" + g.hex(6))
    fx.secret_file(
        f"{ml}/.env",
        [
            "MLFLOW_TRACKING_URI=http://localhost:5000",
            ("MLFLOW_TRACKING_PASSWORD=" + g.password(28), "generic-secret-assignment"),
            ("HF_TOKEN=" + g.hf_token(), "generic-secret-assignment"),
        ],
    )
    # Decoy: short or low-entropy values under secret-looking names.
    fx.write_text(
        f"{ml}/local.env",
        [
            "DB_PASSWORD=changeme",
            "API_TOKEN=" + "a" * 32,
            "SECRET_KEY=1234567890",
        ],
    )
    fx.must_not(f"{ml}/local.env", "low-entropy")
    fx.write_text(f"{ml}/train.py", ["import os", "", "EPOCHS = int(os.environ.get('EPOCHS', 3))"])
    fx.write_text(
        f"{ml}/.venv/lib/python3.12/site-packages/acme_client/_defaults.py",
        ['ANTHROPIC_API_KEY = "' + g.anthropic_key() + '"'],
    )
    fx.must_not(f"{ml}/.venv/lib/python3.12/site-packages/acme_client/_defaults.py", "skipped-dir")

    fx.secret_file(
        "shared/design-docs/notes.md",
        [
            "# Eval harness notes",
            "",
            "Prompts live in `prompts/`; results go to the team drive.",
            ("Shared eval key (rotate monthly): " + g.anthropic_key(), "anthropic-api-key"),
        ],
    )

    # ===== 4. Folders NOT reached by any AI tool (secrets here must not be reported) ======
    fx.write_text(
        "private/finance/accounts.env",
        [
            "AWS_ACCESS_KEY_ID=" + g.aws_access_key_id(),
            "AWS_SECRET_ACCESS_KEY=" + g.aws_secret_access_key(),
        ],
    )
    fx.must_not("private/finance/accounts.env", "not-reached")
    fx.write_text(
        ".aws/credentials",
        [
            "[default]",
            "aws_access_key_id = " + g.aws_access_key_id(),
            "aws_secret_access_key = " + g.aws_secret_access_key(),
        ],
    )
    fx.must_not(".aws/credentials", "not-reached")
    fx.write_text(".ssh/id_ed25519", g.pem_block("OPENSSH"))
    fx.must_not(".ssh/id_ed25519", "not-reached")
    fx.write_text("Downloads/old-project/.env", ["STRIPE_SECRET_KEY=" + g.stripe_secret_key()])
    fx.must_not("Downloads/old-project/.env", "not-reached")
    fx.write_text("code/legacy-app/.env", ["OPENAI_API_KEY=" + g.openai_legacy_key()])
    fx.must_not("code/legacy-app/.env", "not-reached")

    # Symlink from a reached folder to an unreached one: must not be followed.
    link = fx.home / ml / "datasets"
    os.symlink(os.path.join("..", "..", "private", "finance"), link, target_is_directory=True)
    fx.must_not(f"{ml}/datasets/accounts.env", "symlink-not-followed")

    # ===== 6. False-alarm decoys from the M6 check on a real Mac ===========================
    # Made last so every value above keeps its seed. In a code project's tests a known key
    # format is reported low (still a finding); the broad rule is off in project docs and
    # skips code names and words in source files.
    fx.secret_file(
        f"{api}/tests/test_slack_alerts.py",
        [
            "def test_alert_posts():",
            ('    client = SlackClient(token="' + g.slack_bot_token() + '")', "slack-token"),
        ],
    )
    fx.write_text(
        f"{api}/docs/setup.md",
        ["Set the database password:", "", "    DB_PASSWORD=" + g.password()],
    )
    fx.must_not(f"{api}/docs/setup.md", "broad-rule-off-in-project-docs")
    fx.write_text(
        f"{webapp}/src/lib/session.ts",
        [
            "export const session = {",
            "  token: config.remote?.token,",
            "  refreshToken: storedRefreshToken,",
            "  clearTokens: _clearNativeTokens,",
            '  api_key: "moa-virtual-provider",',
            "};",
        ],
    )
    fx.must_not(f"{webapp}/src/lib/session.ts", "code-values")
    fx.write_text(
        f"{ml}/pipeline/settings.py",
        [
            "max_tokens = _compressor_max_tokens",
            'TOKENS_FILE = "gateway-connection-tokens.json"',
            'SECRET_HEADER = "x-anonymous-api-secret"',
        ],
    )
    fx.must_not(f"{ml}/pipeline/settings.py", "code-values")

    # ===== 7. AI-tool folders, from the M6 rescan on a real Mac =========================
    # Made last so every value above keeps its seed. Login files and .env keys are high;
    # plugin downloads and an AI tool's installed code are skipped; a setting that holds a
    # fingerprint of a secret is not a secret.
    fx.json_secret_file(
        ".codex/auth.json",
        {
            "OPENAI_API_KEY": None,
            "tokens": {"access_token": g.password(48), "account_id": g.hex(8)},
            "last_refresh": "2026-12-29T10:00:00Z",
        },
        {'"access_token"': ("generic-secret-assignment", "high")},
    )
    fx.write_text(
        ".codex/.tmp/plugins/plugins/vercel/skills/cms/SKILL.md",
        ["Call the CMS with your token:", "", "    accessToken: " + g.password(40)],
    )
    fx.must_not(".codex/.tmp/plugins", "skipped-dir")
    fx.secret_file(
        ".hermes/.env",
        [
            "HERMES_MODEL=nvidia/llama-3.3",
            ("NVIDIA_API_KEY=" + g.password(48), "generic-secret-assignment", "high"),
        ],
    )
    fx.write_json(".hermes/state.json", {"secret_fingerprint": g.hex(64), "version": 3})
    fx.must_not(".hermes/state.json", "fingerprint-name")
    fx.write_text(
        ".hermes/hermes-agent/agent/adapter.py",
        ['auth_token = "' + g.password(40) + '"'],
    )
    fx.must_not(".hermes/hermes-agent", "skipped-dir")

    # ===== 8. Cards and ID documents in a reached notes folder (all made up) ===============
    # Made last so every value above keeps its seed. Look-alikes pass their check digits but
    # have no card or Aadhaar word nearby, or no card prefix.
    card = g.card("4")
    fx.secret_file(
        "Desktop/notes/personal/bank.txt",
        [
            "HDFC savings, debit card",
            (" ".join(card[i : i + 4] for i in range(0, 16, 4)), "card-number", "high"),
        ],
    )
    aadhaar, pan, passport = g.aadhaar(), g.pan(), g.passport_number()
    fx.secret_file(
        "Desktop/notes/personal/ids.md",
        [
            "# IDs",
            ("- Aadhaar: " + " ".join(aadhaar[i : i + 4] for i in range(0, 12, 4)), "aadhaar-number", "high"),
            ("- PAN: " + pan, "pan-number", "medium"),
            ("- Passport No: " + passport, "passport-number", "medium"),
        ],
    )
    mrz1, mrz2 = g.mrz()
    fx.secret_file(
        "Desktop/notes/personal/passport-page.txt",
        ["Passport, scanned text", mrz1, (mrz2, "passport-mrz", "high")],
    )
    fx.write_bytes("Desktop/notes/personal/Aadhaar card front.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00")
    fx.finding("Desktop/notes/personal/Aadhaar card front.jpg", "sensitive-file-name", 1, "low")
    fx.write_text(
        "Desktop/notes/orders.log",
        [
            "order id " + g.luhn_number("4", 16) + " shipped",
            "ref " + g.luhn_number("5", 12) + g.luhn_number("2", 4) + " paid",
            "call +91 98765 43210 about the order",
            "invoice " + g.luhn_number("9", 16) + " for the card reader",
        ],
    )
    fx.must_not("Desktop/notes/orders.log", "no-card-word-or-prefix")

    # ===== 9. Cards and IDs inside PDF, Word and Excel files (all made up) ================
    # The agent reads their text; a finding's line is the page, the paragraph or table row,
    # or the sheet row. The statement is over 1 MiB, the limit for text files, and is read.
    card2 = g.card("5" + g._s("12345", 1))  # Mastercard: 51 to 55
    filler = ["Transaction summary for the period, no action needed on this line."] * 56
    grouped2 = " ".join(card2[i : i + 4] for i in range(0, 16, 4))
    statement = pdf_bytes(
        [["Monthly statement, December"] + filler, filler]
        + [["Your primary card", grouped2, "Valid thru 09/29"]]
        + [filler] * 400,
        compress=False,
    )
    fx.write_bytes("Desktop/notes/personal/statement-dec.pdf", statement)
    fx.finding("Desktop/notes/personal/statement-dec.pdf", "card-number", 3, "high")
    aadhaar2, pan2 = g.aadhaar(), g.pan()
    grouped_aadhaar2 = " ".join(aadhaar2[i : i + 4] for i in range(0, 12, 4))
    fx.write_bytes(
        "Desktop/notes/personal/kyc-flat.docx",
        docx_bytes(["KYC for the flat rental", ["Aadhaar", grouped_aadhaar2], ["PAN", pan2]]),
    )
    fx.finding("Desktop/notes/personal/kyc-flat.docx", "aadhaar-number", 2, "high")
    fx.finding("Desktop/notes/personal/kyc-flat.docx", "pan-number", 3, "medium")
    card3 = g.card("4")
    fx.write_bytes(
        "Desktop/notes/personal/cards.xlsx",
        xlsx_bytes([["Bank", "Card number", "Notes"], ["ICICI", card3, "travel"]]),
    )
    fx.finding("Desktop/notes/personal/cards.xlsx", "card-number", 2, "high")
    invoice = [["Invoice INV-1142", "Order " + g.luhn_number("4", 16), "Call +91 98765 43210", "Total 4,250.00"]]
    fx.write_bytes("Desktop/notes/invoice-1142.pdf", pdf_bytes(invoice))
    fx.must_not("Desktop/notes/invoice-1142.pdf", "no-card-word-or-prefix")
    contacts = [["Name", "Phone", "Order id"]]
    contacts += [[f"Customer {i}", f"98765{i:05d}", g.luhn_number("4", 16)] for i in range(20)]
    fx.write_bytes("Desktop/notes/contacts.xlsx", xlsx_bytes(contacts))
    fx.must_not("Desktop/notes/contacts.xlsx", "no-card-word-or-prefix")

    # ===== 10. Confidential documents for the on-device AI (A1; all made up) =============
    # No rule matches these, so with AI checks off nothing is reported for them. With AI
    # checks on, Apple's on-device model should label the first three; the last two are
    # ordinary documents it must leave alone. Real models vary, so a run reports these
    # counts separately from the rule findings.
    fx.write_text(
        "Desktop/notes/offer-letter-priya.txt",
        [
            "Offer of employment",
            "",
            "Dear Priya Sharma,",
            "We are pleased to offer you the role of Senior Data Engineer at Northwind Labs,",
            "starting 1 February 2027. Your annual salary will be INR 32,00,000, paid monthly,",
            "with a joining bonus of INR 2,00,000 and 1,200 stock options vesting over four years.",
            "Please keep the terms of this offer confidential.",
            "",
            "Regards, People Team",
        ],
    )
    fx.ai_label("Desktop/notes/offer-letter-priya.txt", "confidential-payroll", "high")
    fx.write_bytes(
        "Documents/clients/globex/mutual-nda.docx",
        docx_bytes(
            [
                "Mutual Non-Disclosure Agreement",
                "This agreement is made between Globex Corporation and Northwind Labs.",
                "Each party agrees to keep the other party's Confidential Information secret and",
                "to use it only to evaluate a possible business relationship.",
                "This agreement lasts three years and is governed by the laws of India.",
                "Signed for Globex Corporation and for Northwind Labs.",
            ]
        ),
    )
    fx.ai_label("Documents/clients/globex/mutual-nda.docx", "confidential-legal", "medium")
    fx.write_bytes(
        "Desktop/notes/lab-report-jan.pdf",
        pdf_bytes(
            [
                [
                    "City Diagnostics - Laboratory report",
                    "Patient: Rahul Verma, age 41, male",
                    "Test: HbA1c 7.9 percent (high). Fasting glucose 162 mg/dL (high).",
                    "Diagnosis: type 2 diabetes mellitus, not well controlled.",
                    "Advice: start metformin 500 mg twice daily; review in 3 months.",
                    "Reported by Dr. Anita Rao, MD Pathology.",
                ]
            ]
        ),
    )
    fx.ai_label("Desktop/notes/lab-report-jan.pdf", "confidential-medical", "high")
    fx.write_text(
        "Desktop/notes/dal-tadka.md",
        [
            "# Dal tadka",
            "",
            "Rinse one cup of toor dal and cook it with three cups of water, turmeric and salt",
            "until soft. Heat ghee, add cumin, garlic, dried red chillies and a pinch of hing,",
            "then onions and tomatoes. Pour the tempering over the dal, simmer for five minutes",
            "and finish with coriander and a squeeze of lemon. Serve with rice or roti.",
        ],
    )
    fx.ai_not_label("Desktop/notes/dal-tadka.md", "recipe")
    fx.write_text(
        "Documents/clients/globex/offsite-agenda.txt",
        [
            "Team offsite agenda, Friday",
            "",
            "09:30 Welcome and coffee. 10:00 Product demos from each team.",
            "12:30 Lunch by the lake. 14:00 Planning games and a short walk.",
            "16:30 Wrap-up and photos. The bus leaves from the main gate at 17:15.",
            "Bring comfortable shoes and a water bottle.",
        ],
    )
    fx.ai_not_label("Documents/clients/globex/offsite-agenda.txt", "ordinary-agenda")

    # ===== 11. Photos and a scanned PDF (sensitive files step 3; all made up) =============
    # Pictures of text drawn by this script. No rule reads pixels, so with photo reading off
    # nothing is reported for them; with it on (Apple's Vision on the Mac) these are found.
    # Their names say nothing, so the file-name rule stays quiet.
    card4 = g.card("4")
    fx.write_bytes(
        "Desktop/notes/IMG_2041.png",
        png_bytes(["DEBIT", " ".join(card4[i : i + 4] for i in range(0, 16, 4)), "VALID THRU 09/29", "A KUMAR"],
                  "DEBIT | " + " ".join(card4[i : i + 4] for i in range(0, 16, 4)) + " | 09/29 | A KUMAR"),
    )
    fx.photo_finding("Desktop/notes/IMG_2041.png", "card-number", 1, "high")
    mrz1, mrz2 = g.mrz()
    fx.write_bytes(
        "Desktop/notes/scan-0007.png",
        png_bytes(["REPUBLIC OF INDIA", mrz1, mrz2], "REPUBLIC OF INDIA | " + mrz1 + " | " + mrz2),
    )
    fx.photo_finding("Desktop/notes/scan-0007.png", "passport-mrz", 1, "high")
    aadhaar3 = g.aadhaar()
    fx.write_bytes(
        "Documents/clients/globex/scan-kyc.pdf",
        scanned_pdf_bytes(["GOVERNMENT OF INDIA", "AADHAAR", " ".join(aadhaar3[i : i + 4] for i in range(0, 12, 4))]),
    )
    fx.photo_finding("Documents/clients/globex/scan-kyc.pdf", "aadhaar-number", 1, "high")
    order = g.luhn_number("4", 16)
    fx.write_bytes(
        "Desktop/notes/IMG_2042.png",
        png_bytes(["ORDER", " ".join(order[i : i + 4] for i in range(0, 16, 4)), "THANK YOU"],
                  "ORDER | " + " ".join(order[i : i + 4] for i in range(0, 16, 4)) + " | THANK YOU"),
    )
    fx.must_not("Desktop/notes/IMG_2042.png", "grouped-number-without-expiry")

    expected = {
        "fixture_version": FIXTURE_VERSION,
        "seed": seed,
        "home": str(fx.home),
        "reach": sorted(fx.reach, key=lambda r: (r["tool"], r["path"])),
        "servers": sorted(fx.servers, key=lambda s: (s["tool"], s["config_path"], s["server"])),
        "findings": sorted(fx.findings, key=lambda f: (f["path"], f["line"], f["rule_id"])),
        "may_report": sorted(fx.may_report, key=lambda f: (f["path"], f["line"], f["rule_id"])),
        "must_not_report": sorted(fx.must_not_report, key=lambda f: f["path"]),
        "ai_labels": sorted(fx.ai_labels, key=lambda f: f["path"]),
        "ai_not_labelled": sorted(fx.ai_not_labelled, key=lambda f: f["path"]),
        "photo_findings": sorted(fx.photo_findings, key=lambda f: f["path"]),
    }
    text = json.dumps(expected, indent=2) + "\n"
    leaked = [v for v in g.values if v in text]
    if leaked:  # defensive: expected.json must never hold a secret value
        raise SystemExit("internal error: a generated secret ended up in expected.json")
    (out / "expected.json").write_text(text, encoding="utf-8")
    return expected, list(g.values)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("out_dir", help="new or empty directory to build into")
    ap.add_argument("--seed", type=int, default=42, help="random seed (default 42)")
    ap.add_argument(
        "--layout",
        choices=sorted(APP_SUPPORT),
        default="macos",
        help="where Claude Desktop and Cursor keep their files (default macos)",
    )
    args = ap.parse_args(argv)
    expected, _ = build(args.out_dir, args.seed, args.layout)
    print(
        f"built {expected['home']}: {len(expected['reach'])} reach entries, "
        f"{len(expected['findings'])} expected findings, "
        f"{len(expected['must_not_report'])} must-not-report paths"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
