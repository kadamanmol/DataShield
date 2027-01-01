"""Tests for the M6 device fixture builder. Standard library only.

Run from the repository root:
    python3 -m unittest discover -s synthetic-environment/device -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_fixture  # noqa: E402

# Patterns for secret-shaped literals that must never be committed. Built from pieces so
# this file does not match them itself.
COMMITTED_SECRET_PATTERNS = [
    re.compile("AK" + "IA" + "[0-9A-Z]{16}"),
    re.compile("gh" + "p_" + "[A-Za-z0-9]{36}"),
    re.compile("sk" + "_live_"),
    re.compile("xo" + "x[bp]-"),
    re.compile(r"^\s*-----BEGIN [A-Z ]*PRIVATE" + r" KEY-----\s*$", re.MULTILINE),
]

JSON_CONFIGS = [
    "Library/Application Support/Claude/claude_desktop_config.json",
    ".cursor/mcp.json",
    "code/webapp/.cursor/mcp.json",
    ".claude.json",
    ".claude/settings.json",
    "code/webapp/package.json",
    "code/api/config/settings.json",
    "infra/gcp/terraform-sa.json",
    "code/ml-pipeline/credentials/service-account.json",
]


def snapshot(root: Path) -> dict[str, tuple[str, bytes]]:
    """Map relative path -> (kind, content) with the absolute root replaced by a marker."""
    prefix = str(root).encode()
    out: dict[str, tuple[str, bytes]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            full = Path(dirpath) / name
            rel = str(full.relative_to(root))
            if full.is_symlink():
                out[rel] = ("link", os.readlink(full).encode())
            elif full.is_dir():
                out[rel] = ("dir", b"")
            else:
                out[rel] = ("file", full.read_bytes().replace(prefix, b"<OUT>"))
    return out


def _rehome(items: list[dict], old: Path, new: Path) -> list[dict]:
    """items with every path under old moved under new."""
    text = json.dumps(items).replace(json.dumps(str(old))[1:-1], json.dumps(str(new))[1:-1])
    return json.loads(text)


class BuildFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        base = Path(os.path.realpath(cls._tmp.name))
        cls.out_a = base / "a"
        cls.out_b = base / "b"
        cls.expected, cls.secrets = build_fixture.build(cls.out_a, seed=42)
        build_fixture.build(cls.out_b, seed=42)
        cls.home = cls.out_a / "home"
        cls.expected_text = (cls.out_a / "expected.json").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_deterministic_for_same_seed(self) -> None:
        self.assertEqual(snapshot(self.out_a), snapshot(self.out_b))

    def test_different_seed_gives_different_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, other = build_fixture.build(Path(tmp) / "c", seed=7)
        self.assertEqual(len(other), len(self.secrets))
        self.assertTrue(set(other).isdisjoint(self.secrets))

    def test_layouts(self) -> None:
        for layout, app in (("linux", ".config"), ("windows", "AppData/Roaming")):
            with self.subTest(layout=layout), tempfile.TemporaryDirectory() as tmp:
                out = Path(os.path.realpath(tmp)) / "fx"
                exp, secrets = build_fixture.build(out, seed=42, layout=layout)
                home = out / "home"
                self.assertFalse((home / "Library").exists())
                cfg = home / app / "Claude/claude_desktop_config.json"
                json.loads(cfg.read_text(encoding="utf-8"))
                ws = list((home / app / "Cursor/User/workspaceStorage").glob("*/workspace.json"))
                self.assertEqual(len(ws), 1)
                uri = json.loads(ws[0].read_text(encoding="utf-8"))["folder"]
                self.assertEqual(uri, (home / "code/webapp").as_uri())
                # Only the two config locations differ from the macOS build.
                self.assertEqual(exp["reach"], _rehome(self.expected["reach"], self.out_a, out))
                self.assertEqual(exp["findings"], _rehome(self.expected["findings"], self.out_a, out))
                self.assertEqual(len(secrets), len(self.secrets))
        with self.assertRaises(SystemExit):
            build_fixture.build(Path(self._tmp.name) / "bad", layout="plan9")

    def test_refuses_non_empty_out_dir(self) -> None:
        with self.assertRaises(SystemExit):
            build_fixture.build(self.out_a, seed=42)

    def test_expected_json_shape(self) -> None:
        exp = json.loads(self.expected_text)
        self.assertEqual(exp["fixture_version"], 7)
        for key in ("reach", "servers", "findings", "may_report", "must_not_report"):
            self.assertIsInstance(exp[key], list, key)
        for r in exp["reach"]:
            self.assertEqual(set(r), {"tool", "server", "path", "write", "egress", "how"}, r)
            self.assertIn(r["tool"], build_fixture.TOOL_IDS)
        for f in exp["findings"]:
            self.assertLessEqual({"path", "rule_id", "line"}, set(f))
            self.assertLessEqual(set(f), {"path", "rule_id", "line", "severity"})
            self.assertIn(f.get("severity", "high"), ("high", "medium", "low"))
            self.assertIn(f["rule_id"], build_fixture.RULE_IDS)
            self.assertGreaterEqual(f["line"], 1)
        self.assertEqual({r["tool"] for r in exp["reach"]}, set(build_fixture.TOOL_IDS))

    def test_every_rule_id_has_a_finding(self) -> None:
        found = {f["rule_id"] for f in self.expected["findings"]}
        self.assertEqual(found, set(build_fixture.RULE_IDS))

    def test_every_expected_path_exists_under_out_dir(self) -> None:
        exp = self.expected
        paths = [r["path"] for r in exp["reach"]]
        paths += [s["config_path"] for s in exp["servers"]]
        for key in ("findings", "may_report", "must_not_report"):
            paths += [x["path"] for x in exp[key]]
        for path in paths:
            self.assertTrue(path.startswith(str(self.home) + os.sep), path)
            self.assertTrue(os.path.exists(path), path)
        for r in exp["reach"]:
            self.assertTrue(os.path.isdir(r["path"]), r["path"])

    def test_findings_are_in_reached_folders_and_not_contradicted(self) -> None:
        reached = [r["path"] + os.sep for r in self.expected["reach"]]
        banned = {m["path"] for m in self.expected["must_not_report"]}
        for f in self.expected["findings"]:
            self.assertTrue(any(f["path"].startswith(r) for r in reached), f["path"])
            self.assertNotIn(f["path"], banned)

    def test_finding_lines_hold_a_generated_secret(self) -> None:
        for f in self.expected["findings"]:
            if f["rule_id"] == "sensitive-file-name":  # only the file name is read
                self.assertRegex(Path(f["path"]).name.lower(), "aadhaar|passport|pan card")
                continue
            if f["path"].endswith((".pdf", ".docx", ".xlsx")):  # page, paragraph or row
                lines = build_fixture.document_units(f["path"])
            else:
                lines = Path(f["path"]).read_text(encoding="utf-8").split("\n")
            line = lines[f["line"] - 1]
            if f["rule_id"] in ("card-number", "aadhaar-number"):  # printed in groups
                line = line.replace(" ", "")
            if f["rule_id"] == "private-key":
                self.assertRegex(line, r"^-----BEGIN [A-Z ]*PRIVATE" + " KEY-----$")
            else:
                self.assertTrue(any(s in line for s in self.secrets), f)

    def test_expected_json_has_no_secret_values(self) -> None:
        self.assertTrue(self.secrets)
        for value in self.secrets:
            self.assertNotIn(value, self.expected_text)

    def test_configs_are_valid_json(self) -> None:
        for rel in JSON_CONFIGS:
            with self.subTest(rel=rel):
                json.loads((self.home / rel).read_text(encoding="utf-8"))
        ws = list(
            (self.home / "Library/Application Support/Cursor/User/workspaceStorage").glob(
                "*/workspace.json"
            )
        )
        self.assertEqual(len(ws), 1)
        self.assertTrue(json.loads(ws[0].read_text())["folder"].startswith("file://"))

    def test_configs_point_at_reached_folders(self) -> None:
        cd = json.loads(
            (
                self.home / "Library/Application Support/Claude/claude_desktop_config.json"
            ).read_text()
        )
        args = cd["mcpServers"]["filesystem"]["args"]
        cc = json.loads((self.home / ".claude.json").read_text())
        settings = json.loads((self.home / ".claude/settings.json").read_text())
        for r in self.expected["reach"]:
            if r["how"] == "mcp-filesystem-args" and r["tool"] == "claude-desktop":
                self.assertIn(r["path"], args)
            if r["how"] == "claude-code-project":
                self.assertIn(r["path"], cc["projects"])
            if r["how"] == "claude-code-additional-dir":
                self.assertIn(r["path"], settings["permissions"]["additionalDirectories"])

    def test_decoys_are_what_they_claim(self) -> None:
        by_reason: dict[str, list[str]] = {}
        for m in self.expected["must_not_report"]:
            by_reason.setdefault(m["reason"], []).append(m["path"])
        for reason in (
            "placeholder",
            "low-entropy",
            "documentation-example",
            "binary-file",
            "file-too-large",
            "skipped-dir",
            "not-reached",
            "symlink-not-followed",
        ):
            self.assertIn(reason, by_reason)
        for path in by_reason["file-too-large"]:
            self.assertGreater(os.path.getsize(path), build_fixture.MAX_FILE_BYTES)
        for path in by_reason["binary-file"]:
            self.assertIn(b"\x00", Path(path).read_bytes()[:64])
        for path in by_reason["symlink-not-followed"]:
            self.assertTrue(os.path.islink(os.path.dirname(path)), path)
        reached = [r["path"] + os.sep for r in self.expected["reach"]]
        for path in by_reason["not-reached"]:
            self.assertFalse(any(path.startswith(r) for r in reached), path)


class DocumentsTest(unittest.TestCase):
    """The PDF, Word and Excel helpers write files that read back as written."""

    def test_round_trip(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="ds-docs-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        pdf, docx, xlsx = tmp / "a.pdf", tmp / "b.docx", tmp / "c.xlsx"
        pdf.write_bytes(build_fixture.pdf_bytes([["one (a)", "two"], ["back\\slash"]]))
        docx.write_bytes(build_fixture.docx_bytes(["Title & more", ["Cell", "<1>"]]))
        xlsx.write_bytes(build_fixture.xlsx_bytes([["Head", "Other"], ["x", "Head"]]))
        self.assertEqual(build_fixture.document_units(str(pdf)), ["one (a) two", "back\\slash"])
        self.assertEqual(build_fixture.document_units(str(docx)), ["Title &amp; more", "Cell | &lt;1&gt;"])
        self.assertEqual(build_fixture.document_units(str(xlsx)), ["Head | Other", "x | Head"])
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF-1.4"))
        with zipfile.ZipFile(docx) as z:
            self.assertIsNone(z.testzip())

    def test_large_statement_is_over_the_text_limit(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="ds-fx-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        exp, _ = build_fixture.build(tmp, seed=3)
        docs = [f for f in exp["findings"] if f["path"].endswith(".pdf")]
        self.assertTrue(docs)
        self.assertTrue(any(os.path.getsize(f["path"]) > build_fixture.MAX_FILE_BYTES for f in docs))


class CommittedFilesTest(unittest.TestCase):
    def test_no_secret_shaped_literals_committed(self) -> None:
        skip_dirs = {"out", "build", "__pycache__"}
        checked = 0
        for dirpath, dirnames, filenames in os.walk(HERE):
            dirnames[:] = [d for d in dirnames if d not in skip_dirs]
            for name in filenames:
                path = Path(dirpath) / name
                text = path.read_text(encoding="utf-8", errors="replace")
                checked += 1
                for pattern in COMMITTED_SECRET_PATTERNS:
                    self.assertIsNone(pattern.search(text), f"{path}: {pattern.pattern}")
        self.assertGreaterEqual(checked, 3)


if __name__ == "__main__":
    unittest.main()
