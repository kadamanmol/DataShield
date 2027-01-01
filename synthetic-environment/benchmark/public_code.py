#!/usr/bin/env python3
"""Run the device agent on public code laid out like a developer's home folder.

The M6 check on a real Mac (Dec 30, 2026) reported 752 findings, nearly all false alarms in
downloaded libraries, a project's tests and docs, and code. This script rebuilds that mix
from public sources so scanner changes can be compared:

- ~/.cache/uv/archive-v0/<package>: 20 pinned Python packages from PyPI (like uv's cache)
- ~/code/hermes-agent: the open-source hermes-agent repo at a pinned commit, as a project
  the user cloned (its tests and docs check the tests-and-docs handling)
- ~/.hermes/hermes-agent: a copy where Hermes installs itself (skipped as downloaded code)
- ~/.claude.json: Claude Code opened in the home folder, so the whole home is in reach

It downloads about 240 MB, so it is not part of CI. Usage:

    python3 public_code.py --agent ./datashield-agent --work /tmp/ds-bench

It prints findings by place and severity. Secret values are never printed.
"""

from __future__ import annotations

import argparse
import collections
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

PACKAGES = [
    "anthropic==2.25.0", "boto3==1.45.10", "botocore==1.45.10", "cryptography==51.0.1",
    "fastapi==0.170.4", "google-auth==2.63.7", "httpx==0.29.0", "jupyter-server==2.21.3",
    "kubernetes==37.0.3", "openai==3.76.1", "paramiko==5.1.0", "pydantic==2.14.4",
    "redis==8.2.1", "requests==2.34.2", "sqlalchemy==2.1.10", "starlette==1.11.2",
    "stripe==17.2.0", "tornado==6.6.2", "twilio==9.14.1", "urllib3==2.8.1",
]
HERMES_REPO = "https://github.com/NousResearch/hermes-agent"
HERMES_COMMIT = "9e167f9195b1f9163cdc001155bab41f02c0017b"

TEST_DOC_DIRS = {"test", "tests", "__tests__", "spec", "fixtures", "testdata", "docs",
                 "examples", "samples", "i18n", "locales", "website"}


def run(*cmd: str, cwd: Path | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, check=True)


def build_home(work: Path) -> Path:
    home = work / "home"
    wheels = work / "wheels"
    if not wheels.exists():
        run(sys.executable, "-m", "pip", "download", "-q", "--no-deps",
            "--only-binary=:all:", "-d", str(wheels), *PACKAGES)
    cache = home / ".cache" / "uv" / "archive-v0"
    for whl in sorted(wheels.glob("*.whl")):
        dest = cache / whl.stem
        if not dest.exists():
            with zipfile.ZipFile(whl) as z:
                z.extractall(dest)
    hermes = home / "code" / "hermes-agent"
    if not hermes.exists():
        hermes.parent.mkdir(parents=True, exist_ok=True)
        run("git", "init", "-q", str(hermes))
        run("git", "fetch", "-q", "--depth", "1", HERMES_REPO, HERMES_COMMIT, cwd=hermes)
        run("git", "checkout", "-q", "FETCH_HEAD", cwd=hermes)
    installed = home / ".hermes" / "hermes-agent"
    if not installed.exists():
        installed.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(hermes, installed, symlinks=True)
    (home / ".claude.json").write_text(json.dumps({"projects": {str(home): {}}}))
    return home


def place(path: str, home: Path) -> str:
    rel = Path(path).relative_to(home)
    if rel.parts[:2] == (".cache", "uv"):
        return "Python packages (uv cache)"
    if rel.parts[:2] == (".hermes", "hermes-agent"):
        return "Hermes install (should be skipped)"
    if rel.parts[:2] == ("code", "hermes-agent"):
        inner = rel.parts[2:]
        name = inner[-1].lower()
        if any(p.lower() in TEST_DOC_DIRS for p in inner[:-1]) or name.startswith("test_") \
                or ".test." in name or ".spec." in name:
            return "hermes-agent tests and docs"
        return "hermes-agent other code"
    return "other"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--agent", required=True, help="path to a built datashield-agent")
    ap.add_argument("--work", required=True, help="folder for downloads and the fake home")
    args = ap.parse_args()
    work = Path(args.work).resolve()
    home = build_home(work)
    out = subprocess.run([args.agent, "scan", "--dry-run", "--json", "--home", str(home)],
                         check=True, capture_output=True, text=True).stdout
    findings = json.loads(out)["batch"]["findings"]
    table: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for f in findings:
        table[place(f["path"], home)][f["severity"]] += 1
    print(f"{'Place':32} {'high':>6} {'medium':>7} {'low':>5}")
    for name in sorted(table):
        c = table[name]
        print(f"{name:32} {c['high']:>6} {c['medium']:>7} {c['low']:>5}")
    total = collections.Counter(f["severity"] for f in findings)
    print(f"{'Total':32} {total['high']:>6} {total['medium']:>7} {total['low']:>5}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
