"""Shared helpers for the AWS scanner tests: loads synthetic-environment/aws/build_account.py
(a folder with a hyphen, so not importable as a package) and records AWS calls.
No database or FastAPI: these tests run with `pytest --noconftest tests/unit/cloud`."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import boto3

REPO = Path(__file__).resolve().parents[4]
BUILD_ACCOUNT = REPO / "synthetic-environment" / "aws" / "build_account.py"


def load_build_account() -> ModuleType:
    name = "ds_synthetic_aws_build_account"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, BUILD_ACCOUNT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def record_calls(session: boto3.Session) -> list[str]:
    """Every AWS call made by clients created from `session` afterwards, as
    "service:Operation" (e.g. "s3control:GetPublicAccessBlock")."""
    calls: list[str] = []

    def handler(model: Any, **_: Any) -> None:
        calls.append(f"{model.service_model.service_name}:{model.name}")

    session.events.register("before-call", handler)
    return calls
