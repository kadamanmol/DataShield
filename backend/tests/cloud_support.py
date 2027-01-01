"""Shared helpers for the cloud account tests (test_cloud_api, test_cloud_ingest,
test_cloud_worker). Real PostgreSQL through the conftest harness; AWS through moto or an
inventory dict from synthetic-environment/aws/build_account.py."""

import json
import uuid
from functools import cache

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.cloud.ingest import IngestResult, ingest
from app.database.session import set_org_context
from tests.unit.cloud.synthetic import load_build_account

SYNTH_ACCOUNT = "123456789012"  # moto's default account = the synthetic account
ROLE_ARN = f"arn:aws:iam::{SYNTH_ACCOUNT}:role/DataShieldReadOnly"


@cache
def _inventory_json() -> str:
    return json.dumps(load_build_account().synthetic_inventory())


def synthetic_inventory() -> dict:
    """A fresh copy of the synthetic account's inventory (scanned once per test run)."""
    return json.loads(_inventory_json())


def answer_sheet() -> dict:
    return load_build_account().answer_sheet()


def base(org_id) -> str:
    return f"/v1/organizations/{org_id}"


def connect(client, account, org_id, aws_account=SYNTH_ACCOUNT, name="Prod", role_arn=ROLE_ARN):
    """Create a cloud account (and paste its role ARN when given). Returns the JSON."""
    r = client.post(
        f"{base(org_id)}/cloud-accounts",
        json={"provider": "aws", "account_id": aws_account, "name": name},
        headers=account.headers,
    )
    assert r.status_code == 201, r.text
    created = r.json()
    if role_arn:
        r = client.patch(
            f"{base(org_id)}/cloud-accounts/{created['id']}",
            json={"role_arn": role_arn.replace(SYNTH_ACCOUNT, aws_account)},
            headers=account.headers,
        )
        assert r.status_code == 200, r.text
        created = r.json()
    return created


def add_member(client, owner, org_id, account, role: str) -> None:
    r = client.post(
        f"{base(org_id)}/members",
        json={"email": account.email, "role": role},
        headers=owner.headers,
    )
    assert r.status_code == 201, r.text


def ingest_as_app(app_engine, org_id, cloud_account_id, inventory) -> IngestResult:
    """Run the ingest the way the worker does: app role, the organization's RLS context,
    one transaction."""
    with Session(app_engine, expire_on_commit=False) as db:
        set_org_context(db, uuid.UUID(str(org_id)))
        result = ingest(db, uuid.UUID(str(org_id)), uuid.UUID(str(cloud_account_id)), inventory)
        db.commit()
    return result


def rows(engine, sql: str, **params):
    with engine.connect() as c:
        return c.execute(text(sql), params).mappings().all()


def scalar(engine, sql: str, **params):
    with engine.connect() as c:
        return c.execute(text(sql), params).scalar()
