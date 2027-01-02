"""Test harness. Runs against REAL PostgreSQL so row-level security is actually exercised.

Defaults match .env.example / docker-compose. Override with TEST_ADMIN_BASE_URL (a superuser
URL without a database name) and TEST_REDIS_URL.
"""

import os
import uuid
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

ADMIN_BASE = os.environ.get(
    "TEST_ADMIN_BASE_URL", "postgresql+psycopg://datashield:datashield_dev@localhost:5432"
)
APP_PASSWORD = "datashield_app_dev"  # noqa: S105  (shared cluster-wide role; see migration)
TEST_DB = "datashield_test"
PASSWORD = "correct-horse-battery-staple"  # noqa: S105
_u = make_url(ADMIN_BASE)

# Must be set BEFORE any `app` import: settings are cached on first use.
os.environ.update(
    ENVIRONMENT="test",
    DATABASE_ADMIN_URL=f"{ADMIN_BASE}/{TEST_DB}",
    DATABASE_URL=f"postgresql+psycopg://datashield_app:{APP_PASSWORD}@{_u.host}:{_u.port}/{TEST_DB}",
    APP_DB_PASSWORD=APP_PASSWORD,
    JWT_SECRET="test-only-jwt-secret-at-least-32-characters-long",
    REDIS_URL=os.environ.get("TEST_REDIS_URL", "redis://localhost:6379/0"),
    ALLOW_SELF_REGISTRATION="true",
    # Every test shares one client address and one Redis; test_auth_limits.py lowers these.
    LOGIN_MAX_FAILURES_PER_EMAIL="1000",
    LOGIN_MAX_FAILURES_PER_IP_PER_MINUTE="100000",
    REGISTER_RATE_LIMIT_PER_MINUTE="100000",
    DEVICE_ENROLL_RATE_LIMIT_PER_MINUTE="1000",  # tests enroll many devices from one client
)

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi import Depends  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]


def alembic_config() -> Config:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    return cfg


def recreate_database(name: str) -> None:
    engine = create_engine(f"{ADMIN_BASE}/postgres", isolation_level="AUTOCOMMIT")
    with engine.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{name}"'))
    engine.dispose()


@pytest.fixture(scope="session", autouse=True)
def _database():
    """Fresh database + migrations from scratch on every run (proves clean-DB migrations)."""
    recreate_database(TEST_DB)
    command.upgrade(alembic_config(), "head")
    yield


@pytest.fixture(scope="session")
def admin_engine():
    engine = create_engine(os.environ["DATABASE_ADMIN_URL"])
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def app_engine():
    from app.database.session import get_engine

    return get_engine()


@pytest.fixture(scope="session")
def client():
    from app.main import app
    from app.organizations.dependencies import TenantContext, get_tenant

    # Probe route exercising header-based org selection (no product route uses it yet).
    @app.get("/_test/tenant")
    def tenant_probe(ctx: TenantContext = Depends(get_tenant)):
        return {"organization_id": str(ctx.organization_id), "role": ctx.role}

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


class Account:
    def __init__(self, client: TestClient, label: str = "user"):
        self.email = f"{label}-{uuid.uuid4().hex[:12]}@example.com"
        r = client.post(
            "/v1/auth/register",
            json={"email": self.email, "password": PASSWORD, "full_name": label},
        )
        assert r.status_code == 201, r.text
        self.id = uuid.UUID(r.json()["id"])
        t = client.post("/v1/auth/login", json={"email": self.email, "password": PASSWORD})
        assert t.status_code == 200, t.text
        self.token = t.json()["access_token"]
        self.headers = {"Authorization": f"Bearer {self.token}"}


@pytest.fixture
def make_account(client):
    return lambda label="user": Account(client, label)


@pytest.fixture
def make_org(client):
    def _make(account: Account, name: str = "Acme Corp") -> dict:
        r = client.post("/v1/organizations", json={"name": name}, headers=account.headers)
        assert r.status_code == 201, r.text
        return r.json()

    return _make
