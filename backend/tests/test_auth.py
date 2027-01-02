import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.auth import router as auth_router
from app.config import get_settings
from app.database.session import get_engine
from tests.conftest import PASSWORD


def _token(**overrides) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    claims = {
        "sub": str(uuid.uuid4()),
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
    }
    claims.update(overrides)
    return jwt.encode(claims, s.jwt_secret.get_secret_value(), algorithm="HS256")


def test_register_login_me(client, make_account):
    acct = make_account("alice")
    r = client.get("/v1/auth/me", headers=acct.headers)
    assert r.status_code == 200
    assert r.json()["email"] == acct.email
    assert "password" not in r.text and "hash" not in r.text


def test_email_is_case_insensitive(client, make_account):
    acct = make_account("case")
    r = client.post("/v1/auth/login", json={"email": acct.email.upper(), "password": PASSWORD})
    assert r.status_code == 200


def test_duplicate_registration_conflicts(client, make_account):
    acct = make_account("dup")
    r = client.post("/v1/auth/register", json={"email": acct.email, "password": PASSWORD})
    assert r.status_code == 409


def test_weak_password_rejected_and_not_echoed(client):
    r = client.post("/v1/auth/register", json={"email": "x@example.com", "password": "short-pw"})
    assert r.status_code == 422
    assert "short-pw" not in r.text  # validation errors must never echo secrets


def test_login_failure_is_uniform(client, make_account):
    acct = make_account("bob")
    wrong_pw = client.post(
        "/v1/auth/login", json={"email": acct.email, "password": "wrong-password-123"}
    )
    no_user = client.post(
        "/v1/auth/login", json={"email": "nobody@example.com", "password": "wrong-password-123"}
    )
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json()["error"]["message"] == no_user.json()["error"]["message"]


def test_passwords_are_stored_hashed(client, make_account, admin_engine):
    acct = make_account("hash")
    with admin_engine.connect() as c:
        stored = c.execute(
            text("SELECT password_hash FROM users WHERE id = :i"), {"i": acct.id}
        ).scalar()
    assert stored.startswith("$argon2id$") and PASSWORD not in stored


def test_missing_and_garbage_tokens_rejected(client):
    assert client.get("/v1/auth/me").status_code == 401
    assert (
        client.get("/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"}).status_code == 401
    )


def test_expired_token_rejected(client, make_account):
    acct = make_account("exp")
    past = datetime.now(UTC) - timedelta(minutes=1)
    tok = _token(sub=str(acct.id), exp=past, iat=past - timedelta(minutes=5))
    assert client.get("/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_wrong_issuer_audience_and_signature_rejected(client, make_account):
    acct = make_account("claims")
    for bad in (_token(sub=str(acct.id), iss="evil"), _token(sub=str(acct.id), aud="other")):
        assert (
            client.get("/v1/auth/me", headers={"Authorization": f"Bearer {bad}"}).status_code == 401
        )
    forged = jwt.encode(
        {"sub": str(acct.id), "exp": datetime.now(UTC) + timedelta(minutes=5)},
        "wrong-secret-wrong-secret-wrong-secret",
        algorithm="HS256",
    )
    assert (
        client.get("/v1/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    )


def test_alg_none_token_rejected(client, make_account):
    acct = make_account("none")
    unsigned = jwt.encode({"sub": str(acct.id)}, key=None, algorithm="none")
    assert (
        client.get("/v1/auth/me", headers={"Authorization": f"Bearer {unsigned}"}).status_code
        == 401
    )


def test_deactivated_user_loses_access_immediately(client, make_account, admin_engine):
    acct = make_account("gone")
    assert client.get("/v1/auth/me", headers=acct.headers).status_code == 200
    with admin_engine.begin() as c:
        c.execute(text("UPDATE users SET is_active = false WHERE id = :i"), {"i": acct.id})
    assert client.get("/v1/auth/me", headers=acct.headers).status_code == 401
    assert (
        client.post("/v1/auth/login", json={"email": acct.email, "password": PASSWORD}).status_code
        == 401
    )


def test_database_errors_hide_the_values(app_engine):
    with app_engine.connect() as c, pytest.raises(DBAPIError) as err:
        c.execute(text("SELECT :email FROM no_such_table"), {"email": "someone@secret.example"})
    assert "someone@secret.example" not in str(err.value)


def test_a_database_error_at_sign_in_logs_no_email(client, monkeypatch, caplog):
    email = f"{uuid.uuid4().hex}@example.com"

    def broken(*_args):  # a real database error while the email is a query value
        with get_engine().connect() as c:
            c.execute(text("SELECT :email FROM no_such_table"), {"email": email})

    monkeypatch.setattr(auth_router, "verify_password", broken)
    r = client.post("/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 500 and email not in r.text
    assert "no_such_table" in caplog.text  # the error is still logged
    assert email not in caplog.text and PASSWORD not in caplog.text
