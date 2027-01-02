from pathlib import Path

import pytest
from pydantic import ValidationError

from app import main
from app.config import Settings

BASE = dict(database_url="postgresql+psycopg://x", database_admin_url="postgresql+psycopg://y")


def test_production_rejects_placeholder_secrets():
    with pytest.raises(ValidationError, match="JWT_SECRET"):
        Settings(
            _env_file=None,
            environment="production",
            jwt_secret="change-me-please",
            app_db_password="Str0ng-real-pw",
            **BASE,
        )
    with pytest.raises(ValidationError, match="JWT_SECRET"):
        Settings(
            _env_file=None,
            environment="production",
            jwt_secret="short",
            app_db_password="Str0ng-real-pw",
            **BASE,
        )
    with pytest.raises(ValidationError, match="APP_DB_PASSWORD"):
        Settings(
            _env_file=None,
            environment="production",
            jwt_secret="x" * 40,
            app_db_password="datashield_app_dev",
            **BASE,
        )
    with pytest.raises(ValidationError, match="AWS_SCANNER_PRINCIPAL_ARN"):
        Settings(
            _env_file=None,
            environment="production",
            jwt_secret="x" * 40,
            app_db_password="Str0ng-real-pw",
            **BASE,
        )


def test_production_accepts_strong_config_and_cors_parsing():
    s = Settings(
        _env_file=None,
        environment="production",
        jwt_secret="x" * 40,
        app_db_password="Str0ng-real-pw",
        cors_origins="https://a.example, https://b.example",
        aws_scanner_principal_arn="arn:aws:iam::111122223333:role/DataShieldScanner",
        **BASE,
    )
    assert s.is_production and s.cors_origin_list == ["https://a.example", "https://b.example"]


def _settings(monkeypatch, environment, **overrides):
    # conftest sets these for the running app; here the real defaults are under test.
    for name in (
        "ALLOW_SELF_REGISTRATION",
        "LOGIN_MAX_FAILURES_PER_EMAIL",
        "LOGIN_MAX_FAILURES_PER_IP_PER_MINUTE",
        "REGISTER_RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)
    return Settings(
        _env_file=overrides.pop("env_file", None),
        environment=environment,
        jwt_secret="x" * 40,
        app_db_password="Str0ng-real-pw",
        aws_scanner_principal_arn="arn:aws:iam::111122223333:role/DataShieldScanner",
        **BASE,
        **overrides,
    )


@pytest.mark.parametrize(
    "environment, is_open",
    [
        ("development", True),
        ("test", True),
        ("production", False),
        ("Production", False),
        ("prod", False),
        ("staging", False),
    ],
)
def test_self_registration_default_depends_on_environment(monkeypatch, environment, is_open):
    assert _settings(monkeypatch, environment).allow_self_registration is is_open


def test_self_registration_explicit_value_wins(monkeypatch):
    assert _settings(
        monkeypatch, "production", allow_self_registration=True
    ).allow_self_registration
    dev = _settings(monkeypatch, "development", allow_self_registration=False)
    assert dev.allow_self_registration is False


def test_env_example_copied_to_production_keeps_registration_closed(monkeypatch):
    example = Path(__file__).resolve().parents[2] / ".env.example"
    s = _settings(monkeypatch, "production", env_file=example)
    assert s.allow_self_registration is False


@pytest.mark.parametrize("explicit, warns", [(True, True), (None, False)])
def test_open_registration_in_production_warns_at_startup(monkeypatch, caplog, explicit, warns):
    s = _settings(monkeypatch, "production", allow_self_registration=explicit)
    monkeypatch.setattr(main, "get_settings", lambda: s)
    main.create_app()
    assert ("ALLOW_SELF_REGISTRATION=true in production" in caplog.text) is warns


def test_sign_in_limit_defaults_and_bounds(monkeypatch):
    s = _settings(monkeypatch, "production")
    assert (s.login_max_failures_per_email, s.login_failure_window_seconds) == (10, 300)
    assert s.login_max_failures_per_ip_per_minute >= 10 * s.login_max_failures_per_email
    assert s.register_rate_limit_per_minute == 20
    with pytest.raises(ValidationError):  # a zero would lock everybody out
        _settings(monkeypatch, "production", login_max_failures_per_email=0)
    with pytest.raises(ValidationError):  # lockouts stay short
        _settings(monkeypatch, "production", login_failure_window_seconds=86400)


def test_mcp_events_retention_floor():
    def days(**kw):
        return Settings(
            _env_file=None, jwt_secret="x", app_db_password="y", **BASE, **kw
        ).mcp_events_retention_days

    assert days() == 180
    assert [days(mcp_events_retention_days=n) for n in (0, 45, 3650)] == [0, 45, 3650]
    for bad in (-1, 1, 30, 44, 10**9):
        with pytest.raises(ValidationError, match="(?i)mcp_events_retention_days"):
            days(mcp_events_retention_days=bad)
