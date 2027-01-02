import pytest
from pydantic import ValidationError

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
