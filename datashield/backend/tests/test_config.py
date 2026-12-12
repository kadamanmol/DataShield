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


def test_production_accepts_strong_config_and_cors_parsing():
    s = Settings(
        _env_file=None,
        environment="production",
        jwt_secret="x" * 40,
        app_db_password="Str0ng-real-pw",
        cors_origins="https://a.example, https://b.example",
        **BASE,
    )
    assert s.is_production and s.cors_origin_list == ["https://a.example", "https://b.example"]
