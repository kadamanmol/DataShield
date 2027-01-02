"""Application settings. Fails closed on weak configuration outside development."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# The shortest retention of MCP events, also enforced by delete_old_mcp_events() (migration 0011).
# It must stay above the longest window that reads them: 30 days (app.rules.ai_mcp.WINDOW).
MIN_MCP_EVENTS_RETENTION_DAYS = 45

DEV_AWS_SCANNER_PRINCIPAL_ARN = "arn:aws:iam::000000000000:role/DataShieldScanner"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=("../.env", ".env"), extra="ignore")

    environment: str = "development"

    # Restricted app role: RLS is enforced for this connection.
    database_url: str
    # Owner/admin: migrations and seeding only. Never used by request handlers.
    database_admin_url: str
    app_db_password: SecretStr

    redis_url: str | None = None

    jwt_secret: SecretStr
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "datashield"
    jwt_audience: str = "datashield-api"
    access_token_ttl_minutes: int = 15

    # Devices (collectors). See docs/security-model.md, "Devices".
    device_enrollment_token_ttl_minutes: int = 60
    device_token_audience: str = "datashield-device-api"  # noqa: S105  (a name, not a secret)
    # Device heartbeat tokens stay short-lived (the agent issues ~120 s tokens and this caps
    # the claimed lifetime), but the skew leeway is 3 minutes so a device whose clock is
    # modestly wrong (no NTP, a little drift) is not 401'd on every heartbeat. The leeway is
    # applied to both a future-dated `iat` and an expired `exp`, so a clock up to 3 minutes
    # off in either direction is tolerated; a token is still useless within a few minutes of
    # real time. See app.devices.security.verify_device_token.
    device_token_max_lifetime_seconds: int = 300
    device_token_leeway_seconds: int = 180
    device_enroll_rate_limit_per_minute: int = 10

    # Days the MCP proxy's events are kept after the server received them; 0 keeps them for ever.
    # Deleted by the worker (app.devices.mcp_events_retention).
    mcp_events_retention_days: int = Field(default=180, ge=0, le=36500)

    # Plain-language explanations of findings (app.explain). "none" uses built-in wording;
    # "anthropic" has a hosted model rewrite it from finding details only (never file text).
    explain_provider: Literal["none", "anthropic"] = "none"
    explain_api_key: SecretStr | None = None
    explain_model: str = "claude-opus-5-6"
    explain_timeout_seconds: float = 20.0

    # AWS scanner (app.cloud). The IAM principal (DataShield's own role or user) that customers'
    # read-only roles trust; its credentials come from the standard AWS credential chain of the
    # worker and API hosts. The default is a development placeholder that trusts nothing real.
    aws_scanner_principal_arn: str = DEV_AWS_SCANNER_PRINCIPAL_ARN
    aws_verify_timeout_seconds: float = 30.0

    # Unset: open in development and test only, closed anywhere else (_resolve_self_registration).
    # An explicit true in production is allowed, with a warning at startup (app.main).
    allow_self_registration: bool | None = None

    # Sign-in and registration limits (app.auth.throttle). Failures are counted per email; the
    # per-address ceiling is loose because all dashboard users share the proxy's address. The
    # window is also the longest lockout, so it stays short.
    login_max_failures_per_email: int = Field(default=10, ge=1)
    login_failure_window_seconds: int = Field(default=300, ge=1, le=3600)
    login_max_failures_per_ip_per_minute: int = Field(default=300, ge=1)
    register_rate_limit_per_minute: int = Field(default=20, ge=1)

    cors_origins: str = "http://localhost:3000"  # comma-separated

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    @field_validator("mcp_events_retention_days")
    @classmethod
    def _retention_floor(cls, days: int) -> int:
        if 0 < days < MIN_MCP_EVENTS_RETENTION_DAYS:
            raise ValueError(
                "MCP_EVENTS_RETENTION_DAYS must be 0 (keep for ever) or at least "
                f"{MIN_MCP_EVENTS_RETENTION_DAYS}"
            )
        return days

    @model_validator(mode="after")
    def _resolve_self_registration(self) -> "Settings":
        if self.allow_self_registration is None:
            # A list of open environments, so "prod" or "staging" is closed too.
            self.allow_self_registration = self.environment.lower() in {"development", "test"}
        return self

    @model_validator(mode="after")
    def _reject_weak_production_config(self) -> "Settings":
        if self.explain_provider == "anthropic" and not (
            self.explain_api_key and self.explain_api_key.get_secret_value()
        ):
            raise ValueError("EXPLAIN_API_KEY is required when EXPLAIN_PROVIDER is anthropic")
        if self.is_production:
            secret = self.jwt_secret.get_secret_value()
            if len(secret) < 32 or secret.startswith("change-me"):
                raise ValueError("JWT_SECRET must be a strong random value in production")
            if self.app_db_password.get_secret_value().endswith("_dev"):
                raise ValueError("APP_DB_PASSWORD must not be a development placeholder")
            if self.aws_scanner_principal_arn == DEV_AWS_SCANNER_PRINCIPAL_ARN:
                raise ValueError("AWS_SCANNER_PRINCIPAL_ARN must be set in production")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # values come from the environment
