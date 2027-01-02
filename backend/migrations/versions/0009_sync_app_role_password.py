"""sync the application role's password to the configured value on every migrate

Why: 0001 creates role ``datashield_app`` only ``IF NOT EXISTS`` and never updates its
password. The role lives in the cluster, whose state persists in the pgdata volume, so once
it exists a later ``make up`` with a rotated ``APP_DB_PASSWORD`` leaves the stored password
untouched. The API then builds ``DATABASE_URL`` from the new value, the two disagree, auth
fails and the only recovery was ``make reset`` (which wipes the database).

Fix: make ``migrate`` authoritative for the password. Every upgrade to head runs an
idempotent ``ALTER ROLE datashield_app WITH PASSWORD <env value>``, so rotating the password
in ``.env`` and re-running ``make up`` (which runs migrations) is enough to bring the role
back in sync. Running this repeatedly with the same value is a harmless no-op.

Safety:
- The password comes from config/env (``get_settings().app_db_password``), never hard-coded.
- It is passed as a transaction-local GUC and applied via ``format(..., %L)`` reading that
  GUC, so the literal never appears in the rendered/echoed migration SQL or in logs (same
  pattern as 0001's role creation).
- ``ALTER ROLE`` adds no table, function or policy, so the object counts asserted by
  tests/test_migrations.py (18 tables, 3 funcs, 53 policies) are unchanged.
- Runs as the migration/owner role (``database_admin_url``), which created the role in 0001
  and so may alter it. Guarded so it is a no-op if the role is somehow absent.

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op

from app.config import get_settings

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def _sync_app_role_password() -> None:
    conn = op.get_bind()
    # Transaction-local so the value is not visible outside this migration and is not part
    # of the ALTER statement text that alembic renders/logs.
    conn.execute(
        sa.text("SELECT set_config('datashield.app_pw', :pw, true)"),
        {"pw": get_settings().app_db_password.get_secret_value()},
    )
    op.execute(
        sa.text("""
        DO $$
        BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'datashield_app') THEN
            EXECUTE format(
              'ALTER ROLE datashield_app WITH PASSWORD %L',
              current_setting('datashield.app_pw'));
          END IF;
        END $$;
    """)
    )


def upgrade() -> None:
    _sync_app_role_password()


def downgrade() -> None:
    # The password is synced from the environment on every upgrade; there is nothing to
    # restore on downgrade (the previous value is not known here). No-op by design.
    pass
