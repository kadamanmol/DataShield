from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, text

from app.database.models import Base
from tests.conftest import ADMIN_BASE, alembic_config, recreate_database

SCRATCH = "datashield_migrations_test"


def test_models_and_migrations_have_not_drifted(admin_engine):
    with admin_engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True})
        assert compare_metadata(ctx, Base.metadata) == []


def test_upgrade_downgrade_upgrade_cycle_on_clean_database():
    recreate_database(SCRATCH)
    engine = create_engine(f"{ADMIN_BASE}/{SCRATCH}")
    cfg = alembic_config()

    def run(fn, rev):
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            fn(cfg, rev)

    def objects():
        with engine.connect() as c:
            tables = c.execute(
                text(
                    "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tablename <> 'alembic_version'"
                )
            ).scalar()
            funcs = c.execute(
                text(
                    "SELECT count(*) FROM pg_proc WHERE proname IN ('app_current_org','app_current_user','audit_logs_immutable')"
                )
            ).scalar()
            policies = c.execute(text("SELECT count(*) FROM pg_policies")).scalar()
        return tables, funcs, policies

    run(command.upgrade, "head")
    assert objects() == (18, 3, 53)
    run(command.downgrade, "base")
    assert objects() == (0, 0, 0)
    run(command.upgrade, "head")
    assert objects() == (18, 3, 53)
    engine.dispose()
