"""Alembic environment. Migrations run as the OWNER/admin role (DATABASE_ADMIN_URL),
never as the restricted app role."""

from alembic import context
from sqlalchemy import create_engine

from app.config import get_settings
from app.database.models import Base

target_metadata = Base.metadata


def _run(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


injected = context.config.attributes.get("connection")  # tests pass their own connection
if injected is not None:
    _run(injected)
else:
    engine = create_engine(get_settings().database_admin_url)
    with engine.connect() as connection:
        _run(connection)
    engine.dispose()
