"""Engine/session factories and the transaction-local tenant context.

Security model: every request runs in ONE transaction on the restricted app role.
`set_config(..., is_local=true)` scopes the tenant/user context to that transaction, so
it cannot leak to another request via the connection pool. PostgreSQL RLS policies read
these settings; handlers never filter by a client-supplied organization id.
"""

import uuid
from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings


@lru_cache
def get_engine() -> Engine:
    # hide_parameters: database errors get logged, and their values include emails and hashes.
    return create_engine(
        get_settings().database_url, pool_pre_ping=True, pool_size=10, hide_parameters=True
    )


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """One session (= one transaction) per request. Mutating handlers commit explicitly;
    anything uncommitted is rolled back on close."""
    with get_sessionmaker()() as session:
        yield session


def set_user_context(db: Session, user_id: uuid.UUID) -> None:
    db.execute(text("SELECT set_config('app.current_user_id', :v, true)"), {"v": str(user_id)})


def set_org_context(db: Session, org_id: uuid.UUID) -> None:
    db.execute(text("SELECT set_config('app.current_org_id', :v, true)"), {"v": str(org_id)})
