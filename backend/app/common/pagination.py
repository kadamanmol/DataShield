"""Keyset paging shared by the list endpoints (devices, members, exposure, cloud accounts).

The body stays a plain list. `limit` and `cursor` are optional query parameters; when more rows
exist the X-Next-Cursor response header holds the cursor of the next page.

A cursor says where a page ended: the sort key of its last row, plus that row's id so the order
is unique. It is signed for one list of one organization, so a changed cursor, or one from
another list or tenant, is a 422. It is readable, so never put names or other tenant data in it
(URLs end up in logs). It grants nothing: RLS and the organization filter decide what is read.
"""

import base64
import binascii
import hashlib
import hmac
import json
import uuid
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any

from fastapi import HTTPException, Query, Response
from sqlalchemy import ColumnElement, Select, literal, tuple_
from sqlalchemy.orm import Session

from app.config import get_settings

NEXT_CURSOR_HEADER = "X-Next-Cursor"
DEFAULT_LIMIT = 100
MAX_LIMIT = 200


def bad_cursor() -> HTTPException:
    return HTTPException(422, "This page cursor is not valid; load the list again from the start")


def _signature(scope: str, payload: str) -> str:
    # The prefix keeps this use of the secret apart from JWT signing.
    message = f"page-cursor\n{scope}\n{payload}".encode()
    secret = get_settings().jwt_secret.get_secret_value().encode()
    return hmac.new(secret, message, hashlib.sha256).hexdigest()[:32]


def encode_cursor(scope: str, key: Sequence[Any]) -> str:
    values = [v.isoformat() if isinstance(v, datetime) else str(v) for v in key]
    payload = base64.urlsafe_b64encode(json.dumps(values).encode()).decode().rstrip("=")
    return f"{payload}.{_signature(scope, payload)}"


def decode_cursor(scope: str, cursor: str, types: Sequence[Callable[[str], Any]]) -> tuple:
    payload, _, signature = cursor.partition(".")
    if not hmac.compare_digest(signature.encode(), _signature(scope, payload).encode()):
        raise bad_cursor()
    try:
        values = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return tuple(parse(v) for parse, v in zip(types, values, strict=True))
    except (binascii.Error, ValueError, TypeError):
        raise bad_cursor() from None


def keyset(
    stmt: Select, columns: Sequence[Any], after: Sequence[Any] | None, *, descending: bool = False
) -> Select:
    """Order by the columns (all in one direction) and start after the given key."""
    if after is not None:
        values = [literal(v, c.type) for v, c in zip(after, columns, strict=True)]
        row: ColumnElement = tuple_(*columns)
        stmt = stmt.where(row < tuple_(*values) if descending else row > tuple_(*values))
    return stmt.order_by(*(c.desc() if descending else c.asc() for c in columns))


class Page:
    """Dependency: the limit and cursor of this request, and the header of its response."""

    def __init__(
        self,
        response: Response,
        limit: int = Query(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT),
        cursor: str | None = Query(
            default=None, max_length=500, description="X-Next-Cursor of the page before"
        ),
    ) -> None:
        self.response = response
        self.limit = limit
        self.cursor = cursor

    def after(self, scope: str, types: Sequence[Callable[[str], Any]]) -> tuple | None:
        return None if self.cursor is None else decode_cursor(scope, self.cursor, types)

    def cut[T](self, scope: str, rows: Sequence[T], key: Callable[[T], Sequence[Any]]) -> list[T]:
        """The page out of limit + 1 rows; the extra row only says that more exist."""
        page = list(rows[: self.limit])
        if len(rows) > self.limit:
            self.response.headers[NEXT_CURSOR_HEADER] = encode_cursor(scope, key(page[-1]))
        return page

    def by_time(
        self,
        db: Session,
        scope: str,
        stmt: Select,
        columns: Sequence[Any],
        key: Callable[[Any], tuple[datetime, uuid.UUID]],
        *,
        descending: bool = False,
    ) -> list[Any]:
        """One page of a list ordered by a fixed timestamp column and an id. key reads both
        from a result row."""
        after = self.after(scope, (datetime.fromisoformat, uuid.UUID))
        stmt = keyset(stmt, columns, after, descending=descending).limit(self.limit + 1)
        return self.cut(scope, db.execute(stmt).all(), key)
