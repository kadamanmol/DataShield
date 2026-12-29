"""accessors.can_send_out: whether an MCP server or AI tool can send data off the device

Until now egress was stored only on access edges, so a network server that reaches no folder
(fetch, a browser, a remote API) looked local. Existing rows are back-filled from their edges.

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("accessors", sa.Column("can_send_out", sa.Boolean(), nullable=True))
    op.execute(
        """
        UPDATE accessors a SET can_send_out = e.any_out
        FROM (SELECT accessor_id, bool_or(can_send_out) AS any_out
              FROM access_edges GROUP BY accessor_id) e
        WHERE e.accessor_id = a.id
        """
    )


def downgrade() -> None:
    op.drop_column("accessors", "can_send_out")
