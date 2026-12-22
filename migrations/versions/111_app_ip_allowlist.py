"""Per-app source-IP allowlist: ip_groups, app_ip_groups, apps.ip_allowlist."""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "111_app_ip_allowlist"
down_revision: Union[str, None] = "110_user_public_app_link_multi_logo"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    tables = set(inspect(op.get_bind()).get_table_names())
    if "apps" not in tables:
        return
    cols = {c["name"] for c in inspect(op.get_bind()).get_columns("apps")}
    if "ip_allowlist" not in cols:
        op.add_column("apps", sa.Column("ip_allowlist", sa.Text(), nullable=True))
    if "ip_groups" not in tables:
        op.create_table(
            "ip_groups",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(64), nullable=False, unique=True),
            sa.Column("description", sa.String(200), nullable=True),
            sa.Column("entries", sa.Text(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
        )
    if "app_ip_groups" not in tables:
        op.create_table(
            "app_ip_groups",
            sa.Column(
                "application_id",
                sa.Integer(),
                sa.ForeignKey("apps.id", ondelete="CASCADE"),
                primary_key=True,
            ),
            sa.Column(
                "ip_group_id",
                sa.Integer(),
                sa.ForeignKey("ip_groups.id", ondelete="RESTRICT"),
                primary_key=True,
            ),
        )


def downgrade() -> None:
    tables = set(inspect(op.get_bind()).get_table_names())
    for name in ("app_ip_groups", "ip_groups"):
        if name in tables:
            op.drop_table(name)
    if "apps" in tables:
        cols = {c["name"] for c in inspect(op.get_bind()).get_columns("apps")}
        if "ip_allowlist" in cols:
            op.drop_column("apps", "ip_allowlist")
