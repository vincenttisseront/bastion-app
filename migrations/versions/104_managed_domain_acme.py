"""Per-domain ACME configuration on managed domains.

Every new column defaults to "inherit the global AcmeSettings value", so
existing domains keep exactly their current ACME behaviour.

Revision ID: 104_managed_domain_acme
Revises: 103_managed_domains
Create Date: 2026-12-02
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "104_managed_domain_acme"
down_revision: Union[str, None] = "103_managed_domains"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _columns() -> list[sa.Column]:
    return [
        sa.Column("acme_enabled", sa.Boolean(), nullable=True),
        sa.Column("acme_ca", sa.String(), nullable=False, server_default=""),
        sa.Column("cf_account_id", sa.String(), nullable=False, server_default=""),
        sa.Column("cf_token_encrypted", sa.Text(), nullable=True),
    ]


def _existing(bind) -> set[str]:
    return {c["name"] for c in inspect(bind).get_columns("managed_domains")}


def upgrade() -> None:
    bind = op.get_bind()
    if "managed_domains" not in inspect(bind).get_table_names():
        return
    have = _existing(bind)
    for column in _columns():
        if column.name not in have:
            op.add_column("managed_domains", column)


def downgrade() -> None:
    bind = op.get_bind()
    if "managed_domains" not in inspect(bind).get_table_names():
        return
    have = _existing(bind)
    with op.batch_alter_table("managed_domains") as batch:
        for column in reversed(_columns()):
            if column.name in have:
                batch.drop_column(column.name)
