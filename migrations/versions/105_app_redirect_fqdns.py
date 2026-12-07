"""Redirect-only FQDNs on apps (301 → public_fqdn).

Revision ID: 105_app_redirect_fqdns
Revises: 104_managed_domain_acme
Create Date: 2026-12-03
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "105_app_redirect_fqdns"
down_revision: Union[str, None] = "104_managed_domain_acme"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _has_column(bind) -> bool:
    return "redirect_fqdns" in {c["name"] for c in inspect(bind).get_columns("apps")}


def upgrade() -> None:
    bind = op.get_bind()
    if "apps" not in inspect(bind).get_table_names() or _has_column(bind):
        return
    op.add_column("apps", sa.Column("redirect_fqdns", sa.Text(), nullable=True))


def downgrade() -> None:
    bind = op.get_bind()
    if "apps" not in inspect(bind).get_table_names() or not _has_column(bind):
        return
    with op.batch_alter_table("apps") as batch:
        batch.drop_column("redirect_fqdns")
