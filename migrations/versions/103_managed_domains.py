"""Managed domains: several apex domains for public publication + ACME.

The default row (portal parent domain) is created lazily by
``app.managed_domain_service.ensure_default_managed_domain`` so existing
installs keep their behaviour without a data migration.

Revision ID: 103_managed_domains
Revises: 102_llm_timeout_context
Create Date: 2026-11-29
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "103_managed_domains"
down_revision: Union[str, None] = "102_llm_timeout_context"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if "managed_domains" in inspect(bind).get_table_names():
        return
    op.create_table(
        "managed_domains",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("domain", sa.String(), nullable=False),
        sa.Column(
            "is_default", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("challenge", sa.String(), nullable=False, server_default="auto"),
        sa.Column("cf_zone_id", sa.String(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
        sa.UniqueConstraint("domain", name="uq_managed_domains_domain"),
        sa.CheckConstraint(
            "challenge IN ('auto', 'dns-01', 'http-01')",
            name="ck_managed_domains_challenge",
        ),
    )
    op.create_index("ix_managed_domains_domain", "managed_domains", ["domain"])


def downgrade() -> None:
    bind = op.get_bind()
    if "managed_domains" not in inspect(bind).get_table_names():
        return
    op.drop_index("ix_managed_domains_domain", table_name="managed_domains")
    op.drop_table("managed_domains")
