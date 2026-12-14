"""Incident desk: tickets, chat messages, categories, settings (Slack link).

Revision ID: 106_ticketing
Revises: 105_app_redirect_fqdns
Create Date: 2026-12-11
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "106_ticketing"
down_revision: Union[str, None] = "105_app_redirect_fqdns"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TZ = sa.DateTime(timezone=True)


def upgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())

    if "ticketing_settings" not in tables:
        op.create_table(
            "ticketing_settings",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("default_recipients", sa.Text(), nullable=True),
            sa.Column(
                "notify_requester", sa.Boolean(), nullable=False, server_default=sa.true()
            ),
            sa.Column("slack_mode", sa.String(16), nullable=False, server_default="off"),
            sa.Column("slack_webhook_url_encrypted", sa.Text(), nullable=True),
            sa.Column("slack_bot_token_encrypted", sa.Text(), nullable=True),
            sa.Column("slack_signing_secret_encrypted", sa.Text(), nullable=True),
            sa.Column("slack_channel_id", sa.String(64), nullable=True),
            sa.Column("slack_last_test_at", _TZ, nullable=True),
            sa.Column("slack_last_test_ok", sa.Boolean(), nullable=True),
            sa.Column("slack_last_test_error", sa.Text(), nullable=True),
            sa.Column("updated_at", _TZ, nullable=True),
            sa.Column("updated_by", sa.String(), nullable=True),
        )

    if "ticket_categories" not in tables:
        op.create_table(
            "ticket_categories",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("recipients", sa.Text(), nullable=True),
            sa.Column("slack_channel_id", sa.String(64), nullable=True),
            sa.Column(
                "default_priority", sa.String(16), nullable=False, server_default="normal"
            ),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("sort_order", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("created_at", _TZ, nullable=False),
            sa.Column("updated_at", _TZ, nullable=True),
            sa.UniqueConstraint("name", name="uq_ticket_categories_name"),
        )

    if "tickets" not in tables:
        op.create_table(
            "tickets",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column(
                "category_id",
                sa.Integer(),
                sa.ForeignKey("ticket_categories.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column(
                "app_id",
                sa.Integer(),
                sa.ForeignKey("apps.id", ondelete="SET NULL"),
                nullable=True,
            ),
            sa.Column("subject", sa.String(200), nullable=False),
            sa.Column("status", sa.String(16), nullable=False, server_default="open"),
            sa.Column("priority", sa.String(16), nullable=False, server_default="normal"),
            sa.Column("requester_email", sa.String(), nullable=False),
            sa.Column("requester_username", sa.String(), nullable=True),
            sa.Column("requester_name", sa.String(), nullable=True),
            sa.Column("requester_keycloak_id", sa.String(), nullable=True),
            sa.Column("assignee", sa.String(), nullable=True),
            sa.Column("slack_channel_id", sa.String(64), nullable=True),
            sa.Column("slack_thread_ts", sa.String(32), nullable=True),
            sa.Column("created_at", _TZ, nullable=False),
            sa.Column("updated_at", _TZ, nullable=True),
            sa.Column("last_message_at", _TZ, nullable=False),
            sa.Column("resolved_at", _TZ, nullable=True),
            sa.Column("closed_at", _TZ, nullable=True),
            sa.CheckConstraint(
                "status IN ('open', 'in_progress', 'waiting_user', 'resolved', 'closed')",
                name="ck_tickets_status",
            ),
            sa.CheckConstraint(
                "priority IN ('low', 'normal', 'high', 'critical')",
                name="ck_tickets_priority",
            ),
        )
        op.create_index("ix_tickets_status", "tickets", ["status"])
        op.create_index("ix_tickets_requester_email", "tickets", ["requester_email"])
        op.create_index(
            "ix_tickets_requester_keycloak_id", "tickets", ["requester_keycloak_id"]
        )
        op.create_index("ix_tickets_created_at", "tickets", ["created_at"])
        op.create_index(
            "ix_tickets_requester_email_status", "tickets", ["requester_email", "status"]
        )
        op.create_index(
            "ix_tickets_slack_thread", "tickets", ["slack_channel_id", "slack_thread_ts"]
        )

    if "ticket_messages" not in tables:
        op.create_table(
            "ticket_messages",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column(
                "ticket_id",
                sa.Integer(),
                sa.ForeignKey("tickets.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("author_kind", sa.String(16), nullable=False),
            sa.Column("author_name", sa.String(), nullable=True),
            sa.Column("author_email", sa.String(), nullable=True),
            sa.Column("body", sa.Text(), nullable=False),
            sa.Column("slack_ts", sa.String(32), nullable=True),
            sa.Column("created_at", _TZ, nullable=False),
            sa.UniqueConstraint("ticket_id", "slack_ts", name="uq_ticket_messages_slack_ts"),
        )
        op.create_index(
            "ix_ticket_messages_ticket_id_id", "ticket_messages", ["ticket_id", "id"]
        )


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(inspect(bind).get_table_names())
    if "ticket_messages" in tables:
        op.drop_index("ix_ticket_messages_ticket_id_id", table_name="ticket_messages")
        op.drop_table("ticket_messages")
    if "tickets" in tables:
        for name in (
            "ix_tickets_slack_thread",
            "ix_tickets_requester_email_status",
            "ix_tickets_created_at",
            "ix_tickets_requester_keycloak_id",
            "ix_tickets_requester_email",
            "ix_tickets_status",
        ):
            op.drop_index(name, table_name="tickets")
        op.drop_table("tickets")
    if "ticket_categories" in tables:
        op.drop_table("ticket_categories")
    if "ticketing_settings" in tables:
        op.drop_table("ticketing_settings")
