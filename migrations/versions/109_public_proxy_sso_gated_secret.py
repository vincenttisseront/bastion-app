"""Add sso_gated_secret_encrypted on apps (optional X-Bastion-Secret, Fernet)."""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "109_public_proxy_sso_gated_secret"
down_revision: Union[str, None] = "108_user_public_app_link_path"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if "apps" not in inspect(bind).get_table_names():
        return
    cols = {c["name"] for c in inspect(bind).get_columns("apps")}
    if "sso_gated_secret_encrypted" not in cols:
        op.add_column(
            "apps",
            sa.Column("sso_gated_secret_encrypted", sa.Text(), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    if "apps" not in inspect(bind).get_table_names():
        return
    cols = {c["name"] for c in inspect(bind).get_columns("apps")}
    if "sso_gated_secret_encrypted" in cols:
        op.drop_column("apps", "sso_gated_secret_encrypted")
