"""Add path on user_public_app_links (per-user sub-path shortcut, e.g. /admin/)."""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "108_user_public_app_link_path"
down_revision: Union[str, None] = "107_public_proxy_sso_gated_paths"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if "user_public_app_links" not in inspect(bind).get_table_names():
        return
    cols = {c["name"] for c in inspect(bind).get_columns("user_public_app_links")}
    if "path" not in cols:
        op.add_column(
            "user_public_app_links",
            sa.Column("path", sa.Text(), nullable=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    if "user_public_app_links" not in inspect(bind).get_table_names():
        return
    cols = {c["name"] for c in inspect(bind).get_columns("user_public_app_links")}
    if "path" in cols:
        op.drop_column("user_public_app_links", "path")
