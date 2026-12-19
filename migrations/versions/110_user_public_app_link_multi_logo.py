"""Several personal links per app (one per path) + per-link thumbnail."""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision: str = "110_user_public_app_link_multi_logo"
down_revision: Union[str, None] = "109_public_proxy_sso_gated_secret"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "user_public_app_links"
_UQ = "uq_user_public_app_link"
_OLD_COLS = ["keycloak_user_id", "application_id"]
_NEW_COLS = ["keycloak_user_id", "application_id", "path"]


def _unique_columns(bind) -> list[str] | None:
    for uq in inspect(bind).get_unique_constraints(_TABLE):
        if uq.get("name") == _UQ:
            return list(uq.get("column_names") or [])
    return None


def _replace_unique(bind, columns: list[str]) -> None:
    current = _unique_columns(bind)
    if current == columns:
        return
    # SQLite cannot ALTER constraints in place; batch mode recreates the table.
    with op.batch_alter_table(_TABLE) as batch_op:
        if current is not None:
            batch_op.drop_constraint(_UQ, type_="unique")
        batch_op.create_unique_constraint(_UQ, columns)


def upgrade() -> None:
    bind = op.get_bind()
    if _TABLE not in inspect(bind).get_table_names():
        return
    cols = {c["name"] for c in inspect(bind).get_columns(_TABLE)}
    if "logo_path" not in cols:
        op.add_column(_TABLE, sa.Column("logo_path", sa.Text(), nullable=True))
    if "path" not in cols:
        op.add_column(_TABLE, sa.Column("path", sa.Text(), nullable=True))
    # Root pins become "" so the 3-column unique index also covers them
    # (NULLs never collide in a unique index).
    op.execute(f"UPDATE {_TABLE} SET path = '' WHERE path IS NULL")
    _replace_unique(bind, _NEW_COLS)


def downgrade() -> None:
    bind = op.get_bind()
    if _TABLE not in inspect(bind).get_table_names():
        return
    if _unique_columns(bind) != _OLD_COLS:
        # Keep the oldest pin per app so the 2-column constraint can be restored.
        op.execute(
            f"DELETE FROM {_TABLE} WHERE id NOT IN ("
            f"SELECT MIN(id) FROM {_TABLE} GROUP BY keycloak_user_id, application_id)"
        )
        _replace_unique(bind, _OLD_COLS)
    cols = {c["name"] for c in inspect(bind).get_columns(_TABLE)}
    if "path" in cols:
        op.execute(f"UPDATE {_TABLE} SET path = NULL WHERE path = ''")
    if "logo_path" in cols:
        op.drop_column(_TABLE, "logo_path")
