"""Per-shortcut thumbnails for « Mes liens » — PORTAL_DATA_DIR/uploads/user-link-logos/."""

from __future__ import annotations

import hashlib
from pathlib import Path

from app.models import UserPublicAppLink
from app.sso_settings import Settings, get_settings
from app.web import app_logos
from app.web.app_logos import (
    MAX_LOGO_BYTES,
    LogoValidationError,
    logo_filename,
    media_type_for_filename,
    process_logo_bytes,
)

__all__ = [
    "MAX_LOGO_BYTES",
    "MEDIA_URL_PREFIX",
    "LogoValidationError",
    "clear_link_logo",
    "ensure_link_logo_dir",
    "get_link_logo_dir",
    "link_logo_public_url",
    "logo_filename",
    "media_type_for_filename",
    "resolve_link_logo_file",
    "save_link_logo",
]

LOGO_SUBDIR = Path("uploads") / "user-link-logos"
MEDIA_URL_PREFIX = "/media/user-link-logos"


def get_link_logo_dir(settings: Settings | None = None) -> Path:
    return app_logos.get_portal_data_dir(settings) / LOGO_SUBDIR


def ensure_link_logo_dir(settings: Settings | None = None) -> Path:
    logo_dir = get_link_logo_dir(settings)
    try:
        logo_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise RuntimeError(f"Link logo directory not writable: {logo_dir}") from exc
    return logo_dir


def resolve_link_logo_file(
    logo_path: str | None, settings: Settings | None = None
) -> Path | None:
    name = logo_filename(logo_path)
    if not name:
        return None
    base = get_link_logo_dir(settings).resolve()
    full = (base / name).resolve()
    try:
        full.relative_to(base)
    except ValueError:
        return None
    if not full.is_file():
        return None
    return full


def link_logo_public_url(
    link: UserPublicAppLink, settings: Settings | None = None
) -> str | None:
    """Return /media/user-link-logos/{filename} if the file exists; else None."""
    name = logo_filename(link.logo_path)
    if not name or resolve_link_logo_file(link.logo_path, settings) is None:
        return None
    return f"{MEDIA_URL_PREFIX}/{name}"


def save_link_logo(
    link: UserPublicAppLink, raw: bytes, settings: Settings | None = None
) -> str:
    """Write resized thumbnail, replace the previous file, return the new logo_path."""
    settings = settings or get_settings()
    encoded, ext = process_logo_bytes(raw)
    logo_dir = ensure_link_logo_dir(settings)
    digest = hashlib.sha256(encoded).hexdigest()[:8]
    filename = f"link-{link.id}-{digest}.{ext}"
    dest = logo_dir / filename

    old_path = link.logo_path
    dest.write_bytes(encoded)
    link.logo_path = filename

    if old_path and logo_filename(old_path) != filename:
        previous = resolve_link_logo_file(old_path, settings)
        if previous is not None and previous != dest:
            previous.unlink()
    return filename


def clear_link_logo(link: UserPublicAppLink, settings: Settings | None = None) -> None:
    path = resolve_link_logo_file(link.logo_path, settings)
    if path is not None:
        path.unlink()
    link.logo_path = None
