"""Mes liens — per-shortcut thumbnail upload / delete / serving."""

from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy.orm import Session

from app.models import App, UserPublicAppLink
from app.web import app_logos, user_link_logos
from app.web.portal_public_links import remove_public_link, serialize_public_link_tile

ALICE_HEADERS = {
    "X-Email": "alice@example.com",
    "X-Preferred-Username": "alice",
    "X-User-Id": "kc-user-alice",
    "X-Groups": "team-ops",
}
BOB_HEADERS = {
    "X-Email": "bob@example.com",
    "X-Preferred-Username": "bob",
    "X-User-Id": "kc-user-bob",
    "X-Groups": "team-ops",
}


@pytest.fixture()
def logo_dirs(tmp_path, monkeypatch):
    data = tmp_path / "sso-portal"
    data.mkdir()
    monkeypatch.setattr(app_logos, "get_portal_data_dir", lambda settings=None: data)
    return data, data / "uploads" / "user-link-logos"


def _png_bytes(size: tuple[int, int] = (64, 64), color=(16, 185, 129)) -> bytes:
    img = Image.new("RGB", size, color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _link(db: Session, *, user: str = "kc-user-alice", path: str = "/admin/") -> UserPublicAppLink:
    app = db.query(App).filter_by(slug="www").first()
    if app is None:
        app = App(
            slug="www",
            label="Www",
            upstream_url="http://10.0.0.10/",
            access_mode="public_proxy",
            public_fqdn="www.example.org",
            enabled=True,
        )
        db.add(app)
        db.commit()
    link = UserPublicAppLink(keycloak_user_id=user, application_id=app.id, path=path)
    db.add(link)
    db.commit()
    db.refresh(link)
    return link


def test_save_link_logo_resizes_and_stores(db_session: Session, logo_dirs):
    _data, logos = logo_dirs
    link = _link(db_session)

    filename = user_link_logos.save_link_logo(link, _png_bytes((300, 200)))
    assert filename.startswith(f"link-{link.id}-")
    assert filename.endswith(".png")
    stored = logos / filename
    assert stored.is_file()
    with Image.open(stored) as img:
        assert img.size == app_logos.LOGO_SIZE
    assert user_link_logos.link_logo_public_url(link) == f"/media/user-link-logos/{filename}"


def test_save_link_logo_replaces_previous_file(db_session: Session, logo_dirs):
    _data, logos = logo_dirs
    link = _link(db_session)
    first = user_link_logos.save_link_logo(link, _png_bytes(color=(1, 2, 3)))
    second = user_link_logos.save_link_logo(link, _png_bytes(color=(200, 100, 50)))
    assert first != second
    assert not (logos / first).exists()
    assert (logos / second).is_file()


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not an image at all, definitely",
        b'<svg xmlns="http://www.w3.org/2000/svg"></svg>',
        b"\x89PNG" + b"\x00" * (app_logos.MAX_LOGO_BYTES + 1),
    ],
    ids=["empty", "garbage", "svg", "oversized"],
)
def test_save_link_logo_rejects_invalid(db_session: Session, logo_dirs, raw):
    link = _link(db_session)
    with pytest.raises(user_link_logos.LogoValidationError):
        user_link_logos.save_link_logo(link, raw)
    assert link.logo_path is None


def test_clear_link_logo_removes_file_and_falls_back(db_session: Session, logo_dirs):
    _data, logos = logo_dirs
    link = _link(db_session)
    filename = user_link_logos.save_link_logo(link, _png_bytes())
    db_session.commit()

    user_link_logos.clear_link_logo(link)
    assert link.logo_path is None
    assert not (logos / filename).exists()
    assert user_link_logos.link_logo_public_url(link) is None
    # Clearing twice is harmless.
    user_link_logos.clear_link_logo(link)


def test_link_logo_url_none_when_file_missing(db_session: Session, logo_dirs):
    link = _link(db_session)
    link.logo_path = "link-1-deadbeef.png"
    assert user_link_logos.link_logo_public_url(link) is None
    link.logo_path = "../../etc/passwd"
    assert user_link_logos.link_logo_public_url(link) is None


def test_tile_prefers_link_logo_over_app_logo(db_session: Session, logo_dirs):
    link = _link(db_session)
    app = db_session.query(App).filter_by(id=link.application_id).one()
    tile = serialize_public_link_tile(app, is_linked=True, path=link.path, link_id=link.id, link=link)
    assert tile["logo_url"] is None
    assert tile["has_custom_logo"] is False

    filename = user_link_logos.save_link_logo(link, _png_bytes())
    tile = serialize_public_link_tile(app, is_linked=True, path=link.path, link_id=link.id, link=link)
    assert tile["logo_url"] == f"/media/user-link-logos/{filename}"
    assert tile["has_custom_logo"] is True
    assert tile["link_id"] == link.id


def test_remove_link_deletes_its_logo(db_session: Session, logo_dirs):
    _data, logos = logo_dirs
    link = _link(db_session)
    filename = user_link_logos.save_link_logo(link, _png_bytes())
    db_session.commit()

    assert remove_public_link(
        db_session, keycloak_user_id="kc-user-alice", link_id=link.id, actor="alice"
    )
    assert not (logos / filename).exists()


def test_upload_route_and_owner_only_media(client: TestClient, db_session: Session, logo_dirs):
    link = _link(db_session)

    resp = client.post(
        f"/api/apps/public-links/{link.id}/logo",
        headers=ALICE_HEADERS,
        files={"file": ("logo.png", _png_bytes(), "image/png")},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["ok"] is True
    assert body["logo_url"].startswith("/media/user-link-logos/link-")

    media = client.get(body["logo_url"], headers=ALICE_HEADERS)
    assert media.status_code == 200
    assert media.headers["content-type"] == "image/png"

    assert client.get(body["logo_url"], headers=BOB_HEADERS).status_code == 404


def test_upload_route_rejects_garbage(client: TestClient, db_session: Session, logo_dirs):
    link = _link(db_session)
    resp = client.post(
        f"/api/apps/public-links/{link.id}/logo",
        headers=ALICE_HEADERS,
        files={"file": ("logo.png", b"GIF89a-not-really-a-png-file", "image/png")},
    )
    assert resp.status_code == 400
    assert resp.json()["ok"] is False


def test_logo_routes_refuse_other_users_link(client: TestClient, db_session: Session, logo_dirs):
    link = _link(db_session)
    resp = client.post(
        f"/api/apps/public-links/{link.id}/logo",
        headers=BOB_HEADERS,
        files={"file": ("logo.png", _png_bytes(), "image/png")},
    )
    assert resp.status_code == 404
    assert client.delete(
        f"/api/apps/public-links/{link.id}/logo", headers=BOB_HEADERS
    ).status_code == 404
    assert client.delete(
        f"/api/apps/public-links/{link.id}", headers=BOB_HEADERS
    ).json()["removed"] is False
    db_session.refresh(link)
    assert link.logo_path is None


def test_delete_logo_route(client: TestClient, db_session: Session, logo_dirs):
    _data, logos = logo_dirs
    link = _link(db_session)
    filename = user_link_logos.save_link_logo(link, _png_bytes())
    db_session.commit()

    resp = client.delete(f"/api/apps/public-links/{link.id}/logo", headers=ALICE_HEADERS)
    assert resp.status_code == 200
    assert resp.json() == {"ok": True}
    db_session.refresh(link)
    assert link.logo_path is None
    assert not (logos / filename).exists()


def test_delete_link_route(client: TestClient, db_session: Session, logo_dirs):
    link = _link(db_session)
    resp = client.delete(f"/api/apps/public-links/{link.id}", headers=ALICE_HEADERS)
    assert resp.status_code == 200
    assert resp.json()["removed"] is True
    assert db_session.query(UserPublicAppLink).count() == 0


def test_profile_renders_one_row_per_link_with_thumbnail(
    client: TestClient, db_session: Session, logo_dirs
):
    from app.models import PortalSettings

    row = db_session.query(PortalSettings).filter_by(id=1).first()
    if row is None:
        db_session.add(PortalSettings(id=1, portal_domain="portal.example.org"))
    else:
        row.portal_domain = "portal.example.org"
    db_session.commit()
    root = _link(db_session, path="")
    admin = _link(db_session, path="/admin/")
    filename = user_link_logos.save_link_logo(admin, _png_bytes())
    db_session.commit()

    resp = client.get("/profile", headers=ALICE_HEADERS)
    assert resp.status_code == 200
    html = resp.text
    assert f'data-link-id="{root.id}"' in html
    assert f'data-link-id="{admin.id}"' in html
    assert "www.example.org/admin/" in html
    assert f"/media/user-link-logos/{filename}" in html
    assert "data-public-link-logo-clear" in html
    # The pinned app is still offered for another path.
    assert 'data-linked="0"' in html
