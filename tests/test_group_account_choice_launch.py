"""Launch with a group shared account picked by the user (several companies).

A user member of two companies (RBAC groups) that each hold a shared account
for the same app picks the account in the portal; the choice rides on
``/api/internal/impersonate/{slug}?account=<id>`` and is only honoured when the
id is one of the user's own usable accounts.
"""

from __future__ import annotations

import json
from html import unescape
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.admin.throttling import reset_test_rate_limits
from app.bastion.drivers.crushftp import CrushFTPSession
from app.models import App, RBACGroup
from app.rbac.grants_service import AccessGrantCreate, create_grant
from app.sso_settings import Settings
from app.vault.group_app_credential_service import set_group_credential

KC_USER = "3f2a9c1e-8b7d-4e6f-9a0b-1c2d3e4f5a6b"
GROUP_A = "ACME-NORD"
GROUP_B = "ACME-SUD"
GROUP_OTHER = "OTHER-CO"
SECRET_A = "NordSecret-MustNotAppear"
SECRET_B = "SudSecret-MustNotAppear"
SECRET_OTHER = "OtherSecret-MustNotAppear"

BOTH_HEADERS = {
    "X-Email": "user@example.com",
    "X-User-Id": KC_USER,
    "X-Groups": f"{GROUP_A},{GROUP_B}",
}
ONE_HEADERS = {
    "X-Email": "user@example.com",
    "X-User-Id": KC_USER,
    "X-Groups": GROUP_A,
}
LAUNCH = "/api/internal/impersonate/transfer"


@pytest.fixture(autouse=True)
def _reset_throttle():
    reset_test_rate_limits()
    yield
    reset_test_rate_limits()


def _settings() -> Settings:
    return Settings(
        vault_portal_internal_token="test-secret",
        portal_secret_encryption_key="test-encryption-key-for-pytest-only",
        database_url="sqlite://",
    )


def _seed(db: Session) -> dict[str, int]:
    app = App(
        slug="transfer",
        label="Transfer",
        upstream_url="https://crush.example/",
        robotic_driver="crushftp",
        access_mode="legacy_path_proxy",
        enabled=True,
        credential_mode="shared",
    )
    db.add(app)
    db.commit()
    db.refresh(app)
    ids: dict[str, int] = {}
    for name, username, secret in (
        (GROUP_A, "acme-nord", SECRET_A),
        (GROUP_B, "acme-sud", SECRET_B),
        (GROUP_OTHER, "other-co", SECRET_OTHER),
    ):
        group = RBACGroup(name=name, keycloak_group_id=f"kc-{name}", path=f"/{name}")
        db.add(group)
        db.commit()
        db.refresh(group)
        create_grant(
            db,
            AccessGrantCreate(
                subject_type="group",
                rbac_group_id=group.id,
                resource_type="application",
                application_id=app.id,
                access_level="launch",
            ),
            granted_by="test",
        )
        db.commit()
        cred = set_group_credential(
            db,
            rbac_group_id=group.id,
            app_slug="transfer",
            robotic_username=username,
            plain_password=secret,
            settings=_settings(),
            priority=100,
        )
        ids[name] = cred.id
    return ids


def _crush_login_mock():
    fake_session = CrushFTPSession(
        cookies={"CrushAuth": "COOKIEVALUEABCD", "currentAuth": "ABCD"},
        base_url="https://crush.example/",
    )
    login = AsyncMock(return_value=fake_session)
    return login


def _launch(client: TestClient, url: str, headers: dict, username: str):
    login = _crush_login_mock()
    with (
        patch("app.robotic.impersonate_service.CrushFTPDriver.login", new=login),
        patch(
            "app.robotic.impersonate_service.CrushFTPDriver.get_username",
            new=AsyncMock(return_value=username),
        ),
    ):
        resp = client.get(url, headers=headers, follow_redirects=False)
    return resp, login


def _login_username(login: AsyncMock) -> str:
    assert login.await_count == 1
    args, kwargs = login.await_args
    values = list(args) + list(kwargs.values())
    names = [v for v in values if v in ("acme-nord", "acme-sud", "other-co")]
    assert names, values
    return names[0]


def test_launch_without_pick_asks_in_portal(client: TestClient, db_session: Session):
    _seed(db_session)
    resp, login = _launch(client, LAUNCH, BOTH_HEADERS, "acme-nord")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/apps?account_prompt=transfer"
    assert login.await_count == 0


def test_launch_without_pick_json_lists_choices(client: TestClient, db_session: Session):
    ids = _seed(db_session)
    resp, login = _launch(
        client, LAUNCH, {**BOTH_HEADERS, "Accept": "application/json"}, "acme-nord"
    )
    assert resp.status_code == 409
    body = resp.json()
    assert body["error"] == "account_choice_required"
    assert {c["id"] for c in body["choices"]} == {ids[GROUP_A], ids[GROUP_B]}
    assert {c["group"] for c in body["choices"]} == {GROUP_A, GROUP_B}
    for secret in (SECRET_A, SECRET_B, SECRET_OTHER):
        assert secret not in resp.text
    assert login.await_count == 0


def test_launch_with_pick_uses_that_account(client: TestClient, db_session: Session):
    ids = _seed(db_session)
    resp, login = _launch(
        client, f"{LAUNCH}?account={ids[GROUP_B]}", BOTH_HEADERS, "acme-sud"
    )
    assert resp.status_code == 302, resp.text
    assert resp.headers["location"] == "/proxy/transfer/"
    assert _login_username(login) == "acme-sud"


def test_launch_with_foreign_account_id_reprompts(client: TestClient, db_session: Session):
    ids = _seed(db_session)
    # OTHER-CO's account: the user is not a member, so it must never be used.
    resp, login = _launch(
        client, f"{LAUNCH}?account={ids[GROUP_OTHER]}", BOTH_HEADERS, "other-co"
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/apps?account_prompt=transfer"
    assert login.await_count == 0


@pytest.mark.parametrize("raw", ["abc", "-1", "", "999999"])
def test_launch_with_invalid_account_reprompts(
    client: TestClient, db_session: Session, raw: str
):
    _seed(db_session)
    resp, login = _launch(client, f"{LAUNCH}?account={raw}", BOTH_HEADERS, "x")
    assert resp.status_code == 303
    assert login.await_count == 0


def test_single_company_launches_without_choice(client: TestClient, db_session: Session):
    ids = _seed(db_session)
    # A stale ?account= from another company is ignored when there is no choice.
    resp, login = _launch(
        client, f"{LAUNCH}?account={ids[GROUP_B]}", ONE_HEADERS, "acme-nord"
    )
    assert resp.status_code == 302, resp.text
    assert _login_username(login) == "acme-nord"


def _tile_choices(html: str) -> list[dict]:
    marker = "data-account-choices='"
    start = html.index(marker) + len(marker)
    end = html.index("'", start)
    return json.loads(unescape(html[start:end]))


def test_portal_tile_carries_account_choices(client: TestClient, db_session: Session):
    ids = _seed(db_session)
    resp = client.get("/apps", headers=BOTH_HEADERS)
    assert resp.status_code == 200
    choices = _tile_choices(resp.text)
    assert [c["id"] for c in choices] == [ids[GROUP_A], ids[GROUP_B]]
    assert {c["username"] for c in choices} == {"acme-nord", "acme-sud"}
    for secret in (SECRET_A, SECRET_B, SECRET_OTHER):
        assert secret not in resp.text


def test_portal_tile_without_choice_for_single_company(
    client: TestClient, db_session: Session
):
    _seed(db_session)
    resp = client.get("/apps", headers=ONE_HEADERS)
    assert resp.status_code == 200
    assert "data-account-choices='" not in resp.text
