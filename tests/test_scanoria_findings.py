"""Non-regression tests for the Scanoria findings fixed in this batch."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import yaml

from app import healthcheck
from app.web import docker_logs
from app.web.container_logs_settings import ContainerLogsConfig

ROOT = Path(__file__).resolve().parents[1]


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8").replace("\r\n", "\n")


# --- opengrep scanoria-js-inner-html: bastion-notifications.js esc() ---------


def _notifications_esc_source() -> str:
    src = _text("app/static/js/bastion-notifications.js")
    match = re.search(r"  function esc\(s\) \{\n.*?\n  \}\n", src, re.S)
    assert match, "esc() not found in bastion-notifications.js"
    return match.group(0)


def test_notifications_esc_escapes_quotes_statically():
    body = _notifications_esc_source()
    assert "textContent" not in body
    assert "&quot;" in body and "&#39;" in body


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_notifications_esc_blocks_attribute_breakout():
    # DeviceId comes from an unauthenticated ActiveSync request and lands in
    # data-notif-fp="…" of the admin notification panel.
    payload = 'devices:x|a" onmouseover="alert(1)\' <b>&'
    script = (
        _notifications_esc_source()
        + f"process.stdout.write(esc({json.dumps(payload)}));"
    )
    out = subprocess.run(
        ["node", "-e", script], capture_output=True, text=True, check=True, timeout=30
    ).stdout
    assert out == (
        "devices:x|a&quot; onmouseover=&quot;alert(1)&#39; &lt;b&gt;&amp;"
    )


# --- bandit B310: healthcheck urlopen scheme ---------------------------------


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://127.0.0.1/x", "no-scheme"])
def test_healthcheck_probe_rejects_non_http_schemes(url, monkeypatch):
    def _boom(*_a, **_k):
        raise AssertionError("urlopen must not be called")

    monkeypatch.setattr(healthcheck.urllib.request, "urlopen", _boom)
    error = healthcheck.probe(url, 1.0)
    assert error is not None and error.startswith("unsupported URL scheme")


# --- bandit B113: docker logs follow without connect timeout -----------------


def test_docker_logs_follow_timeout_has_connect_bound():
    t = docker_logs.FOLLOW_TIMEOUT
    assert t.connect and t.connect <= 30
    assert t.read is None  # follow stream may stay idle as long as the viewer watches


async def test_docker_logs_follow_uses_bounded_timeout(monkeypatch):
    seen: dict = {}

    class _FakeClient:
        def __init__(self, *_, timeout=None, **__):
            seen["timeout"] = timeout

        async def __aenter__(self):
            raise httpx.ConnectTimeout("proxy unreachable")

        async def __aexit__(self, *_):
            return False

    monkeypatch.setattr(docker_logs.httpx, "AsyncClient", _FakeClient)
    cfg = ContainerLogsConfig(
        enabled=True,
        proxy_url="http://docker-socket-proxy:2375",
        allowed_containers=["bastion-app"],
        tail_lines=10,
    )
    with pytest.raises(docker_logs.HTTPException) as exc:
        async for _ in docker_logs.iter_container_log_follow(cfg, "bastion-app"):
            pass
    assert exc.value.status_code == 502
    assert seen["timeout"] is docker_logs.FOLLOW_TIMEOUT


# --- kics/checkov: compose services without no-new-privileges ----------------


@pytest.mark.parametrize(
    "rel", ["docker-compose.yml", "deploy/docker-compose.yml", "docker-compose.docker-logs.yml"]
)
def test_every_compose_service_sets_no_new_privileges(rel):
    services = yaml.safe_load(_text(rel))["services"]
    for name, svc in services.items():
        if rel == "docker-compose.docker-logs.yml" and name != "docker-socket-proxy":
            continue  # override file: other services inherit from the main compose
        assert "no-new-privileges:true" in (svc.get("security_opt") or []), f"{rel}:{name}"


@pytest.mark.parametrize("rel", ["docker-compose.yml", "deploy/docker-compose.yml"])
def test_oauth2_proxy_drops_all_capabilities(rel):
    svc = yaml.safe_load(_text(rel))["services"]["oauth2-proxy-core"]
    assert svc.get("cap_drop") == ["ALL"]
    assert not svc.get("cap_add")


# --- zizmor artipacked --------------------------------------------------------


def test_gitleaks_checkout_does_not_persist_credentials():
    wf = yaml.safe_load(_text(".github/workflows/gitleaks.yml"))
    checkout = [
        s for s in wf["jobs"]["scan"]["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")
    ]
    assert checkout and all(s["with"]["persist-credentials"] is False for s in checkout)


# --- shellcheck ---------------------------------------------------------------


@pytest.mark.parametrize(
    "rel", ["docker/acme/reconcile-certs.sh", "deploy/docker/acme/reconcile-certs.sh"]
)
def test_reconcile_certs_shellcheck_fixes(rel):
    src = _text(rel)
    # SC2221/SC2222: "(STAGING)" was shadowed by *STAGING*.
    assert '*STAGING*|*Staging*) cert_is_staging=1 ;;' in src
    # SC2086: a directive only covers the very next command.
    assert '# shellcheck disable=SC2086\n  "$ACME_BIN" $ISSUE_ARGS' in src


@pytest.mark.parametrize(
    "rel", ["scripts/oauth2-cookie-secret.sh", "deploy/scripts/oauth2-cookie-secret.sh"]
)
def test_oauth2_cookie_secret_case_has_no_shadowed_pattern(rel):
    src = _text(rel)
    assert '""|REPLACE*|CHANGE*|changeme*|GENERATE*) need_new=1 ;;' in src


def test_deploy_copies_stay_in_sync():
    for a, b in [
        ("docker/acme/reconcile-certs.sh", "deploy/docker/acme/reconcile-certs.sh"),
        ("scripts/oauth2-cookie-secret.sh", "deploy/scripts/oauth2-cookie-secret.sh"),
        ("scripts/apply-infra-docker.sh", "deploy/scripts/apply-infra-docker.sh"),
    ]:
        assert _text(a) == _text(b), f"{a} != {b}"


def test_misc_shellcheck_fixes():
    assert 'read -r -a COMPOSE <<< "${COMPOSE_CMD:-docker compose}"' in _text(
        "scripts/reset-hot-store-password.sh"
    )
    assert 'echo "$(' not in _text("docker/nginx/export-waf-snapshot.sh")
    assert 'echo "$(date' not in _text("scripts/apply-infra-docker.sh")
    assert '&& echo "" || die' not in _text("scripts/repair-sso-portal-venv.sh")
    assert "NGINX_VHOST=" not in _text("scripts/apply-infrastructure.sh")


@pytest.mark.skipif(
    shutil.which("bash") is None or sys.platform == "win32",
    reason="needs a POSIX bash (Git Bash here-strings are mangled under Windows Python)",
)
def test_reset_hot_store_compose_split_behaves_like_before():
    out = subprocess.run(
        [
            "bash",
            "-c",
            'COMPOSE_CMD="docker compose -f x.yml"; '
            'read -r -a COMPOSE <<< "${COMPOSE_CMD:-docker compose}"; '
            'printf "%s|" "${COMPOSE[@]}"',
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    ).stdout
    assert out == "docker|compose|-f|x.yml|"
