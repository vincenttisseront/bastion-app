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


# --- scan 2 (2026-12-08) -------------------------------------------------------


_CAP_SETS = {
    "bastion-app-migrate": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID"],
    "postgres": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"],
    "acme-companion": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"],
}


@pytest.mark.parametrize("rel", ["docker-compose.yml", "deploy/docker-compose.yml"])
def test_root_services_drop_all_and_add_back_minimal_caps(rel):
    """kics/checkov: cap_drop ALL; the cap_add sets were validated on real containers."""
    services = yaml.safe_load(_text(rel))["services"]
    for name, caps in _CAP_SETS.items():
        svc = services[name]
        assert svc.get("cap_drop") == ["ALL"], f"{rel}:{name}"
        assert sorted(svc.get("cap_add") or []) == sorted(caps), f"{rel}:{name}"


def test_app_code_has_no_assert_statements():
    """bandit B101: asserts vanish under python -O; invariants must raise explicitly."""
    import ast

    offenders = []
    for path in (ROOT / "app").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        offenders += [f"{path.relative_to(ROOT)}:{n.lineno}" for n in ast.walk(tree) if isinstance(n, ast.Assert)]
    assert offenders == []


def test_generic_driver_sha1_is_flagged_non_security():
    """bandit B324 / sonar S4790: sha1 is only a deterministic id, not a security hash."""
    src = _text("app/bastion/drivers/generic.py")
    assert "hashlib.sha1(digest_input, usedforsecurity=False)" in src
    assert re.search(r"hashlib\.sha1\((?![^)]*usedforsecurity=False)", src) is None


def test_login_username_autocomplete_is_a_valid_literal():
    """sonar Web:S6840: the autocomplete attribute must not be built from a Jinja expression."""
    src = _text("app/templates/auth/login.html")
    assert 'autocomplete="username webauthn"' in src
    assert 'autocomplete="username"' in src
    assert "autocomplete=\"{{" not in src


@pytest.mark.parametrize(
    "rel",
    [
        "docker/acme/reconcile-certs.sh",
        "deploy/docker/acme/reconcile-certs.sh",
        "docker/acme/entrypoint-acme.sh",
        "deploy/docker/acme/entrypoint-acme.sh",
    ],
)
def test_shellcheck_source_directive_sits_on_the_dot_command(rel):
    """SC1090: the directive only covers the next command, so it must precede '.' (not 'set -a')."""
    lines = _text(rel).splitlines()
    dots = [i for i, ln in enumerate(lines) if ln.strip().startswith(". ")]
    assert dots, rel
    for i in dots:
        assert lines[i - 1].strip() in {
            "# shellcheck source=/dev/null",
            "# shellcheck disable=SC1090",
        }, f"{rel}:{i + 1}"
    for i, ln in enumerate(lines):
        if ln.strip() == "set -a":
            assert "shellcheck" not in lines[i - 1], f"{rel}:{i + 1}: directive wasted on set -a"


def test_acme_entrypoint_deploy_copy_in_sync():
    assert _text("docker/acme/entrypoint-acme.sh") == _text("deploy/docker/acme/entrypoint-acme.sh")


@pytest.mark.parametrize("rel", [".gitleaks.toml", ".betterleaks.toml"])
def test_gitleaks_allowlists_rfc1918_header_value_only(rel):
    import tomllib

    cfg = tomllib.loads(_text(rel))
    regexes = [r for al in (cfg.get("allowlists") or [cfg.get("allowlist") or {}]) for r in al.get("regexes", [])]
    assert "rfc1918-bypass" in regexes
    assert not any(re.fullmatch(r, "ghp_" + "a" * 36) for r in regexes)


def test_every_js_inner_html_sink_is_reviewed():
    """opengrep scanoria-js-inner-html: each sink carries a reviewed nosemgrep annotation."""
    sink = re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)(.*)$")
    literal = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")
    missing = []
    for path in (ROOT / "app/static/js").glob("*.js"):
        lines = path.read_text(encoding="utf-8").splitlines()
        for no, line in enumerate(lines, 1):
            m = sink.search(line)
            if not m or "nosemgrep: scanoria-js-inner-html" in line:
                continue
            # A right-hand side made only of string literals is not a sink.
            rhs, j = m.group(1), no
            while ";" not in literal.sub("", rhs) and j < len(lines):
                rhs += lines[j]
                j += 1
            rhs = literal.sub("", rhs).split(";")[0]
            if re.sub(r"[\s+]", "", rhs):
                missing.append(f"{path.name}:{no}")
    assert missing == []


def test_fix_audit_logs_schema_backfills_without_dynamic_sql():
    """scanoria-python-sql-format: UPDATE statements use the literal table name."""
    import sqlite3

    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import fix_audit_logs_schema as fix
    finally:
        sys.path.pop(0)

    src = _text("scripts/fix_audit_logs_schema.py")
    assert "UPDATE {TABLE}" not in src

    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE audit_logs (actor TEXT, actor_username TEXT, actor_email TEXT, ip_address TEXT, client_ip TEXT)"
    )
    conn.executemany(
        "INSERT INTO audit_logs VALUES (?,?,?,?,?)",
        [(None, "alice", None, "", "10.0.0.1"), ("", None, "bob@x", "1.2.3.4", "10.0.0.2")],
    )
    assert fix._backfill_actor_from_legacy(conn) == 2
    assert fix._backfill_ip_from_legacy(conn) == 1
    rows = conn.execute("SELECT actor, ip_address FROM audit_logs ORDER BY rowid").fetchall()
    assert rows == [("alice", "10.0.0.1"), ("bob@x", "1.2.3.4")]
