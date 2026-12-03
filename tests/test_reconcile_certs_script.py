"""Run docker/acme/reconcile-certs.sh against a fake acme.sh (per-domain ACME).

Stdlib only; skipped when ``sh`` / ``jq`` are missing (the acme.sh image
ships both, so CI on Linux runs it).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "docker" / "acme" / "reconcile-certs.sh"
ZONE = "0123456789abcdef0123456789abcdef"
ZONE2 = "fedcba9876543210fedcba9876543210"

pytestmark = pytest.mark.skipif(
    not (shutil.which("sh") and shutil.which("jq") and os.name != "nt"),
    reason="needs a POSIX sh and jq (acme.sh image / Linux CI)",
)

FAKE_ACME = """#!/bin/sh
printf '%s|token=%s|zone=%s|account=%s\\n' "$*" "${CF_Token:-}" "${CF_Zone_ID:-}" "${CF_Account_ID:-}" >> "$CALLS"
case " $* " in
  *" --install-cert "*)
    while [ $# -gt 0 ]; do
      case "$1" in
        --key-file) shift; echo key > "$1" ;;
        --fullchain-file) shift; echo cert > "$1" ;;
      esac
      shift
    done ;;
esac
exit 0
"""


def _run(tmp_path: Path, *, global_enabled: str) -> tuple[list[str], str, Path]:
    certs = tmp_path / "certs"
    exports = tmp_path / "exports"
    home = tmp_path / "acmehome"
    for d in (certs, exports / "acme-credentials", home):
        d.mkdir(parents=True, exist_ok=True)
    (certs / "orphan.example.net").mkdir(exist_ok=True)
    (certs / "http.example.net").mkdir(exist_ok=True)
    fake = home / "acme.sh"
    fake.write_text(FAKE_ACME, encoding="utf-8")
    fake.chmod(0o755)
    manifest = {
        "domains": [
            {"fqdn": "portal.example.net", "provider": "dns_cloudflare"},
            {
                "fqdn": "shop.example.org",
                "provider": "dns_cloudflare",
                "managed_domain": "example.org",
                "cf_zone_id": ZONE2,
                "acme_enabled": True,
                "acme_ca": "letsencrypt_test",
                "cf_credentials": "example.org",
                "cf_account_id": "",
            },
            {
                "fqdn": "off.example.info",
                "provider": "dns_cloudflare",
                "cf_zone_id": ZONE2,
                "acme_enabled": False,
            },
            {
                "fqdn": "bad.example.com",
                "provider": "dns_cloudflare",
                "cf_zone_id": ZONE2,
                "cf_credentials": "missing.example.com",
            },
            {"fqdn": "http.example.net", "provider": "http_native", "challenge": "http-01"},
        ]
    }
    (exports / "acme-domains.json").write_text(json.dumps(manifest), encoding="utf-8")
    (exports / "acme-runtime.env").write_text(
        "ACME_DNS_API=dns_cf\nACME_CA=letsencrypt\n"
        f"ACME_ENABLED={global_enabled}\nPORTAL_DOMAIN=portal.example.net\n"
        "ACME_ACCOUNT_EMAIL=acme@portal.example.net\n"
        f"CF_Account_ID=22222222222222222222222222222222\nCF_Zone_ID={ZONE}\n"
        "CF_Token='global-token'\n",
        encoding="utf-8",
    )
    (exports / "acme-credentials" / "example.org.env").write_text(
        "CF_Token='own-token'\n", encoding="utf-8"
    )
    calls = tmp_path / "calls.log"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "CERTS_DIR": str(certs),
        "EXPORTS_DIR": str(exports),
        "ACME_HOME": str(home),
        "CALLS": str(calls),
    }
    proc = subprocess.run(
        ["sh", str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    return lines, proc.stdout, certs


def _issue(lines: list[str], fqdn: str) -> str | None:
    return next((x for x in lines if "--issue" in x and f"-d {fqdn}" in x), None)


def test_per_domain_token_zone_ca_and_switch(tmp_path):
    lines, out, certs = _run(tmp_path, global_enabled="1")
    portal = _issue(lines, "portal.example.net")
    assert portal and "--server letsencrypt " in portal
    assert f"token=global-token|zone={ZONE}|account=2222" in portal
    shop = _issue(lines, "shop.example.org")
    assert shop and "--server letsencrypt_test" in shop
    # Own token, own zone, and no global Cloudflare account leaking in.
    assert shop.endswith(f"token=own-token|zone={ZONE2}|account=")
    assert _issue(lines, "off.example.info") is None
    assert "SKIP off.example.info" in out
    assert _issue(lines, "bad.example.com") is None
    assert "own Cloudflare token missing" in out
    assert any("--register-account" in x and "letsencrypt_test" in x for x in lines)
    assert (certs / "http.example.net").is_dir()
    assert not (certs / "orphan.example.net").exists()
    last = json.loads((certs / "acme-last-run.json").read_text(encoding="utf-8"))
    assert (last["ok"], last["failed"]) == (2, 1)


def test_domain_enabled_while_global_disabled(tmp_path):
    lines, out, _ = _run(tmp_path, global_enabled="0")
    assert _issue(lines, "shop.example.org") is not None
    assert _issue(lines, "portal.example.net") is None
    assert "SKIP portal.example.net" in out


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")
def test_staging_cert_is_reissued_when_domain_moves_to_production(tmp_path):
    dest = tmp_path / "certs" / "portal.example.net"
    dest.mkdir(parents=True)
    # Valid 60 days (> 30d renew window) but issued by the staging CA.
    subprocess.run(
        [
            "openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "60",
            "-keyout", str(dest / "privkey.pem"), "-out", str(dest / "fullchain.pem"),
            "-subj", "/O=(STAGING) Let's Encrypt/CN=(STAGING) Example R1",
        ],
        check=True,
        capture_output=True,
    )
    lines, out, _ = _run(tmp_path, global_enabled="1")
    assert "REISSUE portal.example.net" in out
    issue = _issue(lines, "portal.example.net")
    assert issue and "--server letsencrypt " in issue
