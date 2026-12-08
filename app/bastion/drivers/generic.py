"""Generic robotic vault driver — HTML form login, HTTP Basic Auth, and X-WSSE."""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

import httpx

from app import re_safe
from app.access_modes import normalize_access_mode
from app.bastion.bastion_fields import parse_login_extra_fields
from app.bastion.drivers.base import DriverLoginError, DriverLoginResult
from app.bastion.upstream_tls import resolve_upstream_tls_verify
from app.models import App
from app.vault.user_app_credential_service import ResolvedCredential

logger = logging.getLogger(__name__)

_TIMEOUT = 10.0

# JSON body keys that become session cookies (grommunio-admin API, etc.)
_JSON_COOKIE_KEYS: tuple[str, ...] = (
    "grommunioAuthJwt",
    "csrf",
)

# QNAP QTS authLogin.cgi XML (authPassed / authSid) — string parse, no CDATA-optional regex.
_HIDDEN_INPUT_TYPE_RE = re_safe.compile(
    r"""\btype\s*=\s*["']hidden["']""",
    re_safe.IGNORECASE,
)
_ATTR_RE = re_safe.compile(
    r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)=("([^"]*)"|'([^']*)'|([^\s>]+))""",
)

# Headers mirrored from the browser so apps like grommunio-web store a matching
# BrowserFingerprint (User-Agent + Accept-Language) in the PHP session.
_BROWSER_HEADER_NAMES: tuple[str, ...] = (
    "user-agent",
    "accept-language",
)


class DriverAuthRejectedError(DriverLoginError):
    """Upstream rejected credentials (401/403 or explicit login failure)."""


class DriverUpstreamError(DriverLoginError):
    """Misconfigured request or upstream technical failure (404/405/5xx)."""


def _username(credential: ResolvedCredential | object) -> str:
    return str(getattr(credential, "robotic_username", "") or "")


def _extract_response_cookies(response: httpx.Response) -> dict[str, str]:
    """Collect all Set-Cookie values from the response."""
    out: dict[str, str] = {}
    for name, value in response.cookies.items():
        if value:
            out[name] = value
    if out:
        return out
    for header_value in response.headers.get_list("set-cookie"):
        part = header_value.split(";", 1)[0].strip()
        if "=" in part:
            key, val = part.split("=", 1)
            out[key.strip()] = val.strip()
    return out


def _cookies_from_client(client: httpx.AsyncClient) -> dict[str, str]:
    """All cookies accumulated in the client jar (GET + POST)."""
    return {name: value for name, value in client.cookies.items() if value}


def _cookies_from_json_body(response: httpx.Response) -> dict[str, str]:
    """Synthesize cookies from JSON login APIs (e.g. grommunio-admin JWT)."""
    content_type = (response.headers.get("content-type") or "").lower()
    if "json" not in content_type:
        return {}
    try:
        payload = response.json()
    except ValueError:
        return {}
    if not isinstance(payload, dict):
        return {}
    out: dict[str, str] = {}
    for key in _JSON_COOKIE_KEYS:
        value = payload.get(key)
        if value is not None and str(value).strip():
            out[key] = str(value)
    return out


def extract_hidden_form_fields(html: str) -> dict[str, str]:
    """Extract ``<input type="hidden" name=… value=…>`` pairs (CSRF tokens, etc.)."""
    out: dict[str, str] = {}
    text = html or ""
    lower = text.lower()
    pos = 0
    while True:
        start = lower.find("<input", pos)
        if start < 0:
            break
        end = text.find(">", start)
        if end < 0:
            break
        tag = text[start : end + 1]
        pos = end + 1
        if not _HIDDEN_INPUT_TYPE_RE.search(tag):
            continue
        attrs: dict[str, str] = {}
        for match in _ATTR_RE.finditer(tag):
            key = match.group(1).lower()
            attrs[key] = match.group(3) or match.group(4) or match.group(5) or ""
        name = attrs.get("name")
        if name:
            out[name] = attrs.get("value", "")
    return out


def _path_is_spa_login(login_url: str) -> bool:
    path = (urlparse(login_url).path or "").rstrip("/") or "/"
    return path == "/login" or path.endswith("/login")


def _is_qnap_auth_login_url(login_url: str) -> bool:
    """True when login targets QTS ``/cgi-bin/authLogin.cgi``."""
    path = (urlparse(login_url).path or "").lower()
    return "authlogin.cgi" in path


def _qnap_encode_pwd(password: str) -> str:
    """QNAP ``pwd`` field: Base64(UTF-8 password) — not plaintext."""
    return base64.b64encode(password.encode("utf-8")).decode("ascii")


def _qnap_xml_tag_inner(body: str, tag: str) -> str | None:
    """Inner text of first ``<tag>…`` (optional CDATA), case-insensitive."""
    if not body or not tag:
        return None
    lo = body.lower()
    open_t = f"<{tag.lower()}>"
    start = lo.find(open_t)
    if start < 0:
        return None
    start += len(open_t)
    # Stop at closing tag or next open angle if truncated.
    close_t = f"</{tag.lower()}>"
    end = lo.find(close_t, start)
    if end < 0:
        end = lo.find("<", start)
        if end < 0:
            end = len(body)
    raw = body[start:end].strip()
    if len(raw) >= 12 and raw[:9].upper() == "<![CDATA[" and raw.endswith("]]>"):
        raw = raw[9:-3].strip()
    elif raw.upper().startswith("<![CDATA["):
        raw = raw[9:]
        if raw.endswith("]]>"):
            raw = raw[:-3]
        raw = raw.strip()
    return raw or None


def _qnap_parse_login_xml(body: str) -> tuple[bool | None, str | None]:
    """
    Parse QTS authLogin.cgi XML.

    Returns ``(auth_passed_or_None_if_unknown, auth_sid_or_None)``.
    """
    if not body:
        return None, None
    passed_raw = _qnap_xml_tag_inner(body, "authPassed")
    passed: bool | None = None
    if passed_raw in ("0", "1"):
        passed = passed_raw == "1"
    sid_raw = _qnap_xml_tag_inner(body, "authSid")
    sid = (sid_raw or "").strip() or None
    # SID tokens never include whitespace / brackets.
    if sid is not None:
        sid = "".join(ch for ch in sid if ch not in " \t\r\n]<>") or None
    return passed, sid


def _cookies_from_qnap_auth(response: httpx.Response) -> dict[str, str]:
    """Synthesize ``NAS_SID`` from XML when QTS omits Set-Cookie on authLogin."""
    passed, sid = _qnap_parse_login_xml(response.text or "")
    if not passed or not sid:
        return {}
    return {"NAS_SID": sid}


def _grommunio_admin_api_url(login_url: str) -> str:
    """Map SPA /login → POST /api/v1/login (grommunio-admin)."""
    parsed = urlparse(login_url)
    return urlunparse(parsed._replace(path="/api/v1/login", query="", fragment=""))


def _login_page_url(login_url: str) -> str:
    """URL to GET for session/CSRF bootstrap (strip query like ``?logon``)."""
    parsed = urlparse(login_url)
    return urlunparse(parsed._replace(query="", fragment=""))


def _safe_url_for_log(url: str) -> str:
    """Strip query string that might contain secrets."""
    parsed = urlparse(url)
    return urlunparse(parsed._replace(query="", fragment=""))


def browser_fingerprint_headers(client_headers: dict[str, str] | None) -> dict[str, str]:
    """Forward browser User-Agent / Accept-Language to robotic upstream login."""
    return _browser_headers(client_headers)


def _browser_headers(client_headers: dict[str, str] | None) -> dict[str, str]:
    if not client_headers:
        return {}
    out: dict[str, str] = {}
    for key, value in client_headers.items():
        if key.lower() in _BROWSER_HEADER_NAMES and value:
            # Preserve canonical header names for httpx
            if key.lower() == "user-agent":
                out["User-Agent"] = value
            elif key.lower() == "accept-language":
                out["Accept-Language"] = value
    return out


def public_host_binding_headers(app: App, login_url: str) -> dict[str, str]:
    """
    When robotic login hits an internal upstream (IP/LAN) but the browser will
    use ``public_fqdn``, force Host/Origin/Referer to the public hostname so
    the upstream session matches the hop-injected cookies (grommunio-web, etc.).
    """
    mode = normalize_access_mode(getattr(app, "access_mode", None))
    fqdn = (getattr(app, "public_fqdn", None) or "").strip()
    if mode != "subdomain_proxy" or not fqdn:
        return {}
    login_host = (urlparse(login_url).hostname or "").lower()
    if not login_host or login_host == fqdn.lower():
        return {}
    public_origin = f"https://{fqdn}"
    return {
        "Host": fqdn,
        "Origin": public_origin,
        "Referer": f"{public_origin}/",
    }


def _looks_like_login_html(body: str) -> bool:
    sample = body[:12000] if body else ""
    if 'name="password"' not in sample and "name='password'" not in sample:
        return False
    return (
        "?logon" in sample
        or 'name="username"' in sample
        or "name='username'" in sample
        or 'id="username"' in sample
    )


def _grommunio_hresult_failed(response: httpx.Response) -> bool:
    hresult = (response.headers.get("x-grommunio-hresult") or "").strip()
    if not hresult:
        return False
    return hresult.upper() not in ("NOERROR", "0", "S_OK")


def _is_auth_failure(response: httpx.Response) -> bool:
    if response.status_code in (401, 403):
        return True
    if _grommunio_hresult_failed(response):
        return True
    if response.status_code == 200 and _looks_like_login_html(response.text or ""):
        return True
    return False


def _is_auth_success(response: httpx.Response) -> bool:
    if response.status_code in (301, 302, 303, 307, 308):
        return not _grommunio_hresult_failed(response)
    if response.status_code == 200 and not _is_auth_failure(response):
        return True
    return False


async def generic_form_login(
    credential: ResolvedCredential | object,
    app: App,
    password: str,
    *,
    client_headers: dict[str, str] | None = None,
    login_url_override: str | None = None,
) -> DriverLoginResult:
    """
    POST/GET login form with vault credentials; return session cookies.

    For HTML form apps (e.g. grommunio-web):
      1. GET the login page (same httpx session) to obtain session/CSRF cookies
         and any hidden form fields.
      2. POST credentials + hidden fields with the browser's User-Agent /
         Accept-Language so PHP BrowserFingerprint matches the real user.
      3. Treat 303/redirect or non-login HTML as success; X-grommunio-Hresult
         or a redisplayed login form as auth rejection (never treat bare
         Set-Cookie on a failed login page as success).

    ``login_url_override`` forces the absolute login URL (e.g. upstream IP to
    bypass public SSO) without mutating the App row. When that host differs from
    ``public_fqdn``, Host/Origin/Referer are rewritten to the public FQDN so the
    session is valid for the browser after the cookie hop.

    Never logs or returns the plaintext password.
    """
    login_url = (login_url_override or app.login_form_url or "").strip()
    if not login_url:
        raise DriverUpstreamError("Login form URL is not configured")

    username_field = (app.login_username_field or "username").strip() or "username"
    password_field = (app.login_password_field or "password").strip() or "password"
    method = (app.login_http_method or "POST").strip().upper()
    if method not in ("POST", "GET"):
        raise DriverUpstreamError("Invalid login HTTP method")

    extra: dict[str, str] = {}
    try:
        extra.update(parse_login_extra_fields(app.login_extra_fields))
    except ValueError as exc:
        raise DriverUpstreamError("Invalid login extra fields JSON") from exc

    headers = _browser_headers(client_headers)
    host_headers = public_host_binding_headers(app, login_url)
    if host_headers:
        headers = {**headers, **host_headers}
        logger.info(
            "generic_form Host binding for public FQDN host=%s login=%s",
            host_headers.get("Host"),
            _safe_url_for_log(login_url),
        )
    log_url = _safe_url_for_log(login_url)
    tls_verify = resolve_upstream_tls_verify(app)
    qnap_login = _is_qnap_auth_login_url(login_url)
    if qnap_login:
        # Desktop web session defaults when Admin left extras empty.
        extra.setdefault("remme", "1")
        if "service" not in extra and "serviceKey" not in extra:
            extra.setdefault("service", "1")
        logger.info("generic_form: QNAP authLogin.cgi mode url=%s", log_url)

    def _payload(uf: str, pf: str, hidden: dict[str, str] | None = None) -> dict[str, str]:
        body = dict(extra)
        if hidden:
            body.update(hidden)
        body[uf] = _username(credential)
        raw_password = password
        # QNAP authLogin.cgi: field ``pwd`` expects Base64; ``plain_pwd`` is plaintext.
        if qnap_login and pf.lower() == "pwd":
            raw_password = _qnap_encode_pwd(password)
        body[pf] = raw_password
        return body

    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT,
            follow_redirects=False,
            verify=tls_verify,
            headers=headers or None,
        ) as client:
            hidden_fields: dict[str, str] = {}
            # Skip HTML bootstrap for SPA /login and for QNAP CGI (XML API).
            if method == "POST" and not _path_is_spa_login(login_url) and not qnap_login:
                page_url = _login_page_url(login_url)
                logger.info("generic_form bootstrap GET %s", _safe_url_for_log(page_url))
                bootstrap = await client.get(page_url)
                if bootstrap.status_code >= 500:
                    raise DriverUpstreamError(
                        f"Upstream login page returned HTTP {bootstrap.status_code}"
                    )
                if 200 <= bootstrap.status_code < 400:
                    hidden_fields = extract_hidden_form_fields(bootstrap.text or "")
                    if hidden_fields:
                        logger.info(
                            "generic_form: extracted hidden fields %s",
                            sorted(hidden_fields.keys()),
                        )

            if method == "GET":
                response = await client.get(
                    login_url, params=_payload(username_field, password_field, hidden_fields)
                )
            else:
                post_headers = dict(headers)
                if not host_headers:
                    post_headers["Referer"] = _login_page_url(login_url)
                    post_headers["Origin"] = (
                        f"{urlparse(login_url).scheme}://{urlparse(login_url).netloc}"
                    )
                response = await client.post(
                    login_url,
                    data=_payload(username_field, password_field, hidden_fields),
                    headers=post_headers,
                )
                # grommunio-admin SPA: GET /login is HTML, POST → 405; real API is /api/v1/login
                if response.status_code == 405 and _path_is_spa_login(login_url):
                    api_url = _grommunio_admin_api_url(login_url)
                    logger.info(
                        "generic_form: SPA POST 405 on %s — retrying %s (user/pass)",
                        log_url,
                        _safe_url_for_log(api_url),
                    )
                    login_url = api_url
                    log_url = _safe_url_for_log(login_url)
                    username_field, password_field = "user", "pass"
                    response = await client.post(
                        login_url,
                        data=_payload(username_field, password_field),
                    )

            status = response.status_code
            logger.info("generic_form login url=%s status=%s", log_url, status)

            if status in (404, 405) or status >= 500:
                allow = response.headers.get("allow", "")
                logger.warning(
                    "generic_form upstream technical error url=%s status=%s allow=%s",
                    log_url,
                    status,
                    allow or "-",
                )
                raise DriverUpstreamError(f"Upstream returned HTTP {status}")

            if qnap_login:
                passed, sid = _qnap_parse_login_xml(response.text or "")
                if passed is False or (passed is True and not sid):
                    logger.info(
                        "generic_form QNAP auth rejected url=%s passed=%s sid=%s",
                        log_url,
                        passed,
                        "yes" if sid else "no",
                    )
                    raise DriverAuthRejectedError("Upstream rejected credentials")
                if passed and sid:
                    cookies = _cookies_from_client(client)
                    if not cookies:
                        cookies = _extract_response_cookies(response)
                    cookies = {**cookies, **_cookies_from_qnap_auth(response)}
                    if not cookies.get("NAS_SID"):
                        cookies["NAS_SID"] = sid
                    return DriverLoginResult(cookies=cookies)

            if _is_auth_failure(response):
                hresult = response.headers.get("x-grommunio-hresult", "")
                logger.info(
                    "generic_form auth rejected url=%s status=%s hresult=%s",
                    log_url,
                    status,
                    hresult or "-",
                )
                raise DriverAuthRejectedError("Upstream rejected credentials")

            if not _is_auth_success(response):
                raise DriverUpstreamError(f"Upstream returned unexpected HTTP {status}")

            cookies = _cookies_from_client(client)
            if not cookies:
                cookies = _extract_response_cookies(response)
            if not cookies:
                cookies = _cookies_from_json_body(response)
            if not cookies and qnap_login:
                cookies = _cookies_from_qnap_auth(response)

            if not cookies:
                raise DriverAuthRejectedError("Upstream returned no session cookies")

            return DriverLoginResult(cookies=cookies)
    except httpx.TimeoutException as exc:
        logger.warning("generic_form login timeout url=%s", log_url)
        raise DriverUpstreamError("Generic form login timed out") from exc
    except httpx.RequestError as exc:
        logger.warning(
            "generic_form login network error url=%s err=%s",
            log_url,
            exc,
        )
        raise DriverUpstreamError("Generic form login network error") from exc
    finally:
        password = ""  # noqa: F841


def generic_basic_auth_header(credential: ResolvedCredential | object, password: str) -> str:
    """
    Build Authorization header value for HTTP Basic Auth.

    Never log the return value.
    """
    token = base64.b64encode(
        f"{_username(credential)}:{password}".encode("utf-8")
    ).decode("ascii")
    return f"Basic {token}"


def generic_wsse_header(
    username: str,
    password: str,
    *,
    nonce: bytes | None = None,
    created: str | None = None,
) -> str:
    """
    Build a fresh X-WSSE UsernameToken header value (without the ``X-WSSE:`` prefix).

    MUST be called anew for every outgoing request — never cache/memoize the result.
    A reused nonce/Created would look like a replay attack to the target app.

    SHA-1 is mandated by the WSSE UsernameToken profile itself (legacy protocol
    constraint, not an application security choice). Do not "upgrade" the digest
    algorithm without confirming the target API supports an alternate profile.

    Never log ``password`` or the raw digest input.
    """
    nonce_bytes = nonce if nonce is not None else secrets.token_bytes(16)
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")
    created_ts = created or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Digest input: raw nonce bytes + created (UTF-8) + password (UTF-8) — NOT nonce_b64.
    digest_input = nonce_bytes + created_ts.encode("utf-8") + password.encode("utf-8")
    # WS-Security UsernameToken PasswordDigest = Base64(SHA-1(nonce+created+password)).
    # Protocol-mandated SHA-1 — not a password-storage hash; do not "upgrade" to SHA-2/Argon2.
    digest = base64.b64encode(
        hashlib.sha1(digest_input, usedforsecurity=False).digest()  # NOSONAR python:S4790
    ).decode("ascii")
    return (
        f'UsernameToken Username="{username}", PasswordDigest="{digest}", '
        f'Nonce="{nonce_b64}", Created="{created_ts}"'
    )


async def generic_basic_auth_probe(
    app: App,
    auth_header: str,
) -> bool:
    """HEAD/GET upstream with Basic Auth; success = not 401/403."""
    url = (app.upstream_url or "").strip()
    if not url:
        return False
    headers = {"Authorization": auth_header}
    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT,
            follow_redirects=False,
            verify=resolve_upstream_tls_verify(app),
        ) as client:
            response = await client.head(url, headers=headers)
            if response.status_code == 405:
                response = await client.get(url, headers=headers)
    except httpx.RequestError:
        return False
    return response.status_code not in (401, 403)


# ---------------------------------------------------------------------------
# Account provisioning — explicit no-op (spec §5.1)
# ---------------------------------------------------------------------------

from app.bastion.drivers.base_provisioning import (
    PROVISIONING_NOT_APPLICABLE,
    ProvisioningResult,
)

_NOT_APPLICABLE_DETAIL = (
    "Cette application utilise le SSO complet, aucun compte local à provisionner."
)


class GenericNoOpProvisioningDriver:
    """Explicit no-op for full-SSO apps — never leaves an ambiguous empty status."""

    driver_name = "generic"

    async def create_account(
        self, *, db, settings, app, account, credential, group_names=None
    ) -> ProvisioningResult:
        _ = (db, settings, app, account, credential, group_names)
        return ProvisioningResult(
            status=PROVISIONING_NOT_APPLICABLE,
            detail=_NOT_APPLICABLE_DETAIL,
        )

    async def disable_account(self, *, db, settings, app, account) -> ProvisioningResult:
        _ = (db, settings, app, account)
        return ProvisioningResult(
            status=PROVISIONING_NOT_APPLICABLE,
            detail=_NOT_APPLICABLE_DETAIL,
        )

    async def delete_account(self, *, db, settings, app, account) -> ProvisioningResult:
        _ = (db, settings, app, account)
        return ProvisioningResult(
            status=PROVISIONING_NOT_APPLICABLE,
            detail=_NOT_APPLICABLE_DETAIL,
        )


async def generic_wsse_probe(
    app: App,
    username: str,
    password: str,
) -> bool:
    """HEAD/GET upstream with a fresh X-WSSE header; success = not 401/403."""
    url = (app.upstream_url or "").strip()
    if not url:
        return False
    wsse = generic_wsse_header(username, password)
    headers = {
        "X-WSSE": wsse,
        "Authorization": 'WSSE profile="UsernameToken"',
    }
    try:
        async with httpx.AsyncClient(
            timeout=_TIMEOUT,
            follow_redirects=False,
            verify=resolve_upstream_tls_verify(app),
        ) as client:
            response = await client.head(url, headers=headers)
            if response.status_code == 405:
                response = await client.get(url, headers=headers)
    except httpx.RequestError:
        return False
    return response.status_code not in (401, 403)
