"""Parse local Python/npm dependencies and refresh latest versions from registries."""

from __future__ import annotations

import json
import logging
import os
import tomllib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from sqlalchemy.orm import Session

from app import re_safe
from app.models import DependencySnapshot, utcnow
from app.testing_framework.throttle import throttle_retry_after

logger = logging.getLogger(__name__)

LOOKUP_TIMEOUT_SECONDS = 12.0
LOOKUP_MAX_WORKERS = 8
LOOKUP_RETRIES = 1
REFRESH_THROTTLE_SECONDS = 30.0
_PACKAGE_JSON = "package.json"
_USER_AGENT = "BastionPro-Dependencies/1.0 (+https://github.com/vincenttisseront/bastion-app)"

# Declared name (after stripping extras) → importlib.metadata distribution name.
_PYTHON_DIST_ALIASES: dict[str, str] = {
    "pyjwt": "PyJWT",
    "pillow": "Pillow",
    "pyyaml": "PyYAML",
}

_REQ_NAME_RE = re_safe.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
# First version-like token inside a constraint / lock value (bounded segments).
_VERSION_TOKEN_RE = re_safe.compile(
    r"v?(?P<ver>\d{1,6}(?:\.\d{1,6}){0,3}[a-zA-Z0-9._+-]{0,32})",
)


class ManifestMissingError(FileNotFoundError):
    """Raised when pyproject.toml / package.json is not present in the runtime image."""

    def __init__(self, path: Path, *, hint: str | None = None):
        self.path = path
        msg = (
            f"{path.name} introuvable ({path}) — "
            + (hint or "vérifier le Dockerfile (COPY des manifestes vers BASTION_MANIFEST_ROOT)")
        )
        super().__init__(msg)


@dataclass(frozen=True)
class LocalDependency:
    ecosystem: str  # python | npm
    name: str
    declared_version: str  # constraint from manifest
    current_version: str  # installed / locked
    dep_type: str  # runtime | dev
    notes: str | None = None
    is_direct: bool = True  # False = npm lockfile transitive


def resolve_manifest_root() -> Path:
    """
    Locate directory that holds pyproject.toml / package.json.

    Docker runtime installs the app into site-packages, so Path(__file__) is NOT
    the repo root — manifests are copied to /app (BASTION_MANIFEST_ROOT).
    """
    env = (os.environ.get("BASTION_MANIFEST_ROOT") or "").strip()
    if env:
        return Path(env)
    source_root = Path(__file__).resolve().parents[2]
    for candidate in (Path("/app"), Path.cwd(), source_root):
        if (candidate / "pyproject.toml").is_file() or (candidate / _PACKAGE_JSON).is_file():
            return candidate
    return Path("/app")


def pyproject_path(root: Path | None = None) -> Path:
    return (root or resolve_manifest_root()) / "pyproject.toml"


def package_json_path(root: Path | None = None) -> Path:
    return (root or resolve_manifest_root()) / _PACKAGE_JSON


_VERSION_OP_PREFIXES = ("===", "==", ">=", "<=", "~=", "!=", "^", "~", "=", ">")
_VERSION_OP_AFTER_EXTRAS = (">=", "<=", "==", "=", ">", "^", "~")


def _strip_leading_version_op(cleaned: str, prefixes: tuple[str, ...]) -> str:
    for prefix in prefixes:
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :].strip()
    return cleaned


def _strip_pep508_extras(cleaned: str) -> str:
    """Drop ``[extras]`` remnant then any trailing version operator."""
    if not cleaned.startswith("["):
        return cleaned
    bracket = cleaned.find("]")
    if bracket == -1:
        return cleaned
    return _strip_leading_version_op(cleaned[bracket + 1 :].strip(), _VERSION_OP_AFTER_EXTRAS)


def normalize_version_token(value: str | None) -> str | None:
    """
    Extract a comparable version from lock values or range constraints.

    Examples: ``^1.49.0`` → ``1.49.0``, ``>=0.115`` → ``0.115``,
    ``[standard]>=0.49`` → ``0.49``, ``1.2.3+meta`` → ``1.2.3+meta``.
    """
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned or cleaned == "—":
        return None
    cleaned = cleaned.split(",", 1)[0].strip()
    cleaned = cleaned.split("||", 1)[0].strip()
    cleaned = _strip_leading_version_op(cleaned, _VERSION_OP_PREFIXES)
    cleaned = _strip_pep508_extras(cleaned)
    m = _VERSION_TOKEN_RE.search(cleaned)
    return m.group("ver") if m else None


def parse_version(value: str | None) -> Version | None:
    token = normalize_version_token(value)
    if not token:
        return None
    try:
        return Version(token)
    except InvalidVersion:
        return None


def compute_status(current: str | None, latest: str | None) -> str:
    """Compare versions (PEP 440 / SemVer-ish) → up_to_date / outdated_* / unknown."""
    cur = parse_version(current)
    lat = parse_version(latest)
    if cur is None or lat is None:
        return "unknown"
    if lat <= cur:
        return "up_to_date"
    cur_rel = cur.release + (0, 0, 0)
    lat_rel = lat.release + (0, 0, 0)
    if lat_rel[0] > cur_rel[0]:
        return "outdated_major"
    if lat_rel[1] > cur_rel[1]:
        return "outdated_minor"
    return "outdated_patch"


def _requirement_name(spec: str) -> str | None:
    s = spec.strip()
    m = _REQ_NAME_RE.match(s)
    return m.group(1) if m else None


def _declared_constraint(spec: str, name: str) -> str:
    """Return constraint part of a requirement (e.g. '>=0.115' or '[standard]>=0.49')."""
    s = spec.strip()
    prefix = name
    if not s.lower().startswith(prefix.lower()):
        return s
    rest = s[len(prefix) :]
    extras = ""
    if rest.startswith("["):
        close = rest.find("]")
        if close < 0:
            return s
        extras = rest[: close + 1]
        rest = rest[close + 1 :]
    rest = rest.strip()
    if extras and rest:
        return f"{extras}{rest}"
    if extras:
        return extras
    return rest or s


def _resolve_python_installed(declared_name: str) -> str | None:
    """Return installed distribution version, or None if not found."""
    candidates = [declared_name]
    alias = _PYTHON_DIST_ALIASES.get(declared_name.lower())
    if alias and alias not in candidates:
        candidates.append(alias)
    canon = canonicalize_name(declared_name)
    if canon not in {c.lower().replace("_", "-") for c in candidates}:
        candidates.append(canon)
    for candidate in candidates:
        try:
            return importlib_metadata.version(candidate)
        except importlib_metadata.PackageNotFoundError:
            continue
    # importlib may only expose the canonical distribution name.
    try:
        return importlib_metadata.version(canon)
    except importlib_metadata.PackageNotFoundError:
        return None


def _missing_manifest_or_empty(
    path: Path, *, require_manifest: bool, hint: str = "vérifier le Dockerfile"
) -> list[LocalDependency]:
    msg = f"{path.name} introuvable dans le conteneur ({path}) — {hint}"
    logger.error(msg)
    if require_manifest:
        raise ManifestMissingError(path, hint=hint)
    return []


def _python_dep_from_spec(
    spec: str,
    dep_type: str,
    *,
    seen: set[str],
    version_resolver,
) -> LocalDependency | None:
    name = _requirement_name(spec)
    if not name:
        return None
    key = name.lower()
    if key in seen:
        return None
    seen.add(key)
    installed = version_resolver(name)
    return LocalDependency(
        ecosystem="python",
        name=name,
        declared_version=_declared_constraint(str(spec), name),
        current_version=installed if installed else "—",
        dep_type=dep_type,
        notes=None if installed else "not_installed",
    )


def parse_python_dependencies(
    pyproject_file: Path | None = None,
    *,
    version_resolver=_resolve_python_installed,
    require_manifest: bool = True,
) -> list[LocalDependency]:
    path = pyproject_file or pyproject_path()
    if not path.is_file():
        return _missing_manifest_or_empty(path, require_manifest=require_manifest)
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    project = data.get("project") or {}
    runtime_specs = list(project.get("dependencies") or [])
    optional = project.get("optional-dependencies") or {}
    dev_specs = list(optional.get("dev") or [])

    out: list[LocalDependency] = []
    seen: set[str] = set()
    for spec in runtime_specs:
        dep = _python_dep_from_spec(str(spec), "runtime", seen=seen, version_resolver=version_resolver)
        if dep is not None:
            out.append(dep)
    for spec in dev_specs:
        dep = _python_dep_from_spec(str(spec), "dev", seen=seen, version_resolver=version_resolver)
        if dep is not None:
            out.append(dep)
    return out


def _iter_pnpm_package_bodies(text: str):
    """Yield package key bodies under the ``packages:`` section of a pnpm lockfile."""
    in_packages = False
    for line in text.splitlines():
        if line.startswith("packages:"):
            in_packages = True
            continue
        if in_packages and line and not line.startswith(" ") and not line.startswith("\t"):
            break
        if not in_packages or not line.startswith("  "):
            continue
        body = line[2:].strip()
        if not body or body.startswith("#"):
            continue
        if body[0] in "'\"":
            body = body[1:]
        yield body


def _pnpm_name_version(body: str) -> tuple[str, str] | None:
    # /@scope/name@version or /name@version (pnpm packages keys)
    if not body.startswith("/"):
        return None
    at = body.rfind("@")
    if at <= 1:
        return None
    name = body[1:at]
    ver = body[at + 1 :].rstrip(":'\"")
    if name and ver:
        return name, ver
    return None


def _parse_pnpm_lock_versions(path: Path) -> dict[str, str]:
    """Best-effort parse of pnpm-lock.yaml without a YAML dependency for package versions."""
    versions: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return versions
    for body in _iter_pnpm_package_bodies(text):
        parsed = _pnpm_name_version(body)
        if parsed is None:
            continue
        name, ver = parsed
        if name not in versions:
            versions[name] = ver
    return versions


def _npm_lock_package_entry(
    key: str, meta: Any
) -> tuple[str, dict[str, Any]] | None:
    if not key:
        return None
    prefix = "node_modules/"
    if not key.startswith(prefix):
        return None
    rest = key[len(prefix) :]
    # Prefer top-level installs (skip nested node_modules copies)
    if "/node_modules/" in rest:
        return None
    ver = (meta or {}).get("version")
    if not ver:
        return None
    is_dev = bool((meta or {}).get("dev"))
    return rest, {
        "version": str(ver),
        "dep_type": "dev" if is_dev else "runtime",
    }


def _entries_from_package_lock(lock_path: Path) -> dict[str, dict[str, Any]]:
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    entries: dict[str, dict[str, Any]] = {}
    for key, meta in (data.get("packages") or {}).items():
        parsed = _npm_lock_package_entry(key, meta)
        if parsed is None:
            continue
        name, entry = parsed
        entries[name] = entry
    return entries


def _load_npm_lock_entries(repo_root: Path) -> dict[str, dict[str, Any]] | None:
    """
    Return package name → {version, dep_type} for top-level lockfile entries.
    None if no lockfile is present.
    """
    lock_path = repo_root / "package-lock.json"
    pnpm_path = repo_root / "pnpm-lock.yaml"
    if lock_path.is_file():
        return _entries_from_package_lock(lock_path)
    if pnpm_path.is_file():
        versions = _parse_pnpm_lock_versions(pnpm_path)
        return {
            name: {"version": ver, "dep_type": "runtime"}
            for name, ver in versions.items()
        }
    return None


def _npm_direct_specs(data: dict[str, Any]) -> dict[str, tuple[str, str]]:
    direct_specs: dict[str, tuple[str, str]] = {}
    for name, spec in dict(data.get("dependencies") or {}).items():
        direct_specs[str(name)] = (str(spec), "runtime")
    for name, spec in dict(data.get("devDependencies") or {}).items():
        direct_specs[str(name)] = (str(spec), "dev")
    return direct_specs


def _npm_unlocked_directs(
    direct_specs: dict[str, tuple[str, str]],
) -> list[LocalDependency]:
    out: list[LocalDependency] = []
    for name, (declared, dep_type) in sorted(direct_specs.items()):
        out.append(
            LocalDependency(
                ecosystem="npm",
                name=name,
                declared_version=declared,
                current_version=declared,
                dep_type=dep_type,
                notes="unlocked",
                is_direct=True,
            )
        )
    return out


def _npm_locked_dependency(
    name: str,
    direct_specs: dict[str, tuple[str, str]],
    locked: dict[str, dict[str, Any]],
) -> LocalDependency:
    is_direct = name in direct_specs
    if is_direct:
        declared, dep_type = direct_specs[name]
    else:
        declared = ""
        dep_type = locked.get(name, {}).get("dep_type", "runtime")
    if name in locked:
        current = locked[name]["version"]
        notes = None
    else:
        # Declared in package.json but missing from lock (edge case)
        current = declared or "—"
        notes = "unlocked"
    return LocalDependency(
        ecosystem="npm",
        name=name,
        declared_version=declared,
        current_version=current,
        dep_type=dep_type,
        notes=notes,
        is_direct=is_direct,
    )


def parse_npm_dependencies(
    package_json_file: Path | None = None,
    *,
    repo_root: Path | None = None,
    require_manifest: bool = True,
) -> list[LocalDependency]:
    """
    Inventory npm packages from the lockfile (all resolved deps) when present.

    package.json only marks which packages are direct (is_direct) and their
    declared ranges; transitive lockfile packages are included with is_direct=False.
    """
    root = repo_root or resolve_manifest_root()
    pkg_path = package_json_file or (root / _PACKAGE_JSON)
    if not pkg_path.is_file():
        return _missing_manifest_or_empty(pkg_path, require_manifest=require_manifest)
    data = json.loads(pkg_path.read_text(encoding="utf-8"))
    direct_specs = _npm_direct_specs(data)
    locked = _load_npm_lock_entries(root)
    if locked is None:
        return _npm_unlocked_directs(direct_specs)
    all_names = set(locked.keys()) | set(direct_specs.keys())
    return [
        _npm_locked_dependency(name, direct_specs, locked) for name in sorted(all_names)
    ]


def _http_client(client: httpx.Client | None = None) -> tuple[httpx.Client, bool]:
    if client is not None:
        return client, False
    return (
        httpx.Client(
            timeout=LOOKUP_TIMEOUT_SECONDS,
            headers={
                "User-Agent": _USER_AGENT,
                "Accept": "application/json",
            },
            follow_redirects=True,
        ),
        True,
    )


def _should_retry_registry_error(exc: Exception) -> bool:
    if not isinstance(exc, httpx.HTTPStatusError):
        return True
    code = exc.response.status_code
    return code >= 500 or code in (408, 429)


def _fetch_registry_json(http: httpx.Client, url: str) -> dict[str, Any]:
    resp = http.get(url)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("registry payload is not an object")
    return data


def _get_json_with_retry(
    http: httpx.Client,
    url: str,
    *,
    retries: int = LOOKUP_RETRIES,
) -> dict[str, Any]:
    last_exc: Exception | None = None
    attempts = max(1, retries + 1)
    for attempt in range(attempts):
        try:
            return _fetch_registry_json(http, url)
        except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
            last_exc = exc
            if not _should_retry_registry_error(exc) or attempt + 1 >= attempts:
                raise
            logger.debug("registry retry url=%s attempt=%s err=%s", url, attempt + 1, exc)
    if last_exc is None:
        raise RuntimeError("registry retry loop ended without an error")
    raise last_exc


def _highest_stable_version(version_names: list[str]) -> str | None:
    parsed: list[tuple[Version, str]] = []
    for raw in version_names:
        try:
            ver = Version(raw)
        except InvalidVersion:
            continue
        if ver.is_prerelease or ver.is_devrelease:
            continue
        parsed.append((ver, raw))
    if not parsed:
        return None
    parsed.sort(key=lambda item: item[0])
    return parsed[-1][1]


def _highest_stable_pypi_release(releases: dict[str, Any]) -> str | None:
    """Highest non-prerelease release that still has at least one non-yanked file."""
    candidates: list[tuple[Version, str]] = []
    for raw, files in releases.items():
        try:
            ver = Version(str(raw))
        except InvalidVersion:
            continue
        if ver.is_prerelease or ver.is_devrelease:
            continue
        file_list = files if isinstance(files, list) else []
        if file_list and all(
            isinstance(f, dict) and bool(f.get("yanked")) for f in file_list
        ):
            continue
        candidates.append((ver, str(raw)))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[-1][1]


def fetch_pypi_latest(name: str, *, client: httpx.Client | None = None) -> str:
    """
    Resolve the latest PyPI release for ``name``.

    Uses PEP 503 canonical name, follows redirects, prefers ``info.version``
    when not fully yanked, otherwise the highest non-yanked stable release.
    """
    canon = canonicalize_name(name)
    url = f"https://pypi.org/pypi/{quote(canon, safe='')}/json"
    http, own = _http_client(client)
    try:
        data = _get_json_with_retry(http, url)
        info = data.get("info") or {}
        version = info.get("version")
        releases = data.get("releases") or {}
        if not isinstance(releases, dict):
            releases = {}

        if version:
            files = releases.get(str(version)) or []
            fully_yanked = bool(files) and all(
                isinstance(f, dict) and bool(f.get("yanked")) for f in files
            )
            if not fully_yanked:
                return str(version)

        stable = _highest_stable_pypi_release(releases)
        if stable:
            return stable
        if version:
            return str(version)
        raise ValueError("missing info.version")
    finally:
        if own:
            http.close()


def fetch_npm_latest(name: str, *, client: httpx.Client | None = None) -> str:
    """
    Resolve npm ``dist-tags.latest``, with fallback to the highest stable version.

    Full package metadata is used (not only ``/latest``) so the analysis matches
    what package managers see on the public registry.
    """
    encoded = quote(name, safe="@")
    url = f"https://registry.npmjs.org/{encoded}"
    http, own = _http_client(client)
    try:
        data = _get_json_with_retry(http, url)
        tags = data.get("dist-tags") or {}
        latest = tags.get("latest")
        if latest:
            return str(latest)
        versions = data.get("versions") or {}
        stable = _highest_stable_version(list(versions.keys()))
        if stable:
            return stable
        raise ValueError("missing dist-tags.latest")
    finally:
        if own:
            http.close()


def sync_local_to_db(
    db: Session,
    *,
    python_deps: list[LocalDependency] | None = None,
    npm_deps: list[LocalDependency] | None = None,
) -> list[DependencySnapshot]:
    """Upsert local inventory rows; preserve latest_version / last_checked when present."""
    locals_ = list(python_deps if python_deps is not None else parse_python_dependencies())
    locals_ += list(npm_deps if npm_deps is not None else parse_npm_dependencies())

    existing = {
        (row.ecosystem, row.name): row
        for row in db.query(DependencySnapshot).all()
    }
    keep_keys = {(d.ecosystem, d.name) for d in locals_}
    rows: list[DependencySnapshot] = []

    for dep in locals_:
        key = (dep.ecosystem, dep.name)
        row = existing.get(key)
        if row is None:
            row = DependencySnapshot(
                ecosystem=dep.ecosystem,
                name=dep.name,
                declared_version=dep.declared_version,
                current_version=dep.current_version,
                dep_type=dep.dep_type,
                is_direct=dep.is_direct,
                status="unknown",
                notes=dep.notes,
            )
            db.add(row)
        else:
            row.declared_version = dep.declared_version
            row.current_version = dep.current_version
            row.dep_type = dep.dep_type
            row.is_direct = dep.is_direct
            row.notes = dep.notes
            if row.latest_version:
                row.status = compute_status(row.current_version, row.latest_version)
            else:
                row.status = "unknown"
        rows.append(row)

    for key, row in existing.items():
        if key not in keep_keys:
            db.delete(row)

    db.flush()
    return rows


def _lookup_latest_for_row(
    row: DependencySnapshot,
    http: httpx.Client,
) -> tuple[tuple[str, str], str | None, str | None]:
    """Return ((ecosystem, name), latest_or_none, error_or_none)."""
    try:
        if row.ecosystem == "python":
            latest = fetch_pypi_latest(row.name, client=http)
        elif row.ecosystem == "npm":
            latest = fetch_npm_latest(row.name, client=http)
        else:
            raise ValueError(f"unknown ecosystem: {row.ecosystem}")
        return (row.ecosystem, row.name), latest, None
    except Exception as exc:  # noqa: BLE001 — per-package isolation
        return (row.ecosystem, row.name), None, str(exc)[:500]


def refresh_latest_versions(
    db: Session,
    *,
    client: httpx.Client | None = None,
    python_deps: list[LocalDependency] | None = None,
    npm_deps: list[LocalDependency] | None = None,
    skip_throttle: bool = False,
) -> dict[str, Any]:
    """
    Sync local packages then lookup latest versions on PyPI / npm registry.

    Lookups run in parallel (bounded workers). Per-package failures never abort
    the whole refresh. Raises ManifestMissingError when manifests cannot be read
    (unless deps are injected).
    """
    if not skip_throttle:
        wait = throttle_retry_after(
            "dependencies",
            "refresh",
            min_interval_seconds=REFRESH_THROTTLE_SECONDS,
        )
        if wait is not None:
            return {
                "ok": False,
                "throttled": True,
                "retry_after": wait,
                "checked": 0,
                "errors": 0,
                "message": f"Trop de rafraîchissements — réessayez dans {wait:.0f}s",
            }

    rows = sync_local_to_db(db, python_deps=python_deps, npm_deps=npm_deps)
    http, own_client = _http_client(client)
    checked = 0
    errors = 0
    now = utcnow()
    # Same package name can exist in both ecosystems (e.g. python and npm "semver").
    results: dict[tuple[str, str], tuple[str | None, str | None]] = {}

    try:
        workers = min(LOOKUP_MAX_WORKERS, max(1, len(rows)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_lookup_latest_for_row, row, http) for row in rows]
            for fut in as_completed(futures):
                key, latest, err = fut.result()
                results[key] = (latest, err)

        for row in rows:
            latest, err = results.get((row.ecosystem, row.name), (None, "lookup missing"))
            if latest and not err:
                row.latest_version = latest
                row.status = compute_status(row.current_version, latest)
                row.check_error = None
                row.last_checked_at = now
                checked += 1
            else:
                errors += 1
                row.status = "unknown"
                row.check_error = (err or "lookup failed")[:500]
                row.last_checked_at = now
                logger.warning(
                    "dependency lookup failed ecosystem=%s name=%s: %s",
                    row.ecosystem,
                    row.name,
                    err,
                )
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        if own_client:
            http.close()

    return {
        "ok": True,
        "throttled": False,
        "checked": checked,
        "errors": errors,
        "total": len(rows),
        "message": (
            f"{checked} paquet(s) vérifié(s)"
            + (f", {errors} erreur(s)" if errors else "")
        ),
    }


def list_snapshots(
    db: Session,
    *,
    ecosystem: str | None = None,
    outdated_only: bool = False,
) -> list[DependencySnapshot]:
    q = db.query(DependencySnapshot).order_by(
        DependencySnapshot.ecosystem.asc(),
        DependencySnapshot.name.asc(),
    )
    if ecosystem:
        q = q.filter(DependencySnapshot.ecosystem == ecosystem)
    if outdated_only:
        q = q.filter(
            DependencySnapshot.status.in_(
                ("outdated_patch", "outdated_minor", "outdated_major")
            )
        )
    return q.all()


def snapshots_to_export(
    rows: list[DependencySnapshot],
    *,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    ts = generated_at or datetime.now(timezone.utc)
    return {
        "generated_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "packages": [
            {
                "ecosystem": r.ecosystem,
                "name": r.name,
                "type": r.dep_type,
                "is_direct": bool(r.is_direct),
                "declared_version": r.declared_version,
                "current_version": r.current_version,
                "latest_version": r.latest_version,
                "status": r.status,
                "last_checked_at": (
                    r.last_checked_at.strftime("%Y-%m-%dT%H:%M:%SZ")
                    if r.last_checked_at
                    else None
                ),
                "notes": r.notes,
                "check_error": r.check_error,
            }
            for r in rows
        ],
    }


def last_checked_summary(rows: list[DependencySnapshot]) -> datetime | None:
    times = [r.last_checked_at for r in rows if r.last_checked_at]
    return max(times) if times else None


def count_summary(rows: list[DependencySnapshot]) -> dict[str, int]:
    outdated = sum(1 for r in rows if (r.status or "").startswith("outdated_"))
    up_to_date = sum(1 for r in rows if r.status == "up_to_date")
    return {
        "total": len(rows),
        "outdated": outdated,
        "up_to_date": up_to_date,
        "unknown": len(rows) - outdated - up_to_date,
    }
