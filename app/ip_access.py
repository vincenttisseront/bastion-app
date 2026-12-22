"""Per-application source-IP allowlist: global IP groups + app-local entries.

An application with no group and no local entry is not filtered. As soon as one
of the two is set, only the union of their networks may reach the app vhost.
Enforcement is nginx-side (generated subdomain_proxy / public_proxy vhosts), so
it also covers the locations that never call bastion-app.
"""

from __future__ import annotations

import hashlib
from typing import Any

from sqlalchemy.orm import Session

from app.access_modes import normalize_access_mode
from app.audit import log_action
from app.ip_cidrs import canonical_ip_or_network, waf_acl_entry_problem
from app.models import App, IpGroup

# Only these modes get a generated nginx vhost — elsewhere there is nothing to filter.
IP_FILTER_ACCESS_MODES: tuple[str, ...] = ("subdomain_proxy", "public_proxy")

MAX_ENTRIES = 500
_MAX_COMMENT = 80
NAME_MAX = 64
DESCRIPTION_MAX = 200


class IpGroupError(ValueError):
    """User-facing error; ``msgid`` is a translatable French message."""

    def __init__(self, msgid: str, **kwargs: Any) -> None:
        super().__init__(msgid.format(**kwargs))
        self.msgid = msgid
        self.kwargs = kwargs


def parse_entries(raw: str | None) -> tuple[list[str], list[str]]:
    """``(lines, errors)`` from a textarea: one IP/CIDR per line, ``# comment`` ok.

    Lines are returned canonical (``net  # comment``) and deduplicated by network.
    """
    lines: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    for row in (raw or "").splitlines():
        value, _, comment = row.partition("#")
        comment = " ".join(comment.split())[:_MAX_COMMENT]
        for item in value.replace(",", " ").replace(";", " ").split():
            # A zone id (fe80::1%eth0) parses in Python but breaks ``nginx -t``.
            problem = (
                "adresse IP ou CIDR invalide"
                if "%" in item
                else waf_acl_entry_problem(item, deny=False)
            )
            if problem:
                errors.append(f"{item[:64]} : {problem}")
                continue
            network = canonical_ip_or_network(item)
            if network is None or network in seen:
                continue
            seen.add(network)
            lines.append(f"{network}  # {comment}" if comment else network)
    if len(lines) > MAX_ENTRIES:
        errors.append(f"trop d'entrées (maximum {MAX_ENTRIES})")
    return lines, errors


def entry_networks(text: str | None) -> list[str]:
    """Canonical networks of a stored entry list (invalid lines are dropped)."""
    lines, _ = parse_entries(text)
    return [line.partition("#")[0].strip() for line in lines]


def has_ip_restriction(app: App) -> bool:
    # getattr: the generators also accept duck-typed apps without these fields.
    allowlist = getattr(app, "ip_allowlist", None) or ""
    return bool(allowlist.strip() or getattr(app, "ip_groups", None))


def allowed_networks(app: App) -> list[str]:
    """Union of the app-local entries and of every assigned group."""
    networks: list[str] = []
    for text in [app.ip_allowlist, *(group.entries for group in app.ip_groups)]:
        networks.extend(entry_networks(text))
    return list(dict.fromkeys(networks))


def nginx_ip_filter_lines(app: App) -> tuple[list[str], list[str]]:
    """``(http_lines, server_lines)`` for one generated vhost; empty if unfiltered.

    A ``geo`` + ``return 403`` pair, never ``allow``/``deny``: those in server{}
    would stop nginx inheriting the http{}-level WAF allowlist and IP bans.
    A restriction that resolves to no network denies everyone (fail closed).
    """
    if not has_ip_restriction(app):
        return [], []
    # Hashed: a slug may hold characters nginx variable names cannot.
    var = "$bastion_ipf_" + hashlib.sha256(app.slug.encode()).hexdigest()[:16]
    http_lines = [
        f"# [{app.slug}] source-IP allowlist ($remote_addr = client, after real_ip)",
        f"geo {var} {{",
        "    default 0;",
        *(f"    {network} 1;" for network in allowed_networks(app)),
        "}",
        "",
    ]
    server_lines = [
        "    # Source-IP allowlist — server level, so every location is covered.",
        '    set $bastion_ip_deny "";',
        f"    if ({var} = 0) {{",
        "        set $bastion_ip_deny 1;",
        "    }",
        "    # Let the internal redirect to the branded 403 page through.",
        '    if ($uri ~ "^/__bastion_errors/") {',
        '        set $bastion_ip_deny "";',
        "    }",
        "    if ($bastion_ip_deny = 1) {",
        "        return 403;",
        "    }",
        "",
    ]
    return http_lines, server_lines


# --- assignment on an application -------------------------------------------


def list_ip_groups(db: Session) -> list[IpGroup]:
    return db.query(IpGroup).order_by(IpGroup.name).all()


def resolve_app_ip_filter(
    db: Session,
    *,
    access_mode: str,
    group_ids: list[int],
    raw_entries: str,
) -> tuple[str | None, list[IpGroup], dict[str, str]]:
    """Validate the app form: ``(ip_allowlist, groups, errors)``.

    Modes without a vhost ignore (and therefore clear) the filter.
    """
    if normalize_access_mode(access_mode) not in IP_FILTER_ACCESS_MODES:
        return None, [], {}
    errors: dict[str, str] = {}
    lines, entry_errors = parse_entries(raw_entries)
    if entry_errors:
        errors["ip_allowlist"] = "; ".join(entry_errors[:5])
    wanted = set(group_ids)
    groups = (
        db.query(IpGroup).filter(IpGroup.id.in_(wanted)).order_by(IpGroup.name).all()
        if wanted
        else []
    )
    if len(groups) != len(wanted):
        # Silently dropping it could leave the app unfiltered.
        errors["ip_groups"] = "Groupe d'IP introuvable — rechargez la page."
    return "\n".join(lines) or None, groups, errors


# --- group CRUD --------------------------------------------------------------


def _clean_fields(
    db: Session, *, name: str, description: str, entries: str, group_id: int | None
) -> tuple[str, str | None, str]:
    name = " ".join((name or "").split())
    if not name or len(name) > NAME_MAX:
        raise IpGroupError("Nom de groupe requis ({max} caractères maximum).", max=NAME_MAX)
    clash = db.query(IpGroup).filter(IpGroup.name == name)
    if group_id is not None:
        clash = clash.filter(IpGroup.id != group_id)
    if clash.first():
        raise IpGroupError("Le groupe « {name} » existe déjà.", name=name)
    lines, errors = parse_entries(entries)
    if errors:
        raise IpGroupError("Entrées invalides — {errors}", errors="; ".join(errors[:5]))
    if not lines:
        raise IpGroupError("Ajoutez au moins une adresse IP ou un réseau.")
    description = (description or "").strip()[:DESCRIPTION_MAX]
    return name, description or None, "\n".join(lines)


def _get_group(db: Session, group_id: int) -> IpGroup:
    group = db.get(IpGroup, group_id)
    if group is None:
        raise IpGroupError("Groupe d'IP introuvable — rechargez la page.")
    return group


def _audit(db: Session, actor: str, action: str, group: IpGroup) -> None:
    log_action(
        db,
        actor=actor,
        action=action,
        target=group.name,
        details={
            "networks": entry_networks(group.entries),
            "apps": sorted(app.slug for app in group.apps),
        },
    )


def create_ip_group(
    db: Session, *, name: str, description: str, entries: str, actor: str
) -> IpGroup:
    name, desc, text = _clean_fields(
        db, name=name, description=description, entries=entries, group_id=None
    )
    group = IpGroup(name=name, description=desc, entries=text)
    db.add(group)
    db.commit()
    _audit(db, actor, "ip_group.created", group)
    return group


def update_ip_group(
    db: Session, group_id: int, *, name: str, description: str, entries: str, actor: str
) -> IpGroup:
    group = _get_group(db, group_id)
    group.name, group.description, group.entries = _clean_fields(
        db, name=name, description=description, entries=entries, group_id=group.id
    )
    db.commit()
    _audit(db, actor, "ip_group.updated", group)
    return group


def delete_ip_group(db: Session, group_id: int, *, actor: str) -> str:
    """Refused while assigned: removing it would silently open (or close) apps."""
    group = _get_group(db, group_id)
    if group.apps:
        raise IpGroupError(
            "Groupe « {name} » utilisé par des applications — retirez-le d'abord.",
            name=group.name,
        )
    name = group.name
    _audit(db, actor, "ip_group.deleted", group)
    db.delete(group)
    db.commit()
    return name
