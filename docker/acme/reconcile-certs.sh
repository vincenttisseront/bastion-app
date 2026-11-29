#!/bin/sh
# Issue / renew certs for every FQDN in /certs/acme-domains.json (DNS-01 via Cloudflare).
# Logs: /certs/acme-reconcile.log + /certs/acme-last-run.json (lu par Admin → ACME).
# No docker.sock required from bastion-app — triggered by /certs/.reconcile_request.
set -eu

CERTS="${ACME_CERTS_DIR:-${CERTS_DIR:-/certs}}"
EXPORTS="${EXPORTS_DIR:-/exports}"
DOMAINS_JSON="${ACME_DOMAINS_JSON:-$CERTS/acme-domains.json}"
# Prefer shared export under /exports (Admin write), fallback to certs copy.
if [ -f "$EXPORTS/acme-domains.json" ]; then
  DOMAINS_JSON="$EXPORTS/acme-domains.json"
fi
ACME_HOME="${ACME_HOME:-/acme.sh}"
if [ -x "$ACME_HOME/acme.sh" ]; then
  ACME_BIN="$ACME_HOME/acme.sh"
elif command -v acme.sh >/dev/null 2>&1; then
  ACME_BIN="$(command -v acme.sh)"
elif [ -x /root/.acme.sh/acme.sh ]; then
  ACME_BIN=/root/.acme.sh/acme.sh
else
  ACME_BIN="${ACME_BIN:-$ACME_HOME/acme.sh}"
fi
DNS_API="${ACME_DNS_API:-dns_cf}"
ACME_CA="${ACME_CA:-letsencrypt}"
LOG="${ACME_RECONCILE_LOG:-$CERTS/acme-reconcile.log}"
LAST_JSON="${ACME_LAST_RUN_JSON:-$CERTS/acme-last-run.json}"
MAX_LOG_BYTES="${ACME_LOG_MAX_BYTES:-1048576}"

mkdir -p "$CERTS"
: >"$CERTS/.reconcile_running"

# Admin UI writes exports/acme-runtime.env (CF_Token Fernet → plain for sidecar).
RUNTIME_ENV="${ACME_RUNTIME_ENV:-$EXPORTS/acme-runtime.env}"
if [ -f "$RUNTIME_ENV" ]; then
  # shellcheck disable=SC1090
  set -a
  . "$RUNTIME_ENV"
  set +a
fi
# Re-read after sourcing (Admin may override ACME_CA / DNS_API)
DNS_API="${ACME_DNS_API:-$DNS_API}"
ACME_CA="${ACME_CA:-$ACME_CA}"

log() {
  # shellcheck disable=SC2039
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"
  line="[$ts] $*"
  echo "$line"
  echo "$line" >>"$LOG"
}

rotate_log_if_needed() {
  if [ -f "$LOG" ]; then
    sz=$(wc -c <"$LOG" 2>/dev/null || echo 0)
    if [ "$sz" -gt "$MAX_LOG_BYTES" ]; then
      tail -c "$((MAX_LOG_BYTES / 2))" "$LOG" >"$LOG.tmp" 2>/dev/null || true
      mv "$LOG.tmp" "$LOG" 2>/dev/null || true
    fi
  fi
}

write_last_run() {
  status="$1"
  message="$2"
  ok_count="$3"
  fail_count="$4"
  finished="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)"
  # JSON minimal sans dépendance python (échappement basique)
  msg_esc=$(printf '%s' "$message" | sed 's/\\/\\\\/g; s/"/\\"/g')
  cat >"$LAST_JSON" <<EOF
{"finished_at":"$finished","status":"$status","message":"$msg_esc","ok":$ok_count,"failed":$fail_count}
EOF
}

has_cf_creds() {
  [ -n "${CF_Token:-}" ] || [ -n "${CF_Token_Write:-}" ] || {
    [ -n "${CF_Email:-}" ] && [ -n "${CF_Key:-}" ]
  }
}

list_all_fqdns() {
  # Every FQDN of the manifest (DNS-01 + HTTP-01) — used to prune orphans only:
  # HTTP-01 certs share this volume (bastion-app native client) and must survive.
  [ -f "$DOMAINS_JSON" ] || return 0
  if command -v jq >/dev/null 2>&1; then
    jq -r '.domains[]? | (.fqdn // "") | ascii_downcase | select(length > 0)' "$DOMAINS_JSON"
    return 0
  fi
  grep -oE '"fqdn"[[:space:]]*:[[:space:]]*"[^"]+"' "$DOMAINS_JSON" \
    | sed -E 's/.*"([^"]+)"/\1/' | tr '[:upper:]' '[:lower:]'
}

list_fqdns() {
  # Only DNS-01 / dns_cloudflare domains — HTTP-01 is handled by bastion-app native client.
  # Output: "<fqdn><TAB><cf_zone_id>" — zone "-" = inherit the global CF_Zone_ID;
  # "" = no zone (acme.sh auto-detects it from the token). Multi-domain: each
  # managed apex carries its own Cloudflare zone in the manifest.
  if [ ! -f "$DOMAINS_JSON" ]; then
    log "WARN no $DOMAINS_JSON — nothing to do"
    return 0
  fi
  # acme.sh image ships jq (no python3) — preferred parser.
  if command -v jq >/dev/null 2>&1; then
    jq -r '
      .domains[]?
      | select((.fqdn // "") != "")
      | (.provider // "" | ascii_downcase) as $p
      | (.challenge // "" | ascii_downcase) as $c
      | select(($p | startswith("http")) | not)
      | select($c != "http-01" and $c != "http_01")
      | [(.fqdn | ascii_downcase), (if has("cf_zone_id") then (.cf_zone_id // "") else "-" end)]
      | @tsv
    ' "$DOMAINS_JSON"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$DOMAINS_JSON" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    data = json.load(f)
for d in data.get("domains") or []:
    fqdn = (d.get("fqdn") or "").strip().lower()
    if not fqdn:
        continue
    provider = (d.get("provider") or "").strip().lower()
    challenge = (d.get("challenge") or "").strip().lower()
    # Legacy manifests without per-domain provider: treat as DNS-01 (sidecar default).
    if provider in ("http_native",) or challenge in ("http-01", "http_01"):
        continue
    if provider and provider not in ("dns_cloudflare", "dns_cf", ""):
        if provider.startswith("http"):
            continue
    zone = str(d["cf_zone_id"] or "") if "cf_zone_id" in d else "-"
    print(f"{fqdn}\t{zone}")
PY
    return 0
  fi
  grep -oE '"fqdn"[[:space:]]*:[[:space:]]*"[^"]+"' "$DOMAINS_JSON" \
    | sed -E 's/.*"([^"]+)"/\1/' | tr '[:upper:]' '[:lower:]' \
    | sed 's/$/	-/'
}

# Global zone from acme-runtime.env / env (default domain, legacy manifests).
GLOBAL_CF_ZONE_ID="${CF_Zone_ID:-}"

# Point acme.sh dns_cf at the zone of this FQDN's managed domain.
use_zone_for() {
  zone="$1"
  if [ "$zone" = "-" ]; then
    zone="$GLOBAL_CF_ZONE_ID"
  fi
  if [ -n "$zone" ]; then
    CF_Zone_ID="$zone"
    export CF_Zone_ID
  else
    unset CF_Zone_ID || true
  fi
}

# nginx runs as uid 101 (read_only hardening) — PEM must be world-readable (or o+r).
_chmod_nginx_readable() {
  dest="$1"
  chmod 755 "$dest" 2>/dev/null || true
  chmod 644 "$dest/fullchain.pem" "$dest/privkey.pem" 2>/dev/null || true
}

issue_or_placeholder() {
  fqdn="$1"
  dest="$CERTS/$fqdn"
  mkdir -p "$dest"

  if [ -f "$dest/fullchain.pem" ] && [ -f "$dest/privkey.pem" ]; then
    if openssl x509 -in "$dest/fullchain.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
      _chmod_nginx_readable "$dest"
      log "OK $fqdn — cert valid >30d, skip"
      return 0
    fi
    log "RENEW $fqdn — expires within 30d"
    if has_cf_creds; then
      out="$(mktemp)"
      # shellcheck disable=SC2086
      set +e
      "$ACME_BIN" --renew -d "$fqdn" --force >"$out" 2>&1
      rc=$?
      set -e
      cat "$out" >>"$LOG"
      cat "$out"
      rm -f "$out"
      if [ "$rc" -eq 0 ]; then
        "$ACME_BIN" --install-cert -d "$fqdn" \
          --key-file "$dest/privkey.pem" \
          --fullchain-file "$dest/fullchain.pem" \
          --reloadcmd "touch $CERTS/.reload_nginx" >>"$LOG" 2>&1 || true
        _chmod_nginx_readable "$dest"
        touch "$CERTS/.reload_nginx"
        log "OK $fqdn — renewed"
        return 0
      fi
      log "ERROR $fqdn — renew failed (rc=$rc)"
      return 1
    fi
  fi

  if ! has_cf_creds; then
    log "WARN $fqdn — no Cloudflare token → self-signed placeholder (DNS-01 impossible)"
    if command -v openssl >/dev/null 2>&1; then
      openssl req -x509 -nodes -newkey rsa:2048 -days 7 \
        -keyout "$dest/privkey.pem" \
        -out "$dest/fullchain.pem" \
        -subj "/CN=$fqdn" 2>>"$LOG"
      _chmod_nginx_readable "$dest"
      touch "$CERTS/.reload_nginx"
      return 0
    fi
    log "ERROR $fqdn — openssl missing"
    return 1
  fi

  log "ISSUE $fqdn via DNS-01 ($DNS_API) CA=$ACME_CA — acme.sh crée/supprime _acme-challenge TXT via API CF (pas de record manuel)"
  # acme.sh defaults to ZeroSSL now — always pin --server (LE prod or staging).
  if [ "$ACME_CA" = "letsencrypt_test" ] || [ "$ACME_CA" = "staging" ]; then
    SERVER="letsencrypt_test"
  else
    SERVER="letsencrypt"
  fi
  # --force: non-interactive. Without it, a leftover domain key from a
  # previous failed issue aborts with "Domain key exists, … add '--force'".
  ISSUE_ARGS="--issue --force --server $SERVER --dns $DNS_API -d $fqdn"
  out="$(mktemp)"
  # shellcheck disable=SC2086
  set +e
  "$ACME_BIN" $ISSUE_ARGS >"$out" 2>&1
  rc=$?
  set -e
  cat "$out" >>"$LOG"
  cat "$out"
  # Detect common misconfig for clearer follow-up in our log line
  hint="vérifier Zone DNS Edit sur CF + domaine dans la zone"
  if grep -qi 'Domain key exists' "$out" 2>/dev/null; then
    hint="clé domaine acme.sh déjà présente — relancer avec --force (corrigé dans reconcile)"
  elif grep -qi 'zerossl' "$out" 2>/dev/null; then
    hint="acme.sh a pris ZeroSSL (forcer --server letsencrypt) — redéployer le sidecar"
  elif grep -qi 'register-account\|EAB credentials\|email address' "$out" 2>/dev/null; then
    hint="compte ACME : définir ACME_ACCOUNT_EMAIL et réconcilier"
  fi
  rm -f "$out"
  if [ "$rc" -ne 0 ]; then
    log "ERROR $fqdn — issue failed rc=$rc ($hint)"
    return 1
  fi
  "$ACME_BIN" --install-cert -d "$fqdn" \
    --key-file "$dest/privkey.pem" \
    --fullchain-file "$dest/fullchain.pem" \
    --reloadcmd "touch $CERTS/.reload_nginx" >>"$LOG" 2>&1
  _chmod_nginx_readable "$dest"
  touch "$CERTS/.reload_nginx"
  log "OK $fqdn — issued + installed"
}

rotate_log_if_needed
log "========== reconcile start =========="

if [ "${ACME_ENABLED:-1}" = "0" ]; then
  log "ACME_ENABLED=0 — skip issue/renew"
  write_last_run "skipped" "ACME désactivé (ACME_ENABLED=0)" 0 0
  rm -f "$CERTS/.reconcile_running"
  exit 0
fi

if has_cf_creds; then
  log "Cloudflare credentials: present (DNS-01 automatique — pas de record TXT manuel)"
else
  log "Cloudflare credentials: ABSENT — placeholders only"
fi

# Pin CA: recent acme.sh images default to ZeroSSL (needs EAB/email).
if [ "$ACME_CA" = "letsencrypt_test" ] || [ "$ACME_CA" = "staging" ]; then
  DEFAULT_SERVER="letsencrypt_test"
else
  DEFAULT_SERVER="letsencrypt"
fi
if [ -x "$ACME_BIN" ] || command -v "$ACME_BIN" >/dev/null 2>&1; then
  log "set-default-ca --server $DEFAULT_SERVER"
  "$ACME_BIN" --set-default-ca --server "$DEFAULT_SERVER" >>"$LOG" 2>&1 || true
  ACCOUNT_EMAIL="${ACME_ACCOUNT_EMAIL:-}"
  if [ -z "$ACCOUNT_EMAIL" ] && [ -n "${PORTAL_DOMAIN:-}" ]; then
    ACCOUNT_EMAIL="acme@${PORTAL_DOMAIN}"
  fi
  if [ -n "$ACCOUNT_EMAIL" ]; then
    log "register-account -m $ACCOUNT_EMAIL --server $DEFAULT_SERVER"
    "$ACME_BIN" --register-account -m "$ACCOUNT_EMAIL" --server "$DEFAULT_SERVER" >>"$LOG" 2>&1 || true
  fi
fi

ok_n=0
fail_n=0
KEEP="$(mktemp)"
ALL="$(mktemp)"
trap 'rm -f "$KEEP" "$ALL" "$CERTS/.reconcile_running"' EXIT

list_fqdns > "$KEEP"
list_all_fqdns > "$ALL"
n_domains=$(grep -c . "$KEEP" 2>/dev/null || echo 0)
log "domains in manifest (DNS-01): $n_domains"

TAB="$(printf '\t')"
while IFS="$TAB" read -r fqdn zone; do
  [ -n "$fqdn" ] || continue
  use_zone_for "${zone:-}"
  if issue_or_placeholder "$fqdn"; then
    ok_n=$((ok_n + 1))
  else
    fail_n=$((fail_n + 1))
  fi
done < "$KEEP"
use_zone_for "-"

for dir in "$CERTS"/*; do
  [ -d "$dir" ] || continue
  base="$(basename "$dir")"
  case "$base" in
    .*|lost+found) continue ;;
  esac
  if ! grep -qxF "$base" "$ALL" 2>/dev/null; then
    log "prune orphan $base"
    rm -rf "$dir"
    "$ACME_BIN" --remove -d "$base" 2>>"$LOG" || true
    touch "$CERTS/.reload_nginx"
  fi
done

if [ "$fail_n" -gt 0 ]; then
  st="error"
  msg="Reconcile terminé avec $fail_n échec(s), $ok_n ok — voir logs ACME."
else
  st="ok"
  msg="Reconcile OK — $ok_n domaine(s)."
fi
write_last_run "$st" "$msg" "$ok_n" "$fail_n"
log "========== reconcile done status=$st ok=$ok_n failed=$fail_n =========="
rm -f "$CERTS/.reconcile_running"
