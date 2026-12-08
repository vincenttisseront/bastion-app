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
  set -a
  # shellcheck source=/dev/null
  . "$RUNTIME_ENV"
  set +a
fi
# Re-read after sourcing (Admin may override ACME_CA / DNS_API)
DNS_API="${ACME_DNS_API:-$DNS_API}"
ACME_CA="${ACME_CA:-$ACME_CA}"
# Per-domain Cloudflare tokens: exports/acme-credentials/<domain>.env (0600).
CRED_DIR="${ACME_CREDENTIALS_DIR:-$EXPORTS/acme-credentials}"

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
  # Output (TAB-separated), "-" = inherit the global value (acme-runtime.env):
  #   fqdn  cf_zone_id  acme_enabled(1|0)  acme_ca  cf_account_id  cf_credentials
  # "~" = explicitly empty (TAB is IFS whitespace: `read` would merge empty fields):
  # zone "~" = no zone (acme.sh auto-detects it from the token); account "~" = none.
  # cf_credentials = managed domain whose own token is in $CRED_DIR/<name>.env.
  if [ ! -f "$DOMAINS_JSON" ]; then
    log "WARN no $DOMAINS_JSON — nothing to do"
    return 0
  fi
  # acme.sh image ships jq (no python3) — preferred parser.
  if command -v jq >/dev/null 2>&1; then
    jq -r '
      def opt($k): if has($k) then ((.[$k] // "" | tostring) | if . == "" then "~" else . end) else "-" end;
      .domains[]?
      | select((.fqdn // "") != "")
      | (.provider // "" | ascii_downcase) as $p
      | (.challenge // "" | ascii_downcase) as $c
      | select(($p | startswith("http")) | not)
      | select($c != "http-01" and $c != "http_01")
      | [
          (.fqdn | ascii_downcase),
          opt("cf_zone_id"),
          (if has("acme_enabled") then (if .acme_enabled then "1" else "0" end) else "-" end),
          opt("acme_ca"),
          opt("cf_account_id"),
          opt("cf_credentials")
        ]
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
def opt(d, key):
    return (str(d[key] or "") or "~") if key in d else "-"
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
    enabled = ("1" if d["acme_enabled"] else "0") if "acme_enabled" in d else "-"
    print("\t".join([
        fqdn, opt(d, "cf_zone_id"), enabled, opt(d, "acme_ca"),
        opt(d, "cf_account_id"), opt(d, "cf_credentials"),
    ]))
PY
    return 0
  fi
  grep -oE '"fqdn"[[:space:]]*:[[:space:]]*"[^"]+"' "$DOMAINS_JSON" \
    | sed -E 's/.*"([^"]+)"/\1/' | tr '[:upper:]' '[:lower:]' \
    | sed 's/$/	-	-	-	-	-/'
}

# Global values from acme-runtime.env / env (default domain, legacy manifests).
GLOBAL_CF_ZONE_ID="${CF_Zone_ID:-}"
GLOBAL_CF_ACCOUNT_ID="${CF_Account_ID:-}"
GLOBAL_CF_TOKEN="${CF_Token:-}"
GLOBAL_CF_TOKEN_WRITE="${CF_Token_Write:-}"
GLOBAL_ACME_ENABLED="${ACME_ENABLED:-1}"
GLOBAL_ACME_CA="$ACME_CA"

_set_or_unset() {
  # _set_or_unset VAR value — export VAR=value, or unset it when value is empty.
  if [ -n "$2" ]; then
    eval "$1=\$2"
    export "${1?}"
  else
    unset "$1" || true
  fi
}

# Point acme.sh dns_cf at the zone of this FQDN's managed domain.
use_zone_for() {
  zone="$1"
  if [ "$zone" = "-" ]; then
    zone="$GLOBAL_CF_ZONE_ID"
  fi
  _set_or_unset CF_Zone_ID "$zone"
}

# Apply this FQDN's managed-domain ACME settings (token, account, CA, switch).
# Sets FQDN_ENABLED (1|0). Returns 1 when its own credentials file is unusable.
use_domain_config() {
  zone="$1"; enabled="$2"; ca="$3"; account="$4"; cred="$5"
  [ "$zone" = "~" ] && zone=""
  [ "$account" = "~" ] && account=""
  [ "$ca" = "~" ] && ca="-"
  [ "$cred" = "~" ] && cred="-"
  use_zone_for "$zone"
  if [ "$enabled" = "-" ] || [ -z "$enabled" ]; then
    FQDN_ENABLED="$GLOBAL_ACME_ENABLED"
  else
    FQDN_ENABLED="$enabled"
  fi
  if [ "$ca" = "-" ] || [ -z "$ca" ]; then
    ACME_CA="$GLOBAL_ACME_CA"
  else
    ACME_CA="$ca"
  fi
  if [ "$cred" = "-" ] || [ -z "$cred" ]; then
    _set_or_unset CF_Token "$GLOBAL_CF_TOKEN"
    _set_or_unset CF_Token_Write "$GLOBAL_CF_TOKEN_WRITE"
    if [ "$account" = "-" ]; then
      account="$GLOBAL_CF_ACCOUNT_ID"
    fi
    _set_or_unset CF_Account_ID "$account"
    return 0
  fi
  # Own Cloudflare account: never fall back to the global token / account.
  unset CF_Token CF_Token_Write || true
  if [ "$account" = "-" ]; then
    account=""
  fi
  _set_or_unset CF_Account_ID "$account"
  case "$cred" in
    *[!a-z0-9.-]*|.*) log "ERROR invalid cf_credentials name: $cred"; return 1 ;;
  esac
  if [ ! -f "$CRED_DIR/$cred.env" ]; then
    log "WARN $cred — own Cloudflare token missing ($CRED_DIR/$cred.env)"
    return 1
  fi
  # shellcheck disable=SC1090
  . "$CRED_DIR/$cred.env"
  [ -n "${CF_Token:-}" ] && export CF_Token
  return 0
}

restore_global_config() {
  use_domain_config "-" "-" "-" "-" "-" || true
}

acme_server_for() {
  # acme.sh defaults to ZeroSSL now — always pin --server (LE prod or staging).
  if [ "$1" = "letsencrypt_test" ] || [ "$1" = "staging" ]; then
    echo "letsencrypt_test"
  else
    echo "letsencrypt"
  fi
}

# Existing cert from the other Let's Encrypt environment (CA switched per domain)?
cert_ca_mismatch() {
  issuer="$(openssl x509 -in "$1/fullchain.pem" -noout -issuer 2>/dev/null || true)"
  case "$issuer" in
    *STAGING*|*Staging*) cert_is_staging=1 ;;
    *) cert_is_staging=0 ;;
  esac
  if [ "$(acme_server_for "$ACME_CA")" = "letsencrypt_test" ]; then
    [ "$cert_is_staging" -eq 0 ] && printf '%s' "$issuer" | grep -qi "let's encrypt"
  else
    [ "$cert_is_staging" -eq 1 ]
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

  ca_switch=0
  if [ -f "$dest/fullchain.pem" ] && [ -f "$dest/privkey.pem" ]; then
    if cert_ca_mismatch "$dest"; then
      ca_switch=1
      log "REISSUE $fqdn — certificate from another CA than $ACME_CA"
    elif openssl x509 -in "$dest/fullchain.pem" -noout -checkend 2592000 >/dev/null 2>&1; then
      _chmod_nginx_readable "$dest"
      log "OK $fqdn — cert valid >30d, skip"
      return 0
    else
      log "RENEW $fqdn — expires within 30d"
    fi
  fi
  if [ "$ca_switch" -eq 0 ] && [ -f "$dest/fullchain.pem" ] && [ -f "$dest/privkey.pem" ]; then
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
    if [ "$ca_switch" -eq 1 ]; then
      # CA switched but no token: keep the current cert rather than a placeholder.
      log "ERROR $fqdn — no Cloudflare token to reissue from $ACME_CA, current cert kept"
      return 1
    fi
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
  SERVER="$(acme_server_for "$ACME_CA")"
  # --force: non-interactive. Without it, a leftover domain key from a
  # previous failed issue aborts with "Domain key exists, … add '--force'".
  ISSUE_ARGS="--issue --force --server $SERVER --dns $DNS_API -d $fqdn"
  out="$(mktemp)"
  set +e
  # ISSUE_ARGS is a word list built above: splitting is intended.
  # shellcheck disable=SC2086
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

KEEP="$(mktemp)"
ALL="$(mktemp)"
trap 'rm -f "$KEEP" "$ALL" "$CERTS/.reconcile_running"' EXIT
list_fqdns > "$KEEP"
list_all_fqdns > "$ALL"

# Effective switch per FQDN: column 3 ("-" = global ACME_ENABLED).
n_enabled=$(awk -F '\t' -v g="$GLOBAL_ACME_ENABLED" \
  'NF { e = ($3 == "-" || $3 == "") ? g : $3; if (e != "0") n++ } END { print n + 0 }' "$KEEP")
if [ "$GLOBAL_ACME_ENABLED" = "0" ] && [ "$n_enabled" -eq 0 ]; then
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
DEFAULT_SERVER="$(acme_server_for "$GLOBAL_ACME_CA")"
# One ACME account per Let's Encrypt environment used by a domain.
SERVERS="$DEFAULT_SERVER"
# CA ids never contain whitespace; a while-read loop would lose SERVERS (subshell).
# shellcheck disable=SC2013
for extra in $(awk -F '\t' 'NF && $4 != "-" && $4 != "" { print $4 }' "$KEEP" | sort -u); do
  srv="$(acme_server_for "$extra")"
  case " $SERVERS " in
    *" $srv "*) ;;
    *) SERVERS="$SERVERS $srv" ;;
  esac
done
if [ -x "$ACME_BIN" ] || command -v "$ACME_BIN" >/dev/null 2>&1; then
  log "set-default-ca --server $DEFAULT_SERVER"
  "$ACME_BIN" --set-default-ca --server "$DEFAULT_SERVER" >>"$LOG" 2>&1 || true
  ACCOUNT_EMAIL="${ACME_ACCOUNT_EMAIL:-}"
  if [ -z "$ACCOUNT_EMAIL" ] && [ -n "${PORTAL_DOMAIN:-}" ]; then
    ACCOUNT_EMAIL="acme@${PORTAL_DOMAIN}"
  fi
  if [ -n "$ACCOUNT_EMAIL" ]; then
    for srv in $SERVERS; do
      log "register-account -m $ACCOUNT_EMAIL --server $srv"
      "$ACME_BIN" --register-account -m "$ACCOUNT_EMAIL" --server "$srv" >>"$LOG" 2>&1 || true
    done
  fi
fi

ok_n=0
fail_n=0
skip_n=0
n_domains=$(grep -c . "$KEEP" 2>/dev/null || echo 0)
log "domains in manifest (DNS-01): $n_domains"

TAB="$(printf '\t')"
while IFS="$TAB" read -r fqdn zone enabled ca account cred; do
  [ -n "$fqdn" ] || continue
  if ! use_domain_config "${zone:--}" "${enabled:--}" "${ca:--}" "${account:--}" "${cred:--}"; then
    log "ERROR $fqdn — Cloudflare credentials of its domain unavailable"
    fail_n=$((fail_n + 1))
    continue
  fi
  if [ "$FQDN_ENABLED" = "0" ]; then
    log "SKIP $fqdn — ACME désactivé pour son domaine (certificat existant conservé)"
    skip_n=$((skip_n + 1))
    continue
  fi
  if issue_or_placeholder "$fqdn"; then
    ok_n=$((ok_n + 1))
  else
    fail_n=$((fail_n + 1))
  fi
done < "$KEEP"
restore_global_config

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
if [ "$skip_n" -gt 0 ]; then
  msg="$msg $skip_n ignoré(s) (ACME désactivé pour leur domaine)."
fi
write_last_run "$st" "$msg" "$ok_n" "$fail_n"
log "========== reconcile done status=$st ok=$ok_n failed=$fail_n =========="
rm -f "$CERTS/.reconcile_running"
