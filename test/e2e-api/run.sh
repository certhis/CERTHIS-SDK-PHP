#!/usr/bin/env bash
# E2E du SDK contre le VRAI module d'auth d'API-CERTHIS (core/auth), base en mémoire, aucun réseau sortant.
#   API_DIR=~/Sites/localhost/API-CERTHIS [PHP=php] [NODE=node] [NETGUARD=…/netguard.js] test/e2e-api/run.sh
# Lance deux instances (jetons 24 h sur :8941, jetons de 2 s sur :8942), joue e2e.php puis les arrête.
set -euo pipefail
cd "$(dirname "$0")"
: "${API_DIR:?API_DIR = chemin vers un checkout API-CERTHIS avec node_modules}"
PHP="${PHP:-php}"; NODE="${NODE:-node}"
SK=$(openssl rand -hex 24); IK=$(openssl rand -hex 24); export SK IK   # clés jetables, propres à ce test
PRE=(); [ -n "${NETGUARD:-}" ] && PRE=(-r "$NETGUARD")
COMMON=(API_DIR="$API_DIR" CERTHIS_VERSION=LOCAL_VERSION AUTH_DEV_LOG_OTP=1 AUTH_CREATE_OPAQUE=1 LEGACY_SIGN_ALLOWED=0
  AUTH_ISSUER=http://localhost AUTH_SERVICE_ACCOUNTS="crm:$SK:1" AUTH_INTROSPECT_KEYS="$IK" AUTH_RETURN_TO_HOSTS=localhost)
LOG=$(mktemp -d)
env "${COMMON[@]}" PORT=8941 "$NODE" ${PRE[@]+"${PRE[@]}"} harness.js > "$LOG/h1.log" 2>&1 & P1=$!
env "${COMMON[@]}" PORT=8942 AUTH_ACCESS_TTL=2 AUTH_SERVICE_TTL=2 CLOCK_TOLERANCE=0 "$NODE" ${PRE[@]+"${PRE[@]}"} harness.js > "$LOG/h2.log" 2>&1 & P2=$!
trap 'kill $P1 $P2 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [ "$(grep -l 'prêt sur' "$LOG"/h*.log 2>/dev/null | wc -l)" -eq 2 ] && break; sleep 0.2; done
echo "[e2e] journaux du harnais : $LOG"
"$PHP" -d pcre.jit=0 e2e.php
