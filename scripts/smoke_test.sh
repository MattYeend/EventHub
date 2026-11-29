#!/usr/bin/env bash
# Local smoke test for the EventHub API: login, /me, ingest one event, query it back.
set -euo pipefail
umask 077

BASE_URL="${EVENTHUB_URL:-https://127.0.0.1:8443}"

if [[ -n "${EVENTHUB_CA:-}" ]]; then
  TLS_OPTS=(--cacert "$EVENTHUB_CA")
else
  echo "Warning: certificate checks disabled (local self-signed). Set EVENTHUB_CA to avoid this." >&2
  TLS_OPTS=(--insecure)
fi
CURL=(curl --silent --show-error --max-time 10 "${TLS_OPTS[@]}")

command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

HEADER_FILE="$(mktemp)"
cleanup() { rm -f "$HEADER_FILE"; unset EH_PASS EH_OTP TOKEN; }
trap cleanup EXIT

read -r -p "Username: " EH_USER
read -r -s -p "Password: " EH_PASS; echo
read -r -p "One-time code (blank if none): " EH_OTP

# Credentials travel via the environment, never as command-line arguments
payload="$(EH_USER="$EH_USER" EH_PASS="$EH_PASS" EH_OTP="$EH_OTP" jq -n '
  {username: env.EH_USER, password: env.EH_PASS}
  + (if env.EH_OTP != "" then {otp: env.EH_OTP} else {} end)')"

login_response="$("${CURL[@]}" -w '\n%{http_code}' "$BASE_URL/auth/login" \
  -H 'Content-Type: application/json' --data-binary @- <<<"$payload")"
unset payload

status="${login_response##*$'\n'}"
body="${login_response%$'\n'*}"

if [[ "$status" != "200" ]]; then
  echo "Login failed with HTTP $status" >&2
  exit 1
fi

TOKEN="$(jq -r '.access_token // empty' <<<"$body")"
[[ -n "$TOKEN" ]] || { echo "No access token in response" >&2; exit 1; }

if [[ "$(jq -r '.must_change_password' <<<"$body")" == "true" ]]; then
  echo "Password change required. Call POST /auth/change-password first." >&2
  exit 1
fi

# Keep the token off the command line (visible in ps) by using a private header file
printf 'Authorization: Bearer %s\n' "$TOKEN" > "$HEADER_FILE"

echo "--- /me"
"${CURL[@]}" "$BASE_URL/me" -H "@$HEADER_FILE"; echo

event_id="$(uuidgen | tr '[:upper:]' '[:lower:]')"
event="$(jq -n --arg id "$event_id" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{events: [{occurred_at: $ts, source: "smoke.test", event_id: $id, severity: 6, message: "Smoke test"}]}')"

echo "--- ingest"
"${CURL[@]}" "$BASE_URL/events" -H "@$HEADER_FILE" \
  -H 'Content-Type: application/json' --data-binary @- <<<"$event"; echo

echo "--- query"
"${CURL[@]}" "$BASE_URL/events?source=smoke.test&limit=5" -H "@$HEADER_FILE"; echo