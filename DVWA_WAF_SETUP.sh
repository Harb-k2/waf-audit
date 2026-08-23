#!/usr/bin/env bash
# Safe DVWA helper for a local WAF lab.
# This script never creates credentials, kills unrelated processes, or exposes ports publicly.
set -Eeuo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DVWA_DIR="${DVWA_DIR:-$PROJECT_DIR/../dvwa}"
DVWA_PORT="${DVWA_PORT:-4280}"

fail() {
  printf '[DVWA][ERROR] %s\n' "$*" >&2
  exit 1
}

printf '[DVWA] Local DVWA helper\n'
printf '[DVWA] Project: %s\n' "$PROJECT_DIR"
printf '[DVWA] DVWA directory: %s\n' "$DVWA_DIR"

command -v docker >/dev/null 2>&1 || fail "Docker is not installed or is not available in PATH."

if docker compose version >/dev/null 2>&1; then
  compose_cmd=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  compose_cmd=(docker-compose)
else
  fail "Docker Compose is not available. Install the system Docker Compose package first."
fi

[ -d "$DVWA_DIR" ] || fail "DVWA directory not found. Set DVWA_DIR=/path/to/DVWA and run again."

compose_file=""
for candidate in compose.yml docker-compose.yml; do
  if [ -f "$DVWA_DIR/$candidate" ]; then
    compose_file="$DVWA_DIR/$candidate"
    break
  fi
done
[ -n "$compose_file" ] || fail "No compose.yml or docker-compose.yml found in $DVWA_DIR."

printf '[DVWA] Starting DVWA with local Docker Compose binding...\n'
cd "$DVWA_DIR"
"${compose_cmd[@]}" -f "$compose_file" up -d

printf '[DVWA] Waiting for http://127.0.0.1:%s ...\n' "$DVWA_PORT"
for _ in $(seq 1 30); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${DVWA_PORT}/" >/dev/null 2>&1; then
    printf '[DVWA] DVWA is reachable at http://127.0.0.1:%s\n' "$DVWA_PORT"
    printf '[DVWA] Set TARGET_URL=http://127.0.0.1:%s in the WAF .env file.\n' "$DVWA_PORT"
    printf '[DVWA] Then start WAF with: %s/scripts/run_waf_kali.sh\n' "$PROJECT_DIR"
    exit 0
  fi
  sleep 2
done

printf '[DVWA][ERROR] DVWA did not become reachable on port %s.\n' "$DVWA_PORT" >&2
printf '[DVWA] Inspect logs with: %s -f %s logs --tail=100\n' "${compose_cmd[*]}" "$compose_file" >&2
exit 1
