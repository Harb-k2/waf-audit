#!/usr/bin/env bash
# Quick local start for WAF. Configure .env before running.
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -f .env ]; then
  printf '[WAF][ERROR] .env is missing. Create it with: cp .env.example .env\n' >&2
  exit 1
fi

if grep -Eq '^ADMIN_PASSWORD=(change-me|)$' .env; then
  printf '[WAF][ERROR] Set a strong ADMIN_PASSWORD in .env before starting.\n' >&2
  exit 1
fi

if grep -Eq '^ADMIN_SESSION_SECRET=(change-this-session-secret|)$' .env; then
  printf '[WAF][ERROR] Set a random ADMIN_SESSION_SECRET in .env before starting.\n' >&2
  exit 1
fi

if [ ! -x "$ROOT_DIR/scripts/run_waf_kali.sh" ]; then
  chmod +x "$ROOT_DIR/scripts/run_waf_kali.sh"
fi

exec "$ROOT_DIR/scripts/run_waf_kali.sh"
