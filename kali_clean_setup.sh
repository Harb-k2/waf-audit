#!/usr/bin/env bash
# Safe local setup helper for Kali/Debian-based systems.
# It does not stop unrelated services, install remote scripts, or expose ports.
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${VENV_DIR:-$ROOT_DIR/venv}"
AUTO_INSTALL="${AUTO_INSTALL:-0}"

info() { printf '[SETUP] %s\n' "$*"; }
warn() { printf '[SETUP][WARN] %s\n' "$*" >&2; }
fail() { printf '[SETUP][ERROR] %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || warn 'Run as a normal user; sudo is requested only by package-manager commands when needed.'

info "Project directory: $ROOT_DIR"
command -v python3 >/dev/null 2>&1 || fail 'python3 is required.'
python3 --version

if ! python3 -m venv --help >/dev/null 2>&1; then
  if [ "$AUTO_INSTALL" = '1' ] && command -v sudo >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y python3-venv
  else
    fail 'python3-venv is required. Install it with: sudo apt install python3-venv'
  fi
fi

if [ ! -d "$VENV_DIR" ]; then
  info "Creating virtual environment: $VENV_DIR"
  python3 -m venv "$VENV_DIR"
fi

# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"
python -m pip install --upgrade pip
python -m pip install -r "$ROOT_DIR/requirements.txt"

if [ ! -f "$ROOT_DIR/.env" ]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env"
  warn '.env was created from .env.example. Set ADMIN_PASSWORD and ADMIN_SESSION_SECRET before starting.'
fi

if command -v redis-cli >/dev/null 2>&1; then
  if redis-cli ping >/dev/null 2>&1; then
    info 'Redis is reachable.'
  else
    warn 'Redis is installed but not reachable. Start it with: sudo systemctl enable --now redis-server'
  fi
else
  warn 'redis-cli is not installed. Install Redis with: sudo apt install redis-server'
fi

if command -v docker >/dev/null 2>&1; then
  info "Docker detected: $(command -v docker)"
else
  warn 'Docker is not installed. It is only needed for the optional DVWA container.'
fi

info 'Setup completed. Review .env, then start WAF with:'
printf '  %s/scripts/run_waf_kali.sh\n' "$ROOT_DIR"
