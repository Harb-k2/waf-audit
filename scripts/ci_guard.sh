#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

printf '%s\n' '[1/4] Python bytecode compilation'
python3 -m compileall -q waf

printf '%s\n' '[2/4] Regression and hardening tests'
PYTHONPATH=. pytest -q

run_optional_security_tool() {
    local tool="$1"
    shift
    if command -v "$tool" >/dev/null 2>&1; then
        "$tool" "$@"
        return 0
    fi
    if [[ "${CI:-}" == "true" || "${REQUIRE_SECURITY_TOOLS:-0}" == "1" ]]; then
        printf 'Required security tool is not installed: %s\n' "$tool" >&2
        return 1
    fi
    printf 'Warning: %s is not installed; security check skipped locally.\n' "$tool" >&2
}

printf '%s\n' '[3/4] Static security analysis'
run_optional_security_tool bandit -r waf -ll -q

printf '%s\n' '[4/4] Dependency vulnerability audit'
run_optional_security_tool pip-audit -r requirements.txt

printf '%s\n' 'CI guard completed successfully.'
