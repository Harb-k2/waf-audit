#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PYTHONPATH="${PYTHONPATH:-.}"
REPORT_FILE="${REPORT_FILE:-$ROOT_DIR/comprehensive_test_results.txt}"
: > "$REPORT_FILE"

log() {
  printf '%s\n' "$*" | tee -a "$REPORT_FILE"
}

run_step() {
  local name="$1"
  shift
  log ""
  log "===== $name ====="
  "$@" 2>&1 | tee -a "$REPORT_FILE"
}

log "WAF comprehensive test run"
log "Root: $ROOT_DIR"
log "Started: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"

run_step "Python compilation" python3 -m compileall -q waf
run_step "Full pytest suite" python3 -m pytest -q
run_step "Security and network regression tests" python3 -m pytest -q \
  tests/test_security_audit.py \
  tests/test_admin_network_security.py \
  tests/test_admin_pages.py \
  tests/test_runtime_and_admin.py \
  tests/test_totp.py
run_step "Detector, policy, fuzzing, and lifecycle tests" python3 -m pytest -q \
  tests/test_detector_engine.py \
  tests/test_detector_precision.py \
  tests/test_detector_fuzzing.py \
  tests/test_policy_engine.py \
  tests/test_rule_lifecycle.py \
  tests/test_detector_change_log.py
run_step "Integration, background, observability, and performance tests" python3 -m pytest -q \
  tests/test_e2e_app.py \
  tests/test_background_tasks.py \
  tests/test_telegram_alerts.py \
  tests/test_llm_policy.py \
  tests/test_observability.py \
  tests/test_performance_guards.py \
  tests/test_feedback.py \
  tests/test_pro_features.py

if command -v bandit >/dev/null 2>&1; then
  run_step "Bandit static security analysis" bandit -r waf -ll -q
else
  log "ERROR: bandit is not installed. Install with: python3 -m pip install bandit"
  exit 2
fi

if command -v pip-audit >/dev/null 2>&1; then
  run_step "Dependency vulnerability audit" pip-audit -r requirements.txt
else
  log "ERROR: pip-audit is not installed. Install with: python3 -m pip install pip-audit"
  exit 2
fi

if find waf -type f -name '*.js' -print -quit | grep -q .; then
  while IFS= read -r -d '' js_file; do
    run_step "JavaScript syntax: $js_file" node --check "$js_file"
  done < <(find waf -type f -name '*.js' -print0)
else
  log "No JavaScript files found; JavaScript syntax check not applicable."
fi

log ""
log "===== Final result ====="
log "ALL COMPREHENSIVE CHECKS PASSED"
log "Finished: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
log "Report: $REPORT_FILE"
