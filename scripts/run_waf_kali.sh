#!/usr/bin/env bash
# تشغيل WAF محليًا على Kali Linux
# الاستخدام: ./scripts/run_waf_kali.sh
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WAF_PID=""
BACKEND_PID=""

log() { printf '[WAF] %s\n' "$*"; }
fail() { printf '[WAF][ERROR] %s\n' "$*" >&2; exit 1; }

cleanup() {
  printf '\n'
  log "إيقاف الخدمات..."
  if [[ -n "${WAF_PID}" ]] && kill -0 "${WAF_PID}" 2>/dev/null; then
    kill "${WAF_PID}" 2>/dev/null || true
    wait "${WAF_PID}" 2>/dev/null || true
  fi
  if [[ -n "${BACKEND_PID}" ]] && kill -0 "${BACKEND_PID}" 2>/dev/null; then
    kill "${BACKEND_PID}" 2>/dev/null || true
    wait "${BACKEND_PID}" 2>/dev/null || true
  fi
  log "تم الإيقاف."
}
trap cleanup INT TERM EXIT

[[ -f "$ROOT_DIR/waf/main.py" ]] || fail "لم يتم العثور على waf/main.py. شغّل السكربت من داخل مشروع waf-audit."
[[ -d "$ROOT_DIR/venv" ]] || fail "البيئة venv غير موجودة. أنشئها أولًا: python3 -m venv venv && venv/bin/pip install -r requirements.txt"
[[ -x "$ROOT_DIR/venv/bin/python" ]] || fail "Python داخل venv غير قابل للتنفيذ."
[[ -f "$ROOT_DIR/.env" ]] || fail "ملف .env غير موجود. نفّذ: cp .env.example .env ثم عدّل بيانات الدخول."

if grep -Eq '^ADMIN_PASSWORD=(change-me|)$' "$ROOT_DIR/.env"; then
  fail "غيّر ADMIN_PASSWORD في .env قبل التشغيل."
fi
if grep -Eq '^ADMIN_SESSION_SECRET=(change-this-session-secret|)$' "$ROOT_DIR/.env"; then
  fail "غيّر ADMIN_SESSION_SECRET في .env قبل التشغيل. استخدم: openssl rand -hex 32"
fi

# تحميل إعدادات المشروع المحلية.
set -a
# shellcheck disable=SC1091
source "$ROOT_DIR/.env"
set +a

PYTHON="$ROOT_DIR/venv/bin/python"
WAF_PORT="${WAF_PORT:-8000}"
BACKEND_PORT="${BACKEND_PORT:-42001}"
TARGET_URL="${TARGET_URL:-http://127.0.0.1:${BACKEND_PORT}}"
export TARGET_URL WAF_PORT

if [[ "$TARGET_URL" != "http://127.0.0.1:${BACKEND_PORT}" && "$TARGET_URL" != "http://localhost:${BACKEND_PORT}" ]]; then
  log "تنبيه: TARGET_URL الحالي هو $TARGET_URL وليس backend التجريبي المحلي."
fi

command -v curl >/dev/null 2>&1 || fail "curl غير مثبت. ثبّته بالأمر: sudo apt install -y curl"
command -v redis-cli >/dev/null 2>&1 || fail "redis-cli غير مثبت. ثبّت Redis بالأمر: sudo apt install -y redis-server redis-tools"

if ! redis-cli -h "${REDIS_HOST:-127.0.0.1}" -p "${REDIS_PORT:-6379}" ping >/dev/null 2>&1; then
  fail "Redis غير متاح. شغّله بالأمر: sudo systemctl enable --now redis-server"
fi
log "Redis متاح."

if [[ "$TARGET_URL" == "http://127.0.0.1:${BACKEND_PORT}" || "$TARGET_URL" == "http://localhost:${BACKEND_PORT}" ]]; then
  log "تشغيل backend التجريبي على 127.0.0.1:${BACKEND_PORT}..."
  "$PYTHON" -m uvicorn mock_backend:app --host 127.0.0.1 --port "$BACKEND_PORT" >"$ROOT_DIR/mock_backend.log" 2>&1 &
  BACKEND_PID=$!
  sleep 1
  kill -0 "$BACKEND_PID" 2>/dev/null || fail "فشل تشغيل backend. راجع mock_backend.log"
fi

log "تشغيل WAF على 127.0.0.1:${WAF_PORT}..."
"$PYTHON" -m uvicorn waf.main:app --host 127.0.0.1 --port "$WAF_PORT" >"$ROOT_DIR/waf.log" 2>&1 &
WAF_PID=$!

for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${WAF_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "$WAF_PID" 2>/dev/null; then
    fail "فشل تشغيل WAF. راجع waf.log"
  fi
  sleep 1
done

curl -fsS "http://127.0.0.1:${WAF_PORT}/health" >/dev/null 2>&1 || fail "WAF لم ينجح في فحص الصحة خلال 30 ثانية. راجع waf.log"

log "WAF يعمل بنجاح."
log "فحص الصحة: http://127.0.0.1:${WAF_PORT}/health"
log "تسجيل الدخول: http://127.0.0.1:${WAF_PORT}/admin/login"
log "الواجهة الأساسية: http://127.0.0.1:${WAF_PORT}/admin/dashboard"
log "السجل: $ROOT_DIR/waf.log"
log "لإيقاف المشروع اضغط Ctrl+C."

wait "$WAF_PID"
