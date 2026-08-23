# WAF Project

Internal reference for running and maintaining the local WAF.

## What this is

This is a FastAPI-based WAF with modular detectors, a SQLite-backed event log, Redis-backed short-lived state, and an internal observability layer.

## Repository Layout

- `waf/main.py`: request entrypoint and proxy flow
- `waf/core/detectors/`: detector engine and individual detectors
- `waf/api/admin.py`: admin operations and state management
- `waf/api/observability.py`: dashboard, metrics, and Prometheus routes
- `waf/observability/`: metrics registry, dashboard rendering, exporter, and summary service
- `waf/logs/waf.db`: local SQLite event store
- `tests/`: pytest coverage for engine, observability, admin, and smoke behavior
- `mock_backend.py`: local backend used for end-to-end testing

## Setup

1. Create a virtualenv and install dependencies.
2. Copy `.env.example` to `.env` and adjust the values.
3. Start Redis locally if you want stateful detectors and banning to work.

Required runtime services:

- Redis on `REDIS_HOST:REDIS_PORT` (defaults to `127.0.0.1:6379`)
- Backend target on `TARGET_URL`
- A writable runtime directory for `waf/logs/waf.db`

## Configuration

Key settings from `.env`:

- `TARGET_URL`: backend target the WAF proxies to
- `WAF_PORT`: WAF listen port
- `BAN_TIME`: ban duration in seconds
- `REQUEST_LIMIT`: request rate threshold
- `TIME_WINDOW`: rate window in seconds
- `MAX_BODY_BYTES`: maximum request body size in bytes
- `REDIS_HOST`, `REDIS_PORT`, `REDIS_DB`: configurable Redis connection
- `ADMIN_USERNAME`: admin login username
- `ADMIN_PASSWORD`: admin login password
- `ADMIN_SESSION_SECRET`: signing secret for the admin session cookie
- `ADMIN_SESSION_COOKIE_NAME`: cookie name for admin sessions
- `ADMIN_SESSION_TTL_SECONDS`: admin session lifetime
- `ADMIN_SESSION_SECURE`: set to `true` when serving admin over HTTPS
- `DEEPSEEK_API_KEY`: DeepSeek API key for optional LLM review
- `LLM_DECISION_MODE`: `advisory`, `shadow`, or `gated_block`
- `LLM_BLOCKING_ENABLED`: whether the LLM policy may enforce a block in `gated_block`
- `LLM_MIN_CONFIDENCE`: minimum LLM confidence required for enforcement
- `LLM_REQUIRE_CORROBORATION`: require detector corroboration before LLM-enforced block
- `LLM_MIN_CORROBORATING_SIGNALS`: number of corroborating detector signals required
- `LLM_ELIGIBLE_EVENT_TYPES`: comma-separated categories or detector tokens eligible for LLM review
- `LLM_MODEL_NAME`: DeepSeek model name
- `LLM_TIMEOUT_SECONDS`: timeout for LLM review
- `LLM_API_URL`: DeepSeek-compatible chat completions endpoint
- `TELEGRAM_ALERTS_ENABLED`: enable Telegram delivery for selected security events
- `TELEGRAM_BOT_TOKEN`: Telegram bot token used for delivery
- `TELEGRAM_CHAT_ID`: Telegram chat ID for alert delivery
- `TELEGRAM_NOTIFY_ON_BLOCKED`: notify on detector-driven blocked requests
- `TELEGRAM_NOTIFY_ON_SUSPICIOUS`: notify on suspicious requests
- `TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK`: notify when guarded LLM enforcement occurs
- `TELEGRAM_MESSAGE_MAX_LENGTH`: maximum Telegram message length
- `PROMETHEUS_METRICS_PUBLIC`: expose `/metrics` when set to `true`
- `ENABLED_DETECTORS`: optional comma-separated detector allowlist

Use `ENABLED_DETECTORS` only when you want to run a subset of detectors. If unset, all detectors are enabled.

## Run

Start a backend target:

```bash
venv/bin/uvicorn mock_backend:app --host 127.0.0.1 --port 42001
```

Start the WAF:

```bash
env TARGET_URL=http://127.0.0.1:42001 venv/bin/uvicorn waf.main:app --host 127.0.0.1 --port 8000
```

Health check:

```bash
curl http://127.0.0.1:8000/health
```

## Admin Usage

Admin routes use a browser-friendly login and HttpOnly session cookie.

Open the login page:

```bash
http://127.0.0.1:8000/admin/login
```

After login, the browser session can access:

- `/admin/dashboard`
- `/admin/detectors/view`
- `/admin/bans`
- `/admin/settings/view`
- `/admin/observability/view`
- `/admin/audit`

JSON admin/API routes remain available behind the same session cookie, including:

- `/admin/settings`
- `/admin/detectors`
- `/admin/banned`
- `/admin/observability/summary`
- `/admin/observability/prometheus`

State-changing routes remain `POST` only:

- `/admin/unban`
- `/admin/settings/ban_time`
- `/admin/settings/runtime`
- `/admin/settings/telegram`
- `/admin/sensitive-paths/set`
- `/admin/sensitive-paths/remove`
- `/admin/observability/reset-metrics`
- `/admin/logout`

For scripted local admin access, log in first and reuse the session cookie instead of sending a header token.

## Admin Pages

The browser admin is split into separate views so operations are not forced through one crowded screen:

- `Dashboard`: overview, health, detector activity, top attacks, recent blocked/suspicious events
- `Detectors`: detector status, health, activity, and runtime enable/disable controls
- `Bans`: current banned IPs and unban actions
- `Settings`: editable runtime settings, Telegram alerting, guarded LLM settings, and sensitive path management
- `Observability`: metrics summaries, admin metrics endpoints, Prometheus exporter information, recent LLM decisions, and recent Telegram delivery status
- `Audit Logs`: recent admin actions with actor, session ID, source IP, status, and details
- `Users & RBAC`: create, enable, or disable admin accounts with `owner`, `analyst`, and `viewer` roles

All state-changing forms are protected by CSRF. Sessions are centrally revocable, and passwords are stored using `scrypt` without exposing credentials in the UI or audit log.

Detector enable/disable changes are runtime overrides for the current process. They do not persist across restarts unless you also update configuration.

## Guarded LLM Review

The WAF can optionally call DeepSeek after the normal detector pipeline. This does not replace rules or detector scoring.

Modes:

- `advisory`: the LLM reviews eligible requests and produces a structured recommendation only
- `shadow`: the LLM produces a decision that is logged but never enforced
- `gated_block`: the LLM may enforce a block only when guardrails pass

Guardrails in `gated_block`:

- the request must already be suspicious with non-tooling detector support, or match configured high-risk eligible event types
- the LLM output must parse into the strict schema
- confidence must meet the configured threshold
- malformed output, timeout, or failure falls open to the rule-based pipeline
- optional corroboration from detector signals is enforced before the LLM can block

LLM state is visible in:

- `Settings`: current mode, threshold, corroboration, model, timeout, masked API key
- `Observability`: recent LLM reviews, source, status, and whether enforcement happened
- `Audit Logs`: admin LLM configuration changes and LLM enforcement records

## Telegram Alerts

Telegram alerting is optional and uses the same DeepSeek integration to generate concise operator reports.

- Settings are managed from `Settings` in the browser admin UI.
- Bot token and chat ID stay masked after saving.
- Alerts are selected by event type: blocked, suspicious, or LLM gated block.
- The LLM receives a sanitized summary only; raw secrets and common token fields are redacted before report generation.
- If DeepSeek fails, the WAF falls back to a compact rule-based report.
- If Telegram delivery fails, the WAF continues serving traffic and logs the failure in observability.

Telegram state is visible in:

- `Settings`: enabled status, masked token, masked chat ID, and delivery policy
- `Observability`: recent delivery results and whether the report came from the LLM or fallback formatting
- `Audit Logs`: Telegram configuration changes

## Dashboard

Open:

```bash
http://127.0.0.1:8000/admin/dashboard
```

The dashboard includes:

- traffic overview cards
- average latency plus P50 and P95
- decision-source distribution across rules, LLM, and rate limiting
- detector activity
- top attacked paths and IPs
- recent blocked and suspicious events
- runtime status
- requests-over-time chart
- a logout control for the current admin session

## Containerized Run

For a complete local stack with Redis and the mock backend:

```bash
cp .env.example .env
# Change ADMIN_PASSWORD and ADMIN_SESSION_SECRET outside test environments
docker compose up --build
```

Open `http://127.0.0.1:8000/admin/login`. Compose persists Redis and SQLite data in named volumes and runs the application as a non-root user with healthchecks. Stop the stack with `docker compose down`.

## Metrics

JSON API:

- `/admin/observability/summary`
- `/admin/observability/timeseries`
- `/admin/observability/metrics`

Prometheus:

- Admin exporter: `/admin/observability/prometheus`
- Public exporter: `/metrics` if `PROMETHEUS_METRICS_PUBLIC=true`

The exporter is disabled by default on the public route.

## Testing

Run the test suite:

```bash
venv/bin/python -m pytest -q
```

Useful test coverage areas:

- detector engine and escalation logic
- RBAC, password hashing, CSRF, and session controls
- P50/P95 latency and decision-source metrics
- admin login, session auth, and restricted actions
- observability summaries and Prometheus output
- end-to-end proxy smoke cases

## Maintenance

- Keep `.env` out of version control.
- Treat `waf/logs/waf.db` as local runtime data, not source.
- Use the dashboard before changing detector thresholds.
- Use the Settings page for runtime tuning instead of editing code for `BAN_TIME`, `REQUEST_LIMIT`, `TIME_WINDOW`, or public Prometheus exposure.
- Reset metrics from `/admin/observability/reset-metrics` when you want a clean observation window.
- If Redis is unavailable, the runtime enters degraded mode and stateful detectors lose fidelity; Compose waits for the Redis healthcheck before starting the WAF.
- If admin login stops working, verify `ADMIN_USERNAME`, `ADMIN_PASSWORD`, and `ADMIN_SESSION_SECRET` are all set.
- If Telegram delivery is enabled but not sending, verify the masked bot token/chat ID on the Settings page and check recent delivery results on `Observability`.
- Review `/admin/audit` after settings, detector, or ban changes if you want a quick operator history.

## Notes

This repository is maintained for local development and operations. The current working behavior is preserved; this cleanup only adds safer defaults, local ignore rules, and internal documentation.
