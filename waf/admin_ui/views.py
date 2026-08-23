import html
import json
import re
from collections.abc import Iterable


NAV_ITEMS = [
    ("dashboard", "لوحة التحكم", "Dashboard", "/admin/dashboard"),
    ("detectors", "محركات الكشف", "Detectors", "/admin/detectors/view"),
    ("bans", "الحظر والعناوين", "Bans", "/admin/bans"),
    ("settings", "الإعدادات", "Settings", "/admin/settings/view"),
    ("observability", "المراقبة", "Observability", "/admin/observability/view"),
    ("audit", "سجل التدقيق", "Audit Logs", "/admin/audit"),
    ("users", "المستخدمون والصلاحيات", "Users & RBAC", "/admin/users/view"),
]


def _e(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _j(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


def _truthy(value: object) -> bool:
    return value is True or str(value).strip().lower() in {"1", "true", "yes", "on", "enabled", "active"}


def _checked(value: object) -> str:
    return " checked" if _truthy(value) else ""


def _form_bool(name: str, value: object) -> str:
    return f"<input type='hidden' name='{_e(name)}' value='false'><input type='checkbox' name='{_e(name)}' value='true'{_checked(value)}>"


def _status(value: object, label: str | None = None, tone: str = "success") -> str:
    text = label or ("مفعّل" if _truthy(value) else "معطّل")
    return f"<span class='status-pill {tone}'>{_e(text)}</span>"


def _empty(message: str) -> str:
    return f"<div class='empty'>{_e(message)}</div>"


def _table(headers: list[str], rows: str, empty_colspan: int, empty_message: str) -> str:
    body = rows or f"<tr><td colspan='{empty_colspan}'>{_empty(empty_message)}</td></tr>"
    head = "".join(f"<th>{_e(item)}</th>" for item in headers)
    return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def _card(title: str, content: str, subtitle: str = "", extra_class: str = "") -> str:
    """Render a card while accepting the bilingual call convention used by the pages.

    Existing pages pass (Arabic title, English label, HTML content, optional note).
    Normalize that convention here so trusted generated markup is inserted as content
    rather than escaped as a subtitle.
    """
    if "<" in str(subtitle) and "<" not in str(content):
        english_label = content
        html_content = subtitle
        note = extra_class
        content = html_content
        subtitle = f"{english_label} · {note}" if note else english_label
        extra_class = ""
    sub = f"<p>{_e(subtitle)}</p>" if subtitle else ""
    return f"<section class='card {extra_class}'><div class='card-header'><div><h3>{_e(title)}</h3>{sub}</div></div>{content}</section>"


def _heading(ar: str, en: str, subtitle: str) -> str:
    return f"<div class='page-heading'><div class='heading-copy'><p class='eyebrow'>{_e(en)}</p><h2>{_e(ar)}</h2><p>{_e(subtitle)}</p></div><div class='heading-side'><span class='secure-badge success'>تشغيل آمن</span></div></div>"


def _metric_card(ar: str, en: str, value: object, tone: str, note: str = "") -> str:
    icon = {"primary": "↗", "success": "✓", "warning": "!", "danger": "×"}.get(tone, "·")
    return (f"<section class='card compact metric-card'><div class='metric-head'>"
            f"<p class='metric-label'>{_e(en)} · {_e(ar)}</p><span class='metric-icon {tone}' aria-hidden='true'>{icon}</span></div>"
            f"<div class='metric {tone}'>{_e(value)}</div><div class='metric-meta'>{_e(note)}</div></section>")


def _csrf_field(csrf_token: str | None) -> str:
    if not csrf_token:
        return ""
    return f"<input type='hidden' name='csrf_token' value='{_e(csrf_token)}'>"


def _render_layout(*, title: str, active_page: str, current_user: str, content: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    csrf_field = _csrf_field(csrf_token)
    if csrf_field:
        content = re.sub(
            r"<form\b(?=[^>]*\bmethod=['\"]post['\"])[^>]*>",
            lambda match: f"{match.group(0)}{csrf_field}",
            content,
            flags=re.IGNORECASE,
        )
    nav_html = "".join(
        f"<a class='nav-link{' active' if key == active_page else ''}' href='{_e(href)}' aria-current='{'page' if key == active_page else 'false'}'>"
        f"<span>{_e(ar)}</span><span>{_e(en)}</span></a>"
        for key, ar, en, href in NAV_ITEMS
    )
    notice_html = f"<div class='notice' role='status'>{_e(notice)}</div>" if notice else ""
    return f"""<!doctype html>
<html lang='ar' dir='rtl'>
<head>
  <meta charset='utf-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1'>
  <meta name='theme-color' content='#070b14'>
  <meta name='description' content='مركز تشغيل ومراقبة جدار حماية تطبيقات الويب'>
  <title>{_e(title)} · WAF Control Center</title>
  <link rel='stylesheet' href='/admin/assets/admin.css'>
</head>
<body>
  <main class='app-shell'>
    <div class='app-frame'>
      <aside class='sidebar' data-sidebar>
        <button class='button ghost mobile-menu' type='button' data-menu-toggle aria-expanded='false' aria-controls='main-navigation'>القائمة</button>
        <div class='brand'><div class='brand-mark' aria-hidden='true'>W</div><div><h1>مركز حماية WAF</h1><p>تشغيل آمن ومراقبة ذكية</p></div></div>
        <p class='sidebar-label'>التنقل الرئيسي · Navigation</p>
        <nav id='main-navigation' class='nav-bar' aria-label='التنقل الرئيسي'>{nav_html}</nav>
        <div class='sidebar-footer'><span class='secure-badge success'>حماية نشطة · Protected</span><p>النسخة الإدارية · Admin Console<br>قرارات الحماية تُطبّق على الخادم.</p></div>
      </aside>
      <section class='main-column'>
        <header class='topbar'>
          <div class='topbar-copy'><p class='eyebrow'>WAF CONTROL CENTER</p><h1>{_e(title)}</h1><p>منصة تشغيل ومراقبة جدار حماية تطبيقات الويب</p></div>
          <div class='top-actions'><span class='status-pill success'>النظام متصل · Online</span><span class='user-chip'>{_e(current_user)}</span><form class='logout-form' method='post' action='/admin/logout'>{csrf_field}<button class='button ghost' type='submit'>تسجيل الخروج · Logout</button></form></div>
        </header>
        {notice_html}
        {content}
      </section>
    </div>
  </main>
  <script src='/admin/assets/admin.js' defer></script>
</body>
</html>"""


def render_dashboard_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    summary = model.get("summary", {})
    overview = summary.get("overview", {})
    runtime = summary.get("runtime", {})
    latency = summary.get("latency", {}) or {}
    metrics_snapshot = summary.get("metrics_snapshot", {}) or {}
    traffic_counts = metrics_snapshot.get("traffic", {}) if isinstance(metrics_snapshot, dict) else {}
    decision_sources = [(key.split(":", 1)[1], value) for key, value in traffic_counts.items() if str(key).startswith("decision_source:")]
    charts = model.get("charts", {})
    traffic = charts.get("traffic", []) if isinstance(charts, dict) else []
    blocked = summary.get("recent_blocked_events", [])
    suspicious = summary.get("recent_suspicious_events", [])
    detector_activity = summary.get("detector_activity", [])
    paths = summary.get("top_attacked_paths", [])

    blocked_rows = "".join(
        f"<tr><td>{_e(item.get('timestamp'))}</td><td><code>{_e(item.get('path'))}</code></td><td>{_e(item.get('reason') or item.get('message'))}</td><td>{_e(item.get('score'))}</td></tr>"
        for item in blocked
    )
    suspicious_rows = "".join(
        f"<tr><td>{_e(item.get('timestamp'))}</td><td><code>{_e(item.get('path'))}</code></td><td>{_e(item.get('reason') or item.get('message'))}</td><td>{_e(item.get('score'))}</td></tr>"
        for item in suspicious
    )
    detector_rows = "".join(f"<tr><td>{_e(item.get('detector_name'))}</td><td>{_e(item.get('count'))}</td></tr>" for item in detector_activity[:10])
    path_rows = "".join(f"<tr><td><code>{_e(item.get('path'))}</code></td><td>{_e(item.get('count'))}</td></tr>" for item in paths[:10])
    chart_json = _e(json.dumps(traffic, ensure_ascii=False, default=str))
    chart = f"<div class='chart-wrap' data-traffic-chart data-series='{chart_json}'><canvas aria-label='Requests over time'></canvas></div><div class='legend'><span><i class='swatch' style='background:#8d8aff'></i>Total</span><span><i class='swatch' style='background:#98d6a1'></i>Allowed</span><span><i class='swatch' style='background:#ef8f8f'></i>Blocked</span><span><i class='swatch' style='background:#f0bf7c'></i>Suspicious</span></div><script src='/admin/assets/admin.js' defer></script>"
    runtime_tone = "warning" if runtime.get("degraded") else "success"
    content = _heading("نظرة تشغيلية موحّدة", "Dashboard · WAF Dashboard", "ملخص لحظي لحركة المرور، قرارات الحماية، وصحة الخدمات.")
    content += "<section class='grid grid-4'>"
    content += _metric_card("إجمالي المرور", "Total Traffic", overview.get("total_traffic", 0), "primary", "كل الطلبات المرصودة")
    content += _metric_card("مسموح", "Allowed", overview.get("allowed_traffic", 0), "success", "مرّت إلى الخادم الخلفي")
    content += _metric_card("محظور", "Blocked", overview.get("blocked_traffic", 0), "danger", "أوقفها خط الدفاع")
    content += _metric_card("مشبوه", "Suspicious", overview.get("suspicious_traffic", 0), "warning", "تحتاج إلى متابعة")
    content += "</section><section class='grid grid-2'>"
    latency_content = f"<div class='kv-list'><div class='kv'><span>المتوسط</span><strong>{_e(latency.get('avg_ms', 0))} ms</strong></div><div class='kv'><span>P50</span><strong>{_e(latency.get('p50_ms', 0))} ms</strong></div><div class='kv'><span>P95</span><strong class='accent-warning'>{_e(latency.get('p95_ms', 0))} ms</strong></div></div>"
    source_rows = "".join(f"<div class='kv'><span>{_e(source)}</span><strong>{_e(count)}</strong></div>" for source, count in sorted(decision_sources, key=lambda item: item[1], reverse=True))
    content += _card("زمن المعالجة", "Latency Profile", latency_content, "من عينة محدودة حديثة من الطلبات.")
    content += _card("مصادر القرار", "Decision Sources", f"<div class='kv-list'>{source_rows or '<div class=\"empty\">لا توجد بيانات بعد.</div>'}</div>", "توزيع القرارات بين القواعد والمحددات والتكاملات.")
    content += "</section><section class='grid grid-2'>"
    content += _card("صحة وقت التشغيل", "Runtime Health", f"<div class='actions'>{_status(not runtime.get('degraded'), 'يعمل بصورة طبيعية' if not runtime.get('degraded') else 'وضع متدهور', runtime_tone)}</div><details class='details'><summary>عرض التفاصيل التقنية</summary><pre>{_e(_j(runtime))}</pre></details>", "حالة Redis والاعتماديات ومسار الوكيل.")
    content += _card("نشاط محركات الكشف", "Detector Activity", _table(["المحرك", "الإشارات"], detector_rows, 2, "لا توجد إشارات مسجلة بعد."), "أكثر المحركات نشاطًا في النافذة الحالية.")
    content += "</section><section class='grid grid-2'>"
    content += _card("حركة الطلبات عبر الزمن · Requests Over Time", "Traffic Timeline", chart, "توزيع الطلبات حسب القرار.")
    content += _card("أكثر المسارات استهدافًا", "Top Attacked Paths", _table(["المسار", "العدد"], path_rows, 2, "لا توجد مسارات مستهدفة بعد."), "المسارات التي تستقبل إشارات هجومية أكثر.")
    content += "</section><section class='grid grid-2'>"
    content += _card("أحدث الأحداث المحظورة", "Recent Blocked Events", _table(["الوقت", "المسار", "السبب", "الدرجة"], blocked_rows, 4, "لا توجد أحداث محظورة بعد."))
    content += _card("أحدث الأحداث المشبوهة", "Recent Suspicious Events", _table(["الوقت", "المسار", "السبب", "الدرجة"], suspicious_rows, 4, "لا توجد أحداث مشبوهة بعد."))
    content += "</section>"
    return _render_layout(title="لوحة التحكم", active_page="dashboard", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)


def render_detectors_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    detectors = model.get("detectors", [])
    rows = ""
    for item in detectors:
        name = str(item.get("name", "detector"))
        enabled = _truthy(item.get("enabled", True))
        action = "disable" if enabled else "enable"
        label = "تعطيل" if enabled else "تفعيل"
        tone = "success" if enabled else "danger"
        mode = str(item.get("mode", "enforce")).lower()
        mode_label = "مراقبة · monitor" if mode == "monitor" else "تنفيذ · enforce"
        mode_tone = "warning" if mode == "monitor" else "success"
        enforce_selected = " selected" if mode == "enforce" else ""
        monitor_selected = " selected" if mode == "monitor" else ""
        mode_form = f"<form method='post' action='/admin/detectors/{_e(name)}/mode' class='inline-form'><select name='mode' aria-label='وضع {_e(name)}'><option value='enforce'{enforce_selected}>Enforce</option><option value='monitor'{monitor_selected}>Monitor</option></select><button class='button ghost' type='submit'>حفظ الوضع</button></form>"
        policy = item.get("policy") or {}
        policy_version = str(policy.get("version") or "builtin-v1")
        rollout_percent = policy.get("rollout_percent", 100)
        rollout_form = f"<form method='post' action='/admin/detectors/{_e(name)}/policy' class='inline-form policy-form'><input name='version' value='{_e(policy_version)}' maxlength='80' aria-label='إصدار سياسة {_e(name)}'><input name='rollout_percent' type='number' min='0' max='100' step='1' value='{_e(rollout_percent)}' aria-label='نسبة تفعيل {_e(name)}'><button class='button ghost' type='submit'>حفظ السياسة</button></form>"
        policy_html = f"<div class='policy-summary'><code>{_e(policy_version)}</code><span class='status-pill {'warning' if int(rollout_percent) < 100 else 'success'}'>Canary {_e(rollout_percent)}%</span></div>{rollout_form}"
        history = item.get("recent_changes", []) or []
        history_rows = []
        for change in history:
            change_id = _e(change.get("id"))
            change_action = _e(change.get("action") or "change")
            changed_by = _e(change.get("changed_by") or "system")
            changed_at = _e(change.get("changed_at") or "")
            csrf_value = _e(csrf_token or "")
            history_rows.append(
                f"<li><span>{change_action}</span><small>{changed_by} · {changed_at}</small>"
                f"<form method='post' action='/admin/detectors/changes/{change_id}/rollback' class='inline-form'>"
                f"<input type='hidden' name='csrf_token' value='{csrf_value}'><button class='button tiny ghost' type='submit'>تراجع</button></form></li>"
            )
        history_html = "<details class='detector-history'><summary>سجل التغييرات</summary><ul>" + "".join(history_rows or ["<li><small>لا توجد تغييرات مسجلة</small></li>"]) + "</ul></details>"
        rows += f"<tr><td><strong>{_e(name)}</strong>{history_html}</td><td>{_status(enabled, 'مفعّل' if enabled else 'معطّل', tone)}</td><td><span class='mode-pill {mode_tone}'>{mode_label}</span></td><td>{policy_html}</td><td>{_e(item.get('activity_count', 0))}</td><td>{_e(item.get('health') or item.get('status') or 'ready')}</td><td><div class='table-actions'><form method='post' action='/admin/detectors/{_e(name)}/toggle' class='inline-form'><input type='hidden' name='action' value='{action}'><button class='button {'danger' if enabled else 'success'}' type='submit'>{label} · {action.title()}</button></form>{mode_form}</div></td></tr>"
    content = _heading("إدارة محركات الكشف", "Detectors", "تحكم في حالة المحركات، وإصدارات السياسات، ونسبة التفعيل التدريجي دون تعديل الشيفرة.")
    content += _card("حالة المحركات", "Detector Status", _table(["المحرك", "الحالة", "الوضع", "السياسة · Canary", "النشاط", "الصحة", "الإجراء"], rows, 7, "لا توجد محركات مسجلة."), "Monitor يسجل الأدلة ويتيح المرور، بينما Enforce يطبق القرار التنفيذي. يمكن نشر السياسة تدريجيًا من 0 إلى 100% مع توثيق كل تغيير وإتاحة التراجع عنه.")
    return _render_layout(title="محركات الكشف", active_page="detectors", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)


def _iter_bans(value: object) -> list[tuple[str, object]]:
    if isinstance(value, dict):
        return [(str(key), item) for key, item in value.items()]
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        result = []
        for item in value:
            if isinstance(item, dict):
                result.append((str(item.get("ip") or item.get("address") or ""), item.get("expires_at") or item.get("until") or ""))
            else:
                result.append((str(item), ""))
        return result
    return []


def render_bans_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    banned = _iter_bans(model.get("banned_ips", {}))
    rows = "".join(f"<tr><td><code>{_e(ip)}</code></td><td>{_e(expires)}</td><td><form method='post' action='/admin/bans/unban' class='inline-form'><input type='hidden' name='ip' value='{_e(ip)}'><button class='button danger' type='submit'>إلغاء الحظر · Unban</button></form></td></tr>" for ip, expires in banned)
    recent = model.get("recent_ban_events", [])
    event_rows = "".join(f"<tr><td>{_e(item.get('timestamp'))}</td><td><code>{_e(item.get('ip'))}</code></td><td>{_e(item.get('type'))}</td><td>{_e(item.get('reason') or item.get('message'))}</td></tr>" for item in recent)
    content = _heading("الحظر والاستجابة", "Bans", "راجع العناوين المحظورة وأعد ضبط حالتها مع الاحتفاظ بسجل الأحداث.")
    content += "<section class='grid grid-2'>"
    content += _card("العناوين المحظورة حاليًا", "Active Bans", _table(["العنوان", "ينتهي في", "الإجراء"], rows, 3, "لا توجد عناوين محظورة حاليًا."))
    content += _card("أحداث الحظر الأخيرة", "Recent Ban Events", _table(["الوقت", "العنوان", "النوع", "التفاصيل"], event_rows, 4, "لا توجد أحداث حظر بعد."))
    content += "</section>"
    return _render_layout(title="الحظر", active_page="bans", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)


def render_settings_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    cfg = model.get("settings", {})
    llm = cfg.get("LLM", {}) or {}
    telegram = cfg.get("TELEGRAM", {}) or {}
    sensitive_paths = model.get("sensitive_paths", {})
    if isinstance(sensitive_paths, dict):
        path_items = list(sensitive_paths.items())
    else:
        path_items = [(str(item), "") for item in sensitive_paths] if isinstance(sensitive_paths, Iterable) and not isinstance(sensitive_paths, (str, bytes)) else []
    path_rows = "".join(f"<tr><td><code>{_e(path)}</code></td><td>{_e(score)}</td><td><form method='post' action='/admin/settings/sensitive-paths/remove' class='inline-form'><input type='hidden' name='path' value='{_e(path)}'><button class='button danger' type='submit'>حذف · Remove</button></form></td></tr>" for path, score in path_items)
    runtime_form = f"""<form method='post' action='/admin/settings/runtime/save'>
      <div class='form-grid'><div class='field'><label for='ban_time'>مدة الحظر بالثواني</label><input id='ban_time' name='ban_time' type='number' min='1' value='{_e(cfg.get('BAN_TIME', 60))}'></div>
      <div class='field'><label for='request_limit'>حد الطلبات</label><input id='request_limit' name='request_limit' type='number' min='1' value='{_e(cfg.get('REQUEST_LIMIT', 20))}'></div>
      <div class='field'><label for='time_window'>نافذة القياس بالثواني</label><input id='time_window' name='time_window' type='number' min='1' value='{_e(cfg.get('TIME_WINDOW', 10))}'></div>
      <div class='field'><span>Prometheus</span><label class='checkbox'>{_form_bool('prometheus_metrics_public', cfg.get('PROMETHEUS_METRICS_PUBLIC'))} كشف المقاييس العامة · Public metrics</label></div></div>
      <div class='actions'><button class='button success' type='submit'>حفظ إعدادات التشغيل · Save Runtime</button></div></form>"""
    telegram_form = f"""<form method='post' action='/admin/settings/telegram/save'>
      <div class='form-grid'><div class='field'><label>رمز البوت</label><input name='bot_token' type='password' placeholder='{_e(telegram.get('bot_token_masked') or 'اتركه فارغًا للإبقاء على القيمة')}' autocomplete='new-password'></div>
      <div class='field'><label>معرف المحادثة</label><input name='chat_id' value='{_e(telegram.get('chat_id_masked') or '')}'></div>
      <div class='field'><label>الحد الأقصى للرسالة</label><input name='message_max_length' type='number' min='200' value='{_e(telegram.get('message_max_length', 1800))}'></div>
      <div class='field'><span>الحالة</span><label class='checkbox'>{_form_bool('enabled', telegram.get('enabled'))} تفعيل التنبيهات · Enable alerts</label></div>
      <div class='field full'><label class='checkbox'>{_form_bool('notify_on_blocked', telegram.get('notify_on_blocked'))} إشعار عند الحظر</label><label class='checkbox'>{_form_bool('notify_on_suspicious', telegram.get('notify_on_suspicious'))} إشعار عند الاشتباه</label><label class='checkbox'>{_form_bool('notify_on_llm_gated_block', telegram.get('notify_on_llm_gated_block'))} إشعار عند قرار LLM المحمي</label></div></div>
      <div class='actions'><button class='button success' type='submit'>حفظ إعدادات Telegram</button></div></form>"""
    llm_form = f"""<form method='post' action='/admin/settings/llm/save'>
      <div class='form-grid'><div class='field'><label>المزوّد</label><select name='provider'><option value='ollama'{' selected' if llm.get('provider') == 'ollama' else ''}>Ollama محلي</option><option value='deepseek'{' selected' if llm.get('provider') == 'deepseek' else ''}>DeepSeek API</option></select></div>
      <div class='field'><label>النموذج</label><input name='model_name' value='{_e(llm.get('model_name') or llm.get('model') or '')}'></div>
      <div class='field'><label>وضع القرار</label><select name='mode'>{''.join(f"<option value='{mode}'{' selected' if llm.get('mode') == mode else ''}>{mode}</option>" for mode in ('advisory','shadow','gated_block'))}</select></div>
      <div class='field'><label>درجة الثقة الدنيا</label><input name='min_confidence' type='number' min='0' max='1' step='0.01' value='{_e(llm.get('min_confidence', 0.92))}'></div>
      <div class='field'><label>المهلة بالثواني</label><input name='timeout_seconds' type='number' min='1' step='0.5' value='{_e(llm.get('timeout_seconds', 30))}'></div>
      <div class='field'><label>أنواع الأحداث المؤهلة</label><input name='eligible_event_types' value='{_e(','.join(llm.get('eligible_event_types', [])))}'></div>
      <div class='field full'><label>عنوان Ollama</label><input name='ollama_base_url' value='{_e(llm.get('base_url') or '')}'></div>
      <div class='field'><label class='checkbox'>{_form_bool('enabled', llm.get('enabled'))} تفعيل المراجعة</label><label class='checkbox'>{_form_bool('blocking_enabled', llm.get('blocking_enabled'))} السماح بالمنع المحمي</label></div>
      <div class='field'><label class='checkbox'>{_form_bool('require_corroboration', llm.get('require_corroboration'))} طلب تأكيد من كاشف آخر</label></div>
      <div class='field'><label>عدد إشارات التأكيد</label><input name='min_corroborating_signals' type='number' min='0' value='{_e(llm.get('min_corroborating_signals', 1))}'></div>
      <div class='field'><label>مفتاح DeepSeek</label><input name='api_key' type='password' placeholder='{_e(llm.get('api_key_masked') or 'اتركه فارغًا للإبقاء على القيمة')}' autocomplete='new-password'></div></div>
      <div class='actions'><button class='button success' type='submit'>حفظ إعدادات LLM</button></div></form>"""
    path_form = "<form method='post' action='/admin/settings/sensitive-paths'><div class='form-grid'><div class='field'><label>المسار</label><input name='path' placeholder='/admin/export'></div><div class='field'><label>درجة الحساسية</label><input name='score' type='number' min='1' value='10'></div></div><div class='actions'><button class='button' type='submit'>إضافة مسار حساس</button></div></form>"

    content = _heading("إعدادات التشغيل والحماية", "Settings", "حدّث القيم التشغيلية والتكاملات مع إبقاء الأسرار مقنّعة في الواجهة.")
    content += "<section class='grid grid-2'>"
    content += _card("إعدادات التشغيل", "Runtime Settings", runtime_form, "تؤثر مباشرة في معدل الطلبات ونافذة الحظر.")
    content += _card("تنبيهات Telegram", "Telegram Alerts", telegram_form, "يستمر مسار المرور حتى عند تعذر التسليم.")
    content += _card("Guarded LLM Settings", "Guarded LLM Settings", llm_form, "مراجعة اختيارية لا تستبدل قواعد الكشف الأساسية.")
    content += _card("المسارات الحساسة", "Sensitive Paths", path_form + _table(["المسار", "الدرجة", "الإجراء"], path_rows, 3, "لا توجد مسارات حساسة مخصصة."))
    content += "</section>"
    return _render_layout(title="الإعدادات", active_page="settings", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)


def render_observability_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    summary = model.get("summary", {})
    overview = summary.get("overview", {})
    metrics = model.get("metrics_payload", {})
    metrics_snapshot = metrics.get("snapshot", {}) if isinstance(metrics, dict) else {}
    latency = metrics_snapshot.get("latency", {}) if isinstance(metrics_snapshot, dict) else {}
    llm = model.get("llm_settings", {})
    telegram = model.get("telegram_settings", {})
    llm_rows = "".join(f"<tr><td>{_e(item.get('timestamp'))}</td><td>{_e(item.get('decision') or item.get('action'))}</td><td>{_e(item.get('source'))}</td><td>{_e(item.get('enforced'))}</td></tr>" for item in model.get("recent_llm_decisions", []))
    telegram_rows = "".join(f"<tr><td>{_e(item.get('timestamp'))}</td><td>{_e(item.get('status'))}</td><td>{_e(item.get('source'))}</td><td>{_e(item.get('message') or item.get('error'))}</td></tr>" for item in model.get("recent_telegram_alerts", []))
    endpoints = model.get("prometheus_paths", {})
    content = _heading("الرصد والتشخيص", "Observability", "مقاييس، حالات التكامل، وسجل القرارات الحديثة في مكان واحد.")
    content += "<section class='grid grid-4'>" + _metric_card("الطلبات", "Requests", overview.get("total_traffic", 0), "primary") + _metric_card("P95 زمن الاستجابة", "P95 Latency", f"{latency.get('p95_ms', 0)} ms", "warning", f"المتوسط {latency.get('avg_ms', 0)} ms · P50 {latency.get('p50_ms', 0)} ms") + _metric_card("حالة LLM", "LLM Review", "ON" if _truthy(llm.get("review_enabled")) else "OFF", "success" if _truthy(llm.get("review_enabled")) else "warning") + _metric_card("Telegram", "Delivery", "ON" if _truthy(telegram.get("delivery_enabled")) else "OFF", "success" if _truthy(telegram.get("delivery_enabled")) else "warning") + "</section>"
    content += "<section class='grid grid-2'>"
    content += _card("مصادر Prometheus", "Prometheus", f"<div class='kv-list'><div class='kv'><span>المصدر الإداري</span><strong><code>{_e(endpoints.get('admin'))}</code></strong></div><div class='kv'><span>المصدر العام</span><strong><code>{_e(endpoints.get('public'))}</code></strong></div></div><form method='post' action='/admin/observability/reset'><div class='actions'><button class='button danger' type='submit'>تصفير المقاييس</button></div></form>")
    content += _card("الحالة التقنية", "Runtime Snapshot", f"<pre>{_e(_j({'llm': llm, 'telegram': telegram, 'metrics': metrics}))}</pre>")
    content += "</section><section class='grid grid-2'>"
    content += _card("قرارات LLM الأخيرة", "Recent LLM Decisions", _table(["الوقت", "القرار", "المصدر", "منفّذ"], llm_rows, 4, "لا توجد قرارات LLM مسجلة."))
    content += _card("تسليم Telegram الأخير", "Recent Telegram Delivery", _table(["الوقت", "الحالة", "المصدر", "التفاصيل"], telegram_rows, 4, "لا توجد عمليات تسليم مسجلة."))
    content += "</section>"
    return _render_layout(title="المراقبة", active_page="observability", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)


def render_users_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    users = model.get("users", [])
    role_labels = {"owner": "مالك النظام", "analyst": "محلل أمني", "viewer": "قارئ فقط"}
    rows = ""
    for user in users:
        username = str(user.get("username", ""))
        active = _truthy(user.get("is_active"))
        status = _status(active, "مفعّل" if active else "معطّل", "success" if active else "danger")
        action = "false" if active else "true"
        label = "تعطيل" if active else "تفعيل"
        button_class = "danger" if active else "success"
        action_form = f"<form method='post' action='/admin/users/{_e(username)}/active' class='inline-form'><input type='hidden' name='active' value='{action}'><button class='button {button_class}' type='submit'>{label} · {'Disable' if active else 'Enable'}</button></form>"
        rows += f"<tr><td><strong>{_e(username)}</strong></td><td><span class='role-pill'>{_e(role_labels.get(user.get('role'), user.get('role', 'viewer')))}</span><small>{_e(user.get('role'))}</small></td><td>{status}</td><td>{_e(user.get('last_login_at') or 'لم يسجل دخولًا بعد')}</td><td>{_e(user.get('created_at'))}</td><td>{action_form}</td></tr>"
    create_form = """<form method='post' action='/admin/users/create'>
      <div class='form-grid'><div class='field'><label for='username'>اسم المستخدم</label><input id='username' name='username' minlength='3' maxlength='64' required autocomplete='username' placeholder='security-analyst'></div>
      <div class='field'><label for='password'>كلمة المرور المؤقتة</label><input id='password' name='password' type='password' minlength='12' required autocomplete='new-password' placeholder='12 حرفًا على الأقل'></div>
      <div class='field'><label for='role'>الدور</label><select id='role' name='role'><option value='viewer'>قارئ فقط · viewer</option><option value='analyst'>محلل أمني · analyst</option><option value='owner'>مالك النظام · owner</option></select></div></div>
      <div class='actions'><button class='button success' type='submit'>إنشاء المستخدم · Create User</button></div></form>"""
    content = _heading("المستخدمون والصلاحيات", "Users & RBAC", "أدر حسابات لوحة التحكم دون عرض كلمات المرور أو الأسرار.")
    content += "<section class='grid grid-2'>"
    content += _card("إضافة حساب إداري", "Create Admin User", create_form, "تُخزّن كلمة المرور بصيغة hash ولا تُعرض لاحقًا.")
    content += _card("سياسة الأدوار", "Role Policy", "<div class='policy-list'><div><strong>مالك النظام · owner</strong><span>كل الصلاحيات بما فيها إدارة المستخدمين.</span></div><div><strong>محلل أمني · analyst</strong><span>قراءة السجلات وتعديل إجراءات الحماية.</span></div><div><strong>قارئ فقط · viewer</strong><span>قراءة اللوحات دون تغيير الحالة.</span></div></div>", "يتم تطبيق الصلاحيات على الخادم لا على الواجهة فقط.")
    content += "</section>"
    content += _card("الحسابات المسجلة", "Admin Accounts", _table(["المستخدم", "الدور", "الحالة", "آخر دخول", "تاريخ الإنشاء", "الإجراء"], rows, 6, "لا توجد حسابات إضافية."), "تعطيل الحساب يلغي جلساته النشطة فورًا.")
    return _render_layout(title="المستخدمون والصلاحيات", active_page="users", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)


def render_audit_page(model: dict, current_user: str, notice: str | None = None, csrf_token: str | None = None) -> str:
    rows = "".join(f"<tr><td>{_e(item.get('timestamp'))}</td><td>{_e(item.get('actor') or item.get('username'))}</td><td>{_e(item.get('action') or item.get('type'))}</td><td>{_status(item.get('success', True), 'نجاح' if _truthy(item.get('success', True)) else 'فشل', 'success' if _truthy(item.get('success', True)) else 'danger')}</td><td><details><summary>التفاصيل</summary><pre>{_e(_j(item.get('details', item.get('message', ''))))}</pre></details></td></tr>" for item in model.get("audit_events", []))
    content = _heading("سجل العمليات الإدارية", "Audit Logs", "أثر قابل للمراجعة لتغييرات الإعدادات وقرارات الحماية الحساسة.")
    content += _card("آخر العمليات", "Audit Trail", _table(["الوقت", "المنفّذ", "الإجراء", "الحالة", "التفاصيل"], rows, 5, "لا توجد سجلات تدقيق بعد."))
    return _render_layout(title="سجل التدقيق", active_page="audit", current_user=current_user, content=content, notice=notice, csrf_token=csrf_token)
