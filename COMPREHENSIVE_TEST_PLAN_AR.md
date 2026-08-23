# خطة الاختبارات الشاملة لمشروع WAF

## 1. الهدف ونطاق الاختبار

يهدف هذا الملف إلى توحيد جميع اختبارات مشروع **Web Application Firewall** من الجوانب البرمجية والأمنية والشبكية والأدائية والتشغيلية. يجب تنفيذ الاختبارات على بيئة اختبار أو staging أولًا، وعدم إرسال حمولات هجومية حقيقية إلى أنظمة إنتاج أو أطراف لا تملك تصريحًا لاختبارها.

> **قاعدة القبول الأساسية:** لا تُعتبر النسخة جاهزة للإنتاج إذا فشل اختبار واحد حرج، أو ظهر انهيار غير معالج، أو أصبحت لوحة الإدارة مكشوفة خارج شبكة الإدارة، أو تسرب سر أو بيانات حساسة إلى السجلات.

## 2. متطلبات البيئة

| العنصر | المتطلب |
|---|---|
| Python | الإصدار 3.11 أو أحدث |
| الاختبارات | `pytest` و`pytest-asyncio` حسب `requirements.txt` |
| Redis | مطلوب للدقة الكاملة للكاشفات الحالة والحظر؛ غيابه يشغل وضعًا متدهورًا |
| قاعدة البيانات | SQLite قابلة للكتابة مع WAL |
| الشبكة | بيئة staging مع backend تجريبي أو backend مصرح به |
| الأدوات الأمنية الاختيارية | `bandit` و`pip-audit` |
| الحاويات | Docker وDocker Compose عند استخدام المسار الحاوي |

## 3. تشغيل الاختبارات الكاملة

### Linux وmacOS

```bash
cd /path/to/waf-audit
source venv/bin/activate
PYTHONPATH=. pytest -q
```

### Windows PowerShell

```powershell
Set-Location "C:\path\to\waf-audit"
.\venv\Scripts\Activate.ps1
$env:PYTHONPATH="."
python -m pytest -q
```

### النتيجة المتوقعة للنسخة المحصنة

```text
76 passed
```

للحصول على تفاصيل كل حالة:

```bash
PYTHONPATH=. pytest -vv
```

لإيقاف الاختبار عند أول فشل:

```bash
PYTHONPATH=. pytest -x -vv
```

## 4. الاختبارات الوظيفية والوحداتية

تتحقق هذه المجموعة من أن الوحدات الأساسية تعمل وفق العقود البرمجية دون الاعتماد على خدمات خارجية غير ضرورية.

| المجال | ملفات الاختبار الحالية | ما يجب التحقق منه |
|---|---|---|
| محرك الكاشفات | `test_detector_engine.py` | بناء سياق الطلب، تشغيل الكاشفات، تجميع النتائج، وتحديد القرار |
| دقة القواعد | `test_detector_precision.py` | اكتشاف الحالات الخطرة وتقليل الإيجابيات الكاذبة |
| دورة حياة القواعد | `test_rule_lifecycle.py` | التفعيل والتعطيل والتغيير والتراجع وتسجيل الأثر |
| سياسة الكاشفات | `test_policy_engine.py` | الإصدار، rollout الحتمي، canary، والتطبيق بعد كل كاشف |
| سجل التغييرات | `test_detector_change_log.py` | التسجيل، rollback، RBAC، وCSRF |
| الميزات الاحترافية | `test_pro_features.py` | وظائف المؤسسة والخصائص الموسعة |
| التغذية الراجعة | `test_feedback.py` | true positive وfalse positive وneeds review |

أمر تشغيل المجموعة:

```bash
PYTHONPATH=. pytest -q \
  tests/test_detector_engine.py \
  tests/test_detector_precision.py \
  tests/test_rule_lifecycle.py \
  tests/test_policy_engine.py \
  tests/test_detector_change_log.py \
  tests/test_pro_features.py \
  tests/test_feedback.py
```

**معيار النجاح:** لا توجد نتائج غير متوقعة، ولا يتغير قرار الحظر بسبب اختلاف ترتيب غير حتمي للكاشفات أو rollout.

## 5. اختبارات المصادقة والهوية والصلاحيات

تتحقق هذه الاختبارات من أن كلمة المرور والجلسة والرموز والصلاحيات لا يمكن تجاوزها بسهولة.

| المجال | الملف | حالات التحقق |
|---|---|---|
| المصادقة الإدارية | `test_runtime_and_admin.py` | دخول صحيح، كلمة مرور خاطئة، جلسة منتهية، وإبطال الجلسة |
| الصفحات الإدارية | `test_admin_pages.py` | الوصول للصفحات، redirect، الصلاحيات، والنماذج |
| TOTP | `test_totp.py` | رمز صحيح، رمز منتهي، انحراف زمني، وسر غير صالح |
| التدقيق الأمني | `test_security_audit.py` | hashing، CSRF، الرؤوس، التنقيح، وعدم تسريب الأسرار |
| RBAC | الاختبارات الإدارية | owner وanalyst وviewer ومنع التصعيد الأفقي والرأسي |

```bash
PYTHONPATH=. pytest -q \
  tests/test_runtime_and_admin.py \
  tests/test_admin_pages.py \
  tests/test_totp.py \
  tests/test_security_audit.py
```

**معايير النجاح:**

1. لا يمكن الوصول إلى مسار محمي دون جلسة صحيحة.
2. لا يمكن استخدام جلسة بعد إبطالها أو انتهاء TTL.
3. كل تغيير حالة يتطلب POST وCSRF وصلاحية مناسبة.
4. لا يظهر password أو session secret أو token في الاستجابة أو سجل التدقيق.
5. لا يستطيع viewer تنفيذ عملية مخصصة لـ owner أو analyst.

## 6. اختبارات عزل شبكة الإدارة

هذه المجموعة حاسمة لمنع الوصول إلى لوحة WAF من داخل الشبكة أو خارجها دون تصريح.

| الحالة | الإعداد أو السيناريو | النتيجة المطلوبة |
|---|---|---|
| loopback | `127.0.0.1` أو `::1` | يسمح بالوصول المحلي وفق المصادقة |
| peer خارجي | عنوان غير موجود في allowlist | رفض مبكر، عادة `404` غير كاشية |
| CIDR غير مطابق | شبكة خارج `ADMIN_ALLOWED_CIDRS` | رفض |
| Forwarded مزور | إرسال `X-Forwarded-For` من عميل غير موثوق | تجاهل الرأس ورفض الطلب |
| proxy موثوق | proxy موجود في `ADMIN_TRUSTED_PROXY_CIDRS` ويستبدل الرأس | قبول العنوان الأصلي بعد تحقق CIDR |
| fail-closed | وصول بعيد مع HTTPS أو TOTP غير مفعّل | رفض وعدم فتح استثناء تلقائي |
| Docker binding | `WAF_BIND_ADDRESS=127.0.0.1` | لا يظهر المنفذ على `0.0.0.0` |
| OpenAPI | `/docs` و`/redoc` و`/openapi.json` | مغلقة افتراضيًا |

```bash
PYTHONPATH=. pytest -q tests/test_admin_network_security.py
```

فحص الربط في Linux:

```bash
ss -lntp | grep 8000
```

فحص الربط في Windows:

```powershell
netstat -ano | Select-String ":8000"
```

**معيار النجاح:** لوحة الإدارة لا تكون خدمة عامة بمجرد تشغيل WAF، ولا يكفي تزوير عنوان عبر `X-Forwarded-For` لتجاوز السياسة.

## 7. اختبارات الكاشفات وFuzzing

تختبر هذه المجموعة قدرة المحرك على التعامل مع مدخلات غريبة أو طويلة أو متعددة اللغات دون انهيار أو تسريب أو قرار غير منضبط.

```bash
PYTHONPATH=. pytest -q \
  tests/test_detector_fuzzing.py \
  tests/test_detector_precision.py \
  tests/test_detector_engine.py
```

يجب أن تشمل الاختبارات، بحسب عقد المشروع:

- Unicode وRTL والرموز المركبة.
- رؤوس HTTP ناقصة أو مكررة أو ذات مسافات غير عادية.
- مسارات طويلة جدًا ومدخلات فارغة.
- JSON غير صحيح وcontent types متضاربة.
- URL encoding وdouble encoding وnull bytes.
- قيم query وcookie وauthorization منقحة.
- تكرار الطلبات وعدم اختلاف النتيجة بسبب حالة عالمية غير مقصودة.

**معايير النجاح:** لا توجد exception غير معالجة، والمخرجات تلتزم بالمخطط المتوقع، ولا تُطبع المدخلات الحساسة في السجل.

## 8. اختبارات التكامل وEnd-to-End

تتحقق هذه المجموعة من مرور الطلب عبر التطبيق والوكيل والbackend وقاعدة البيانات والقرار النهائي.

```bash
PYTHONPATH=. pytest -q \
  tests/test_e2e_app.py \
  tests/test_runtime_and_admin.py
```

ويجب اختبار الحالات التالية على staging:

| الحالة | النتيجة |
|---|---|
| طلب سليم | يصل إلى backend ويعود برد صحيح |
| طلب مشبوه | يسجل finding ويُحظر أو يراقب وفق السياسة |
| backend متوقف | استجابة فشل مضبوطة دون traceback أو تسريب داخلي |
| Redis متوقف | وضع متدهور واضح دون انهيار العملية |
| body أكبر من الحد | رفض مضبوط وفق `MAX_BODY_BYTES` |
| timeout upstream | لا ينتظر WAF بلا حد ولا يعلق العامل |
| مهمة Telegram/LLM فاشلة | لا تغير قرار الحماية ولا تمنع الرد |

## 9. اختبارات الإدارة وسجل التدقيق

```bash
PYTHONPATH=. pytest -q \
  tests/test_admin_pages.py \
  tests/test_detector_change_log.py \
  tests/test_feedback.py \
  tests/test_observability.py
```

يجب التحقق من أن كل عملية حساسة تسجل actor وrole وsession ID وsource IP والنتيجة، وأن rollback لا يعيد إعدادًا غير مصرح به ولا يمحو الأثر السابق.

## 10. اختبارات LLM وTelegram والتكاملات الجانبية

```bash
PYTHONPATH=. pytest -q \
  tests/test_llm_policy.py \
  tests/test_telegram_alerts.py \
  tests/test_background_tasks.py
```

يجب أن تثبت الاختبارات أن:

- وضع `advisory` لا يحظر وحده.
- وضع `shadow` يسجل القرار ولا يفرضه.
- `gated_block` لا يفرض حظرًا إلا بعد تحقق الحواجز.
- timeout أو مخرجات LLM غير الصالحة لا تكسر مسار الحماية.
- فشل Telegram لا يؤخر القرار ولا يسقط الطلب.
- الأسرار والرموز تُنقح قبل إرسال التقرير.
- تراكم المهام الخلفية محدود ومراقب.

## 11. اختبارات الأداء والحدود

```bash
PYTHONPATH=. pytest -q \
  tests/test_performance_guards.py \
  tests/test_observability.py
```

تشمل المراجعة:

| المجال | ما يجب قياسه |
|---|---|
| زمن الاستجابة | المتوسط وP50 وP95 |
| الذاكرة | عدم نمو الذاكرة مع تكرار الطلبات |
| SQLite | WAL والفهارس وعدم وجود قفل دائم |
| Redis | زمن القراءة والكتابة وفشل الاتصال |
| cardinality | ألا تتضخم مسارات المقاييس بلا حد |
| الطوابير | ألا تتراكم المهام الخلفية دون سقف |
| الجسم | تطبيق `MAX_BODY_BYTES` قبل استهلاك الذاكرة |

**معيار النجاح:** لا يؤدي ضغط معتدل أو فشل خدمة جانبية إلى توقف مسار الحماية أو نمو غير محدود للذاكرة والطوابير.

## 12. اختبارات Chaos والاعتمادية

يجب تنفيذها على staging فقط وبنافذة مراقبة، وتشمل إيقاف Redis، إيقاف backend، تأخير upstream، فشل Telegram، فشل LLM، وقطع اتصال قاعدة البيانات التجريبية.

```bash
PYTHONPATH=. pytest -q tests/test_background_tasks.py
```

يمكن اختبار Docker دون حذف البيانات:

```bash
docker compose stop redis
# راقب أن WAF يدخل degraded mode ولا ينهار

docker compose start redis
```

**معيار النجاح:** العطل الجانبي يُحتوى، ويظهر في observability، ولا يؤدي إلى فتح وصول إداري أو تغيير غير مقصود في قرار الحظر.

## 13. التحليل الساكن وفحص الاعتماديات

### compileall

```bash
python3 -m compileall -q waf
```

### Bandit

```bash
bandit -r waf -ll -q
```

إذا لم يكن مثبتًا:

```bash
python -m pip install bandit
```

### pip-audit

```bash
pip-audit -r requirements.txt
```

إذا لم يكن مثبتًا:

```bash
python -m pip install pip-audit
```

يجب مراجعة كل نتيجة، وعدم اعتبار غياب الأداة نجاحًا أمنيًا. في CI اجعل الأدوات إلزامية:

```bash
REQUIRE_SECURITY_TOOLS=1 ./scripts/ci_guard.sh
```

## 14. اختبارات JavaScript والواجهة

افحص ملفات JavaScript المضمنة أو المنفصلة بحسب بيئة Node المتاحة. مثال عام:

```bash
find waf -type f -name '*.js' -print0 | \
  xargs -0 -r -n1 node --check
```

اختبر يدويًا في المتصفح:

- تسجيل الدخول وتسجيل الخروج.
- انتهاء الجلسة وإعادة التوجيه.
- رسائل النجاح والفشل دون كشف تفاصيل داخلية.
- النماذج المحمية بـ CSRF.
- صلاحيات owner وanalyst وviewer.
- العرض العربي RTL والعرض الإنجليزي إن كان مفعّلًا.
- عدم ظهور الأسرار في HTML أو DevTools أو سجلات المتصفح.

## 15. اختبارات Docker وسلامة الحزمة

```bash
docker compose config

docker compose build --no-cache
docker compose up -d
docker compose ps

docker compose exec waf python -m pytest -q
```

تحقق من أن الحزمة لا تحتوي أسرارًا أو بيانات تشغيلية:

```bash
unzip -l waf-pro-policy-engine-hardened.zip
unzip -tq waf-pro-policy-engine-hardened.zip
```

يجب ألا توجد ملفات `.env` الفعلية أو قواعد SQLite التشغيلية أو `__pycache__` أو ملفات `.pyc`.

## 16. اختبار السجلات وعدم تسريب البيانات

ابحث عن أنماط حساسة في سجل التشغيل بعد تنفيذ اختبارات آمنة:

```bash
grep -RniE 'password|session_secret|api_key|bot_token|authorization' \
  waf/logs 2>/dev/null || true
```

وجود أسماء الحقول في كود أو إعدادات عامة ليس تسريبًا بذاته؛ الخطر هو ظهور **قيم الأسرار الفعلية**.

## 17. بوابة التنفيذ النهائية

نفّذ الأوامر التالية بالترتيب:

```bash
cd /path/to/waf-audit
source venv/bin/activate

python3 -m compileall -q waf
PYTHONPATH=. pytest -q
bandit -r waf -ll -q
pip-audit -r requirements.txt
./scripts/ci_guard.sh
```

وعند استخدام CI:

```bash
CI=true REQUIRE_SECURITY_TOOLS=1 ./scripts/ci_guard.sh
```

## 18. سجل نتيجة الاختبار

استخدم الجدول التالي في كل إصدار:

| التاريخ | الإصدار | الاختبارات | Bandit | pip-audit | عزل الإدارة | Docker | الملاحظات |
|---|---|---:|---|---|---|---|---|
| YYYY-MM-DD | الإصدار | 0/0 | PASS/FAIL | PASS/FAIL | PASS/FAIL | PASS/FAIL | اكتب الملاحظات |

## 19. تعريف الجاهزية للإنتاج

يُعد WAF جاهزًا فقط عندما تكون اختبارات الوحدة والتكامل والأمن والشبكة والأداء وDocker ناجحة، ويكون منفذ الإدارة مربوطًا محليًا أو خلف TLS وVPN، وتكون `ADMIN_ALLOWED_CIDRS` ضيقة، وTOTP مفعّلًا للوصول البعيد، ولا توجد أسرار في الحزمة أو السجلات، وتتم مراقبة `/admin/audit` و`/admin/observability/view` بعد النشر.

> نجاح الاختبارات الآلية دليل مهم على سلامة السلوك المتوقع، لكنه لا يغني عن جدار ناري فعلي، TLS صحيح، إدارة أسرار، ومراجعة اختبار اختراق مصرح بها قبل تعريض الخدمة للإنترنت.
