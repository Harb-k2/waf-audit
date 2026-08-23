# دليل تثبيت وتشغيل WAF Pro

## 1. اختيار طريقة التشغيل

الطريقة الموصى بها للتشغيل المؤسسي هي **Docker Compose** لأنها تشغّل WAF وRedis وتجهز التخزين الدائم وفحوص الصحة تلقائيًا. أما التثبيت المباشر عبر Python فهو مناسب للتطوير أو التشغيل المحلي عندما لا تريد استخدام Docker.

| الحالة | الطريقة المناسبة |
|---|---|
| Linux أو Windows أو macOS مع Docker | Docker Compose |
| تطوير محلي واختبار الكود | Python virtualenv |
| وصول إداري عن بُعد | WAF خلف TLS reverse proxy أو VPN، وليس منفذًا عامًا مباشرًا |

> **تحذير أمني:** لا تجعل لوحة الإدارة مكشوفة على الإنترنت مباشرة. الإعداد الآمن الافتراضي يربط المنفذ على `127.0.0.1`، ويمنع مسارات `/admin/*` من المصادر غير المسموحة.

## 2. فك ضغط المشروع

بعد تنزيل الملف `waf-pro-policy-engine-hardened.zip`، فك الضغط في مجلد مناسب.

### Linux وmacOS

```bash
mkdir -p ~/waf
unzip waf-pro-policy-engine-hardened.zip -d ~/waf
cd ~/waf/waf-audit
```

### Windows PowerShell

```powershell
New-Item -ItemType Directory -Force "$HOME\waf" | Out-Null
Expand-Archive -Path .\waf-pro-policy-engine-hardened.zip -DestinationPath "$HOME\waf" -Force
Set-Location "$HOME\waf\waf-audit"
```

إذا كان اسم الملف أو المجلد مختلفًا، استخدم المسار الفعلي بعد فك الضغط.

## 3. التشغيل الموصى به عبر Docker Compose

### Linux

ثبّت Docker Engine وDocker Compose Plugin من مستودع Docker الرسمي، ثم تحقق من التثبيت:

```bash
docker --version
docker compose version
```

### Windows وmacOS

ثبّت Docker Desktop، ثم افتح PowerShell في Windows أو Terminal في macOS وتحقق من:

```bash
docker --version
docker compose version
```

### إعداد البيئة

انسخ ملف البيئة النموذجي:

```bash
cp .env.example .env
```

في Windows PowerShell استخدم:

```powershell
Copy-Item .env.example .env
```

افتح `.env` وعدّل القيم الأساسية على الأقل:

```dotenv
TARGET_URL=http://mock-backend:42001
WAF_PORT=8000
WAF_BIND_ADDRESS=127.0.0.1
ADMIN_USERNAME=admin
ADMIN_PASSWORD=ضع-كلمة-مرور-قوية-وفريدة-هنا
ADMIN_SESSION_SECRET=ضع-سرًا-عشوائيًا-طويلًا-هنا
ADMIN_ALLOWED_CIDRS=127.0.0.1/32,::1/128
ADMIN_TRUSTED_PROXY_CIDRS=
ADMIN_SESSION_SECURE=false
ADMIN_TOTP_REQUIRED=false
PROMETHEUS_METRICS_PUBLIC=false
```

القيمتان `ADMIN_SESSION_SECURE=false` و`ADMIN_TOTP_REQUIRED=false` مناسبتان فقط للتجربة المحلية عبر HTTP على `127.0.0.1`. لا تستخدمهما للوصول البعيد أو الإنتاج.

لتوليد سر جلسة عشوائي في Linux أو macOS:

```bash
openssl rand -hex 32
```

وفي PowerShell يمكن استخدام:

```powershell
[Convert]::ToHexString((1..32 | ForEach-Object { Get-Random -Maximum 256 }))
```

استبدل قيمة `ADMIN_SESSION_SECRET` بالنتيجة، ولا تضع ملف `.env` في Git أو ترسله إلى أي شخص.

### تشغيل الحزمة

```bash
docker compose up -d --build
```

تحقق من حالة الخدمات:

```bash
docker compose ps
docker compose logs -f waf
```

أوقف العرض المستمر للسجل باستخدام `Ctrl+C`؛ لن تتوقف الحاويات.

### اختبار الصحة وفتح لوحة الإدارة

```bash
curl http://127.0.0.1:8000/health
```

افتح في المتصفح:

```text
http://127.0.0.1:8000/admin/login
```

سجّل الدخول باستخدام `ADMIN_USERNAME` و`ADMIN_PASSWORD`. بعد الدخول تتوفر لوحة المعلومات والكاشفات والحظر والإعدادات والمراقبة وسجل التدقيق.

### إيقاف وتشغيل الحزمة لاحقًا

```bash
docker compose stop
docker compose start
```

لإيقاف الحاويات وحذفها مع إبقاء البيانات المسماة:

```bash
docker compose down
```

لا تستخدم `docker compose down -v` إلا إذا كنت تقصد حذف بيانات Redis وقاعدة SQLite الدائمة.

## 4. التثبيت المباشر عبر Python

يتطلب المشروع Python 3.11 أو أحدث، وRedis اختياريًا لكنه مهم للكاشفات الحالة وحظر العناوين. عند غياب Redis يعمل التطبيق في وضع متدهور وتقل دقة بعض الوظائف الحالة.

### Linux وmacOS

```bash
cd ~/waf/waf-audit
python3 --version
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

شغّل Redis بالطريقة المناسبة لنظامك، ثم شغّل backend التجريبي في نافذة طرفية أولى:

```bash
source venv/bin/activate
python -m uvicorn mock_backend:app --host 127.0.0.1 --port 42001
```

في نافذة ثانية:

```bash
cd ~/waf/waf-audit
source venv/bin/activate
set -a
source .env
set +a
export TARGET_URL=http://127.0.0.1:42001
python -m uvicorn waf.main:app --host 127.0.0.1 --port 8000
```

افتح:

```text
http://127.0.0.1:8000/admin/login
```

### Windows PowerShell

```powershell
Set-Location "$HOME\waf\waf-audit"
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

شغّل backend التجريبي في نافذة PowerShell أولى:

```powershell
Set-Location "$HOME\waf\waf-audit"
.\venv\Scripts\Activate.ps1
python -m uvicorn mock_backend:app --host 127.0.0.1 --port 42001
```

وشغّل WAF في نافذة ثانية:

```powershell
Set-Location "$HOME\waf\waf-audit"
.\venv\Scripts\Activate.ps1
$env:TARGET_URL="http://127.0.0.1:42001"
python -m uvicorn waf.main:app --host 127.0.0.1 --port 8000
```

إذا منع PowerShell تشغيل سكربت التفعيل، يمكنك تشغيل Python من البيئة مباشرة دون التفعيل:

```powershell
.\venv\Scripts\python.exe -m uvicorn waf.main:app --host 127.0.0.1 --port 8000
```

## 5. استخدام backend الحقيقي بدل mock-backend

عدّل `TARGET_URL` إلى عنوان الخدمة الخلفية الحقيقية، مثل:

```dotenv
TARGET_URL=http://127.0.0.1:8080
```

أو في Docker إذا كانت الخدمة في شبكة Compose نفسها:

```dotenv
TARGET_URL=http://backend:8080
```

تأكد من أن backend لا يعيد توجيه لوحة WAF الإدارية أو يفتح مسارًا إداريًا غير محمي بالخطأ. اختبر أولًا على staging قبل الإنتاج.

## 6. الوصول الإداري البعيد بطريقة آمنة

لا تفتح `8000` مباشرة على الإنترنت. أبقِ WAF مربوطًا بـ loopback، وضع Nginx أو Traefik أو VPN أمامه مع TLS. في هذا السيناريو يكون reverse proxy هو النظير المباشر لـ WAF، ويجب تعريفه صراحة:

```dotenv
WAF_BIND_ADDRESS=127.0.0.1
ADMIN_ALLOWED_CIDRS=10.20.0.0/24
ADMIN_TRUSTED_PROXY_CIDRS=127.0.0.1/32
ADMIN_SESSION_SECURE=true
ADMIN_TOTP_REQUIRED=true
```

المعنى هو أن العميل البعيد يجب أن يأتي من شبكة الإدارة `10.20.0.0/24`، وأن WAF لا يثق برأس `X-Forwarded-For` إلا إذا كان الطلب قادمًا من proxy المحلي. استخدم شبكة الإدارة الفعلية لديك بدل المثال.

إذا كان الـ proxy على جهاز منفصل، اجعل `ADMIN_TRUSTED_PROXY_CIDRS` يساوي CIDR الخاص بعنوان proxy فقط، ولا تستخدم `0.0.0.0/0`.

يجب أن تكون لوحة الإدارة عبر HTTPS عند تفعيل `ADMIN_SESSION_SECURE=true`. إذا حاولت فتحها عبر HTTP فلن يعمل cookie الآمن، وهذا سلوك مقصود.

## 7. التحقق بعد التشغيل

نفّذ الاختبارات الأساسية:

```bash
curl -i http://127.0.0.1:8000/health
curl -i http://127.0.0.1:8000/admin/login
curl -i http://127.0.0.1:8000/docs
```

في الوضع الآمن يجب أن تكون `/docs` غير متاحة افتراضيًا، ويجب أن تظهر صفحة الدخول فقط من مصدر مسموح. لا تعتمد على نجاح `/health` وحده؛ فهذا endpoint تشغيلي وليس بديلًا عن اختبار المصادقة.

لتشغيل اختبارات المشروع:

```bash
python -m pytest -q
```

النسخة المحصنة التي تم تسليمها اجتازت **76 اختبارًا**، بما فيها اختبارات عزل لوحة الإدارة، رفض peer الخارجي، عدم الوثوق بالرؤوس المزورة، وfail-closed للوصول البعيد.

## 8. مشكلات شائعة

| المشكلة | السبب المحتمل | الإجراء |
|---|---|---|
| لا تفتح صفحة الدخول محليًا | المنفذ غير منشور أو الحاوية متوقفة | نفّذ `docker compose ps` ثم `docker compose logs waf` |
| تظهر أخطاء Redis | Redis غير جاهز أو إعداداته خاطئة | تحقق من `docker compose ps` أو شغّل Redis محليًا |
| cookie لا تُحفظ | `ADMIN_SESSION_SECURE=true` مع HTTP محلي | للتجربة المحلية فقط اضبطها `false`، وللإنتاج استخدم HTTPS |
| الدخول البعيد مرفوض | CIDR غير صحيح أو proxy غير موثوق | راجع `ADMIN_ALLOWED_CIDRS` و`ADMIN_TRUSTED_PROXY_CIDRS` |
| يطلب TOTP | `ADMIN_TOTP_REQUIRED=true` | أنشئ أو أدخل سر TOTP بالطريقة المعتمدة في إعداد الحساب؛ لا تعطل TOTP للوصول البعيد |
| لا يعمل backend الحقيقي | `TARGET_URL` غير صحيح أو الخدمة غير قابلة للوصول | اختبر العنوان من نفس بيئة تشغيل WAF |

## 9. إيقاف آمن وإزالة البيانات

لإيقاف الخدمات مع الاحتفاظ بالبيانات:

```bash
docker compose down
```

لحذف الحاويات والـ volumes والبيانات التشغيلية نهائيًا:

```bash
docker compose down -v
```

نفّذ الأمر الأخير فقط بعد أخذ نسخة احتياطية من قاعدة SQLite وسجلات التشغيل التي تحتاجها.

## 10. إعدادات يجب عدم استخدامها في الإنتاج

لا تستخدم كلمة المرور الموجودة في `.env.example`، ولا تستخدم `ADMIN_SESSION_SECRET` قصيرًا أو ثابتًا معروفًا، ولا تجعل `ADMIN_ALLOWED_CIDRS` نطاقًا عامًا، ولا تفعّل `PROMETHEUS_METRICS_PUBLIC` دون حماية شبكية، ولا تنشر منفذ الإدارة على `0.0.0.0` دون TLS وVPN أو reverse proxy وقيود firewall واضحة.

> **المسار الموصى به:** Docker Compose، منفذ WAF مربوط بـ `127.0.0.1`، reverse proxy بتشفير TLS عند الحاجة، `ADMIN_ALLOWED_CIDRS` ضيق، `ADMIN_TRUSTED_PROXY_CIDRS` محدد، وTOTP مفعل لأي وصول بعيد.
