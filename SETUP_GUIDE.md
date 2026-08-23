# 🚀 دليل إعداد WAF Project — للزملاء

> **الهدف:** تشغيل المشروع على جهازك من الصفر إلى الاختبار الكامل خلال 30-45 دقيقة.

---

## 📋 المحتويات

1. [متطلبات النظام](#1-متطلبات-النظام)
2. [قبل التثبيت — التحقق](#2-قبل-التثبيت--التحقق)
3. [تثبيت التبعيات الأساسية](#3-تثبيت-التبعيات-الأساسية)
4. [تثبيت Ollama + النموذج](#4-تثبيت-ollama--النموذج)
5. [تثبيت DVWA (Backend الهدف)](#5-تثبيت-dvwa-backend-الهدف)
6. [إعداد المشروع](#6-إعداد-المشروع)
7. [التشغيل الأول](#7-التشغيل-الأول)
8. [التحقق من التشغيل](#8-التحقق-من-التشغيل)
9. [استكشاف الأخطاء](#9-استكشاف-الأخطاء)

---

## 1. متطلبات النظام

### 💻 المواصفات الدنيا

| المتطلب | الحد الأدنى | الموصى به |
|--------|-----------|---------|
| **نظام التشغيل** | Linux (Ubuntu 22.04+ / Kali 2023+) | Kali Linux 2024.1+ |
| **RAM** | 4 GB | 8 GB |
| **مساحة القرص** | 10 GB | 20 GB |
| **CPU** | 2 cores | 4+ cores |
| **اتصال إنترنت** | مطلوب لتنزيل التبعيات | — |

### 🔧 البرامج المطلوبة (سنُثبّتها لاحقاً)

- Python 3.10+ (يفضّل 3.11 أو 3.13)
- Redis Server
- Docker (لـ DVWA)
- Ollama (لـ LLM المحلي)
- Git (اختياري)

---

## 2. قبل التثبيت — التحقق

### 🔍 افتح Terminal ونفّذ:

```bash
cd ~/Desktop  # أو حيث فككت الضغط
cd waf-project

# سكريبت التحقق التلقائي (موجود في المشروع)
bash PRE_INSTALL_CHECK.sh
```

السكريبت سيخبرك بـ:
- ✅ ما هو مثبّت بالفعل
- ❌ ما يحتاج تثبيت
- ⚠️ ما يحتاج تحديث

### 🛠️ أو تحقق يدوياً:

```bash
# Python
python3 --version          # يجب أن يكون 3.10+
pip3 --version

# Redis
redis-cli --version        # يجب أن يظهر إصدار

# Docker
docker --version
docker compose version

# المنافذ المطلوبة (يجب أن تكون فارغة)
sudo ss -tlnp | grep -E ':(8000|8080|6379|11434)'
```

---

## 3. تثبيت التبعيات الأساسية

### 🐧 على Kali / Ubuntu / Debian

```bash
# تحديث النظام
sudo apt update && sudo apt upgrade -y

# Python + pip + venv
sudo apt install -y python3 python3-pip python3-venv python3-dev

# Redis
sudo apt install -y redis-server
sudo systemctl enable redis-server
sudo systemctl start redis-server

# Docker (لـ DVWA)
sudo apt install -y docker.io docker-compose-plugin
sudo systemctl enable docker
sudo systemctl start docker
sudo usermod -aG docker $USER

# ⚠️ بعد إضافة المستخدم لمجموعة docker، أعد تسجيل الدخول أو نفّذ:
newgrp docker

# أدوات إضافية
sudo apt install -y curl wget git jq net-tools
```

### ✅ تحقق من Redis

```bash
redis-cli ping       # يجب أن يرد: PONG
```

---

## 4. تثبيت Ollama + النموذج

### 📥 تثبيت Ollama

```bash
curl -fsSL https://ollama.com/install.sh | sh

# تأكد أنه يعمل
ollama --version
sudo systemctl status ollama
```

إذا لم يعمل تلقائياً:

```bash
sudo systemctl start ollama
sudo systemctl enable ollama
```

### 🤖 تنزيل النموذج

```bash
# النموذج الموصى به (3GB، يحتاج 4GB+ RAM)
ollama pull qwen2.5:3b

# بديل أصغر (يكفي لجهاز ضعيف، 400MB)
# ollama pull qwen2.5:0.5b

# اختبار النموذج
ollama run qwen2.5:3b "قل مرحبا"
# اخرج بـ: /bye
```

### ✅ تحقق من Ollama API

```bash
curl http://localhost:11434/api/tags
# يجب أن يُرجع JSON يحوي النموذج المُنزّل
```

---

## 5. تثبيت DVWA (Backend الهدف)

### 🐳 الطريقة السهلة — Docker

```bash
# سحب وتشغيل DVWA على المنفذ 8080
docker run --rm -d \
  --name dvwa \
  -p 8080:80 \
  vulnerables/web-dvwa

# انتظر 10 ثوانٍ ثم تأكد
sleep 10
curl -I http://localhost:8080
# يجب أن يرد 200 أو 302
```

### 🌐 إعداد DVWA الأولي

1. افتح المتصفح: `http://localhost:8080`
2. سجّل الدخول: `admin` / `password`
3. اذهب إلى: **Setup/Reset DB** → اضغط **Create / Reset Database**
4. اذهب إلى: **DVWA Security** → اختر **Low** → احفظ

### 🔄 بديل — السكريبت الجاهز

```bash
bash DVWA_WAF_SETUP.sh
```

---

## 6. إعداد المشروع

### 📁 الانتقال للمشروع

```bash
cd ~/Desktop/waf-project
# أو حيث وضعت المشروع
```

### 🐍 إنشاء البيئة الافتراضية

```bash
python3 -m venv venv
source venv/bin/activate

# يجب أن يظهر (venv) في بداية السطر
```

### 📦 تثبيت تبعيات Python

```bash
pip install --upgrade pip
pip install -r requirements.txt

# التحقق
pip list | grep -E "fastapi|uvicorn|redis|aiohttp"
```

### ⚙️ إعداد ملف `.env`

```bash
# انسخ القالب
cp .env.example .env

# عدّل القيم الحساسة
nano .env  # أو أي محرر تفضّله
```

#### 🔑 القيم المهمة في `.env`:

```ini
# Backend الهدف (DVWA)
TARGET_URL=http://127.0.0.1:8080

# منفذ WAF
WAF_PORT=8000

# 🔐 غيّر هذه القيم!
ADMIN_USERNAME=admin
ADMIN_PASSWORD=YourStrongPassword123!
ADMIN_SESSION_SECRET=random-32-char-secret-here-please-change

# LLM (Ollama)
LLM_PROVIDER=ollama
LLM_ENABLED=true
LLM_MODEL_NAME=qwen2.5:3b
OLLAMA_BASE_URL=http://localhost:11434

# وضع القرار (آمن للبدء)
LLM_DECISION_MODE=advisory
LLM_BLOCKING_ENABLED=false
LLM_MIN_CONFIDENCE=0.85
LLM_TIMEOUT_SECONDS=30
LLM_STRICT_CATEGORIES=false
```

#### 🎲 توليد ADMIN_SESSION_SECRET عشوائي:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
# انسخ الناتج وضعه في ADMIN_SESSION_SECRET
```

---

## 7. التشغيل الأول

### 🟢 الترتيب الصحيح للتشغيل

افتح **3 نوافذ Terminal**:

#### Terminal 1: تأكد من الخدمات

```bash
# Redis
sudo systemctl status redis-server
redis-cli ping  # PONG

# Ollama
sudo systemctl status ollama
curl -s http://localhost:11434/api/tags | jq .

# DVWA
docker ps | grep dvwa
curl -I http://localhost:8080
```

#### Terminal 2: تشغيل WAF

```bash
cd ~/Desktop/waf-project
source venv/bin/activate

# تشغيل
python -m uvicorn waf.main:app --host 127.0.0.1 --port 8000 --reload
```

يجب أن ترى:

```
INFO:     Uvicorn running on http://127.0.0.1:8000
🤖 OllamaClient initialized: model=qwen2.5:3b, url=http://localhost:11434
```

#### Terminal 3: للاختبار

```bash
# تأكد أن WAF يستجيب
curl http://127.0.0.1:8000/health
# {"status":"ok","degraded":false,...}
```

### 🚀 أو الطريقة السريعة

```bash
bash QUICK_START.sh
```

---

## 8. التحقق من التشغيل

### ✅ اختبارات أساسية

#### 🧪 اختبار 1: طلب عادي

```bash
curl -I http://127.0.0.1:8000/
# يجب أن يمر ويصل لـ DVWA
```

#### 🧪 اختبار 2: هجمة SQLi (يجب الحظر)

```bash
curl -i "http://127.0.0.1:8000/?id=1%27+OR+%271%27%3D%271"
# يجب أن يرد: HTTP/1.1 403 Forbidden
```

#### 🧪 اختبار 3: لوحة الإدارة

افتح المتصفح:
```
http://127.0.0.1:8000/admin/login
```

سجّل الدخول بالقيم من `.env`:
- Username: `admin`
- Password: ما وضعته في `ADMIN_PASSWORD`

اذهب إلى:
- **Dashboard:** `http://127.0.0.1:8000/admin/dashboard`
- **Settings:** `http://127.0.0.1:8000/admin/settings`

#### 🧪 اختبار 4: pytest

```bash
cd ~/Desktop/waf-project
source venv/bin/activate
pytest tests/ -v
```

### 📊 مراقبة السجلات

```bash
# عبر API الإدارة
curl -s -b cookies.txt "http://127.0.0.1:8000/admin/events?event_type=detection_summary&limit=5" | jq .

# عبر قاعدة البيانات مباشرة
sqlite3 waf/logs/waf.db "SELECT timestamp, type, action, reason FROM logs ORDER BY id DESC LIMIT 10;"
```

---

## 9. استكشاف الأخطاء

### ❌ المشكلة: WAF لا يبدأ

```bash
# تأكد من المنفذ
sudo lsof -i :8000
# إذا مشغول: sudo kill <PID>

# تأكد من venv مفعّل
which python  # يجب أن يحوي venv

# جرّب بدون reload
python -m uvicorn waf.main:app --host 127.0.0.1 --port 8000
```

### ❌ المشكلة: Redis connection refused

```bash
sudo systemctl restart redis-server
redis-cli ping
```

### ❌ المشكلة: Ollama timeout

```bash
# اختبر Ollama مباشرة
curl -X POST http://localhost:11434/api/chat \
  -d '{"model":"qwen2.5:3b","messages":[{"role":"user","content":"hi"}],"stream":false}'

# إذا بطيء، استخدم نموذج أصغر
ollama pull qwen2.5:0.5b
# عدّل في .env: LLM_MODEL_NAME=qwen2.5:0.5b
```

### ❌ المشكلة: DVWA لا يستجيب

```bash
docker ps -a | grep dvwa
docker logs dvwa | tail -20

# إعادة تشغيل
docker stop dvwa && docker rm dvwa
docker run --rm -d --name dvwa -p 8080:80 vulnerables/web-dvwa
```

### ❌ المشكلة: 403 لكل الطلبات

```bash
# قد يكون IP محظور في Redis
redis-cli FLUSHDB

# أو قاعدة rate limit قاسية
# في .env: REQUEST_LIMIT=100  TIME_WINDOW=60
```

### ❌ المشكلة: Admin login لا يعمل

تأكد من وجود في `.env`:
```ini
ADMIN_USERNAME=admin
ADMIN_PASSWORD=YourStrongPassword123!
ADMIN_SESSION_SECRET=at-least-32-chars-random-string
```

ثم أعد تشغيل WAF.

---

## 📚 خطوات تالية

### 🎓 لفهم المشروع:

| الملف | الموضوع |
|------|--------|
| `README.md` | نظرة عامة |
| `README_AR.md` | شرح بالعربية |

### 🧪 للاختبار:

1. ابدأ بـ `LLM_DECISION_MODE=advisory` (آمن)
2. راقب السجلات لمدة 10 دقائق وأنت تتصفح DVWA
3. ادرس قرارات LLM في `/admin/events?event_type=llm_decision`
4. غيّر إلى `gated_block` تدريجياً

### 🛠️ سكربتات مساعدة:

```bash
bash QUICK_START.sh           # تشغيل سريع
bash PRE_INSTALL_CHECK.sh     # تحقق من المتطلبات
bash DVWA_WAF_SETUP.sh        # إعداد DVWA
bash cleanup_project.sh       # تنظيف المشروع
```

---

## 🆘 الدعم

عند مواجهة مشكلة:

1. شغّل `bash PRE_INSTALL_CHECK.sh` وأرسل النتيجة
2. أرسل آخر 30 سطر من سجل WAF: `tail -30 /tmp/waf.log`
3. أرسل ناتج: `redis-cli ping && docker ps && curl http://localhost:11434/api/tags`

---

## ✅ قائمة فحص نهائية

قبل البدء بالتطوير، تأكد من:

- [ ] Python 3.10+ مثبّت
- [ ] `venv` تم إنشاؤه وتفعيله
- [ ] `pip install -r requirements.txt` نجح
- [ ] Redis يعمل (`redis-cli ping` = PONG)
- [ ] Docker يعمل + DVWA على 8080
- [ ] Ollama يعمل + نموذج مُنزّل
- [ ] `.env` موجود ومُعدّ
- [ ] `curl http://127.0.0.1:8000/health` يرد 200
- [ ] Admin login يعمل
- [ ] هجمة SQLi محظورة بـ 403

**🎉 إذا كل العلامات ✅ — المشروع جاهز!**

---

**آخر تحديث:** بناءً على إصدار يحتوي إعداد `LLM_STRICT_CATEGORIES` الجديد.
