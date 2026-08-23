#!/bin/bash

# 🔍 فحص شامل قبل تثبيت WAF على Kali Linux
# يفحص جميع الجوانب: النظام، الموارد، الشبكة، التبعيات، الصراعات

echo "🔍 بدء الفحص الشامل قبل تثبيت WAF..."
echo "=========================================="

# إنشاء ملف تقرير
REPORT_FILE="waf_pre_install_report_$(date +%Y%m%d_%H%M%S).txt"
echo "📝 سيتم حفظ التقرير في: $REPORT_FILE"

# بدء التقرير
{
echo "🔍 تقرير الفحص الشامل قبل تثبيت WAF"
echo "=========================================="
echo "التاريخ: $(date)"
echo "النظام: $(uname -a)"
echo "المستخدم: $(whoami)"
echo "المجلد الحالي: $(pwd)"
echo ""
} > "$REPORT_FILE"

# دالة للكتابة في التقرير والشاشة
log_and_report() {
    echo "$1"
    echo "$1" >> "$REPORT_FILE"
}

# دالة للفحص والتقرير
check_section() {
    echo ""
    log_and_report "📍 $1"
    log_and_report "$(printf '=%.0s' {1..50})"
}

# 🖥️ الفحص 1: معلومات النظام
check_section "معلومات النظام الأساسية"

log_and_report "🔧 نظام التشغيل: $(cat /etc/os-release | grep PRETTY_NAME | cut -d'"' -f2)"
log_and_report "🐳 نسخة Kernel: $(uname -r)"
log_and_report "🏗️ بنية المعالج: $(uname -m)"
log_and_report "⏰ وقت التشغيل: $(uptime -p)"
log_and_report "👥 المستخدمون: $(who | wc -l) مستخدمين نشطين"

# 💾 الفحص 2: الموارد Hardware
check_section "فحص موارد النظام"

# RAM
RAM_INFO=$(free -h | grep "Mem:")
TOTAL_RAM=$(echo $RAM_INFO | awk '{print $2}')
USED_RAM=$(echo $RAM_INFO | awk '{print $3}')
AVAILABLE_RAM=$(echo $RAM_INFO | awk '{print $7}')

log_and_report "💾 الذاكرة RAM:"
log_and_report "   الإجمالي: $TOTAL_RAM"
log_and_report "   المستخدم: $USED_RAM"
log_and_report "   المتاح: $AVAILABLE_RAM"

# تحقق من كفاية RAM
RAM_GB=$(echo $TOTAL_RAM | grep -o '[0-9]*' | head -1)
if [ "$RAM_GB" -lt 4 ]; then
    log_and_report "⚠️  تحذير: أقل من 4GB RAM، قد يكون الأداء بطيئاً"
elif [ "$RAM_GB" -ge 8 ]; then
    log_and_report "✅ ممتاز: 8GB+ RAM مناسبة للأداء الجيد"
else
    log_and_report "✅ جيد: 4-8GB RAM كافية للتشغيل"
fi

# Disk Space
DISK_INFO=$(df -h / | tail -1)
TOTAL_DISK=$(echo $DISK_INFO | awk '{print $2}')
USED_DISK=$(echo $DISK_INFO | awk '{print $3}')
AVAILABLE_DISK=$(echo $DISK_INFO | awk '{print $4}')

log_and_report "💿 مساحة القرص:"
log_and_report "   الإجمالي: $TOTAL_DISK"
log_and_report "   المستخدم: $USED_DISK"
log_and_report "   المتاح: $AVAILABLE_DISK"

# تحقق من كفاية Disk
DISK_GB=$(echo $AVAILABLE_DISK | grep -o '[0-9]*' | head -1)
if [ "$DISK_GB" -lt 5 ]; then
    log_and_report "⚠️  تحذير: أقل من 5GB مساحة متاحة"
elif [ "$DISK_GB" -ge 20 ]; then
    log_and_report "✅ ممتاز: 20GB+ مساحة كافية"
else
    log_and_report "✅ جيد: 5-20GB مساحة كافية"
fi

# CPU
CPU_CORES=$(nproc)
CPU_LOAD=$(uptime | grep -o 'load average:.*' | cut -d: -f2 | awk '{print $1}' | tr -d ',')

log_and_report "🖥️ المعالج:"
log_and_report "   النوى: $CPU_CORES"
log_and_report "   الحمل الحالي: $CPU_LOAD"

if [ "$CPU_CORES" -ge 4 ]; then
    log_and_report "✅ ممتاز: $CPU_CORES نوى كافية"
elif [ "$CPU_CORES" -ge 2 ]; then
    log_and_report "✅ جيد: $CPU_CORES نوى كافية"
else
    log_and_report "⚠️  تحذير: معالج ضعيف، قد يكون الأداء بطيئاً"
fi

# 🐍 الفحص 3: Python والبيئات
check_section "فحص Python والبيئات"

# Python versions
log_and_report "🐍 إصدارات Python:"
for py_version in python3.8 python3.9 python3.10 python3.11 python3; do
    if command -v $py_version &> /dev/null; then
        PY_VER=$($py_version --version 2>&1)
        log_and_report "   ✅ $py_version: $PY_VER"
    else
        log_and_report "   ❌ $py_version: غير مثبت"
    fi
done

# Python 3.8+ check
PYTHON3_VERSION=$(python3 --version 2>&1 | grep -o '[0-9]\+\.[0-9]\+' | head -1)
PYTHON_MAJOR=$(echo $PYTHON3_VERSION | cut -d. -f1)
PYTHON_MINOR=$(echo $PYTHON3_VERSION | cut -d. -f2)

if [ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -ge 8 ]; then
    log_and_report "✅ Python 3.8+ متوفر: $PYTHON3_VERSION"
else
    log_and_report "❌ Python 3.8+ مطلوب، النسخة الحالية: $PYTHON3_VERSION"
fi

# Virtual environments
log_and_report "📦 البيئات الافتراضية الموجودة:"
VENV_COUNT=0
for venv in $(find /home -name "venv" -type d 2>/dev/null | head -10); do
    log_and_report "   📁 $venv"
    VENV_COUNT=$((VENV_COUNT + 1))
done

if [ "$VENV_COUNT" -eq 0 ]; then
    log_and_report "   ℹ️  لا توجد بيئات افتراضية"
else
    log_and_report "   📊 إجمالي: $VENV_COUNT بيئة افتراضية"
fi

# 🐳 الفحص 4: Docker و Containers
check_section "فحص Docker والـ Containers"

if command -v docker &> /dev/null; then
    DOCKER_VERSION=$(docker --version)
    log_and_report "✅ Docker مثبت: $DOCKER_VERSION"
    
    # Docker status
    if systemctl is-active --quiet docker; then
        log_and_report "✅ Docker يعمل"
    else
        log_and_report "⚠️  Docker مثبت但不 يعمل"
    fi
    
    # Containers
    RUNNING_CONTAINERS=$(docker ps --format "table {{.Names}}\t{{.Status}}" | grep -v "NAMES" | wc -l)
    ALL_CONTAINERS=$(docker ps -a --format "table {{.Names}}\t{{.Status}}" | grep -v "NAMES" | wc -l)
    
    log_and_report "📊 Containers:"
    log_and_report "   تعمل: $RUNNING_CONTAINERS"
    log_and_report "   إجمالي: $ALL_CONTAINERS"
    
    # DVWA check
    if docker ps --format "table {{.Names}}" | grep -q "dvwa"; then
        log_and_report "✅ DVWA container موجود ويعمل"
        DVWA_PORT=$(docker port dvwa 2>/dev/null | grep -o '0.0.0.0:[0-9]*' | cut -d: -f2)
        log_and_report "   🌐 DVWA على المنفذ: $DVWA_PORT"
    else
        log_and_report "ℹ️  DVWA container غير موجود"
    fi
else
    log_and_report "❌ Docker غير مثبت"
    log_and_report "💡 للتثبيت: sudo apt install docker.io"
fi

# 🔴 الفحص 5: Redis
check_section "فحص Redis"

if command -v redis-server &> /dev/null; then
    REDIS_VERSION=$(redis-server --version | grep -o 'v=[0-9]\+\.[0-9]\+' | cut -d= -f2)
    log_and_report "✅ Redis مثبت: v$REDIS_VERSION"
    
    if systemctl is-active --quiet redis-server; then
        log_and_report "✅ Redis يعمل"
        
        # Redis test
        if redis-cli ping | grep -q "PONG"; then
            log_and_report "✅ Redis يستجيب"
        else
            log_and_report "⚠️  Redis يعمل但不 يستجيب"
        fi
    else
        log_and_report "⚠️  Redis مثبت但不 يعمل"
    fi
else
    log_and_report "❌ Redis غير مثبت"
    log_and_report "💡 للتثبيت: sudo apt install redis-server"
fi

# 🤖 الفحص 6: Ollama
check_section "فحص Ollama"

if command -v ollama &> /dev/null; then
    OLLAMA_VERSION=$(ollama --version 2>/dev/null | grep -o '[0-9]\+\.[0-9]\+' | head -1)
    log_and_report "✅ Ollama مثبت: v$OLLAMA_VERSION"
    
    # Ollama process check
    if pgrep -f "ollama serve" > /dev/null; then
        log_and_report "✅ Ollama يعمل"
        
        # Ollama API test
        if curl -s http://127.0.0.1:11434/api/tags > /dev/null 2>&1; then
            log_and_report "✅ Ollama API يستجيب"
            
            # Models check
            MODELS=$(ollama list 2>/dev/null | grep -v "NAME" | wc -l)
            if [ "$MODELS" -gt 0 ]; then
                log_and_report "📊 النماذج المثبتة: $MODELS"
                ollama list 2>/dev/null | grep -v "NAME" | while read model; do
                    log_and_report "   🤖 $model"
                done
            else
                log_and_report "ℹ️  لا توجد نماذج مثبتة"
                log_and_report "💡 لتحميل نموذج: ollama pull llama3:9b"
            fi
        else
            log_and_report "⚠️  Ollama يعمل但不 يستجيب"
        fi
    else
        log_and_report "⚠️  Ollama مثبت但不 يعمل"
    fi
else
    log_and_report "❌ Ollama غير مثبت"
    log_and_report "💡 للتثبيت: curl -fsSL https://ollama.com/install.sh | sh"
fi

# 🌐 الفحص 7: الشبكة والمنافذ
check_section "فحص الشبكة والمنافذ"

# Network interfaces
log_and_report "🌐 واجهات الشبكة:"
ip addr show | grep -E "^[0-9]+:" | while read line; do
    interface=$(echo $line | cut -d: -f2 | tr -d ' ')
    log_and_report "   📡 $interface"
done

# Ports check
REQUIRED_PORTS=("8000" "6379" "11434" "42001" "8080")
log_and_report "🔍 فحص المنافذ المطلوبة:"

for port in "${REQUIRED_PORTS[@]}"; do
    if netstat -tuln 2>/dev/null | grep -q ":$port "; then
        SERVICE=$(netstat -tuln 2>/dev/null | grep ":$port " | awk '{print $1}' | tr '[:upper:]' '[:lower:]')
        log_and_report "   ⚠️  المنفذ $port مستخدم ($SERVICE)"
    else
        log_and_report "   ✅ المنفذ $port حر"
    fi
done

# Internet connectivity
log_and_report "🌍 الاتصال بالإنترنت:"
if ping -c 1 8.8.8.8 &> /dev/null; then
    log_and_report "   ✅ الاتصال بالإنترنت يعمل"
else
    log_and_report "   ❌ لا يوجد اتصال بالإنترنت"
fi

# GitHub connectivity
if curl -s --connect-timeout 5 https://github.com > /dev/null; then
    log_and_report "   ✅ GitHub متاح"
else
    log_and_report "   ⚠️  GitHub غير متاح (قد يؤثر على التنزيل)"
fi

# 📦 الفحص 8: الحزم والتبعيات
check_section "فحص الحزم والتبعيات"

# Essential packages
ESSENTIAL_PACKAGES=("git" "curl" "wget" "unzip" "tar")
log_and_report "📦 الحزم الأساسية:"

for package in "${ESSENTIAL_PACKAGES[@]}"; do
    if command -v $package &> /dev/null; then
        VERSION=$($package --version 2>/dev/null | head -1 || echo "مثبت")
        log_and_report "   ✅ $package: $VERSION"
    else
        log_and_report "   ❌ $package: غير مثبت"
    fi
done

# Python packages check
log_and_report "🐍 حزم Python المهمة:"
PYTHON_PACKAGES=("pip" "virtualenv" "fastapi" "uvicorn")

for package in "${PYTHON_PACKAGES[@]}"; do
    if python3 -c "import $package" 2>/dev/null; then
        log_and_report "   ✅ $package: مثبت"
    else
        log_and_report "   ❌ $package: غير مثبت"
    fi
done

# 🔍 الفحص 9: الصراعات والمشاكل المحتملة
check_section "فحص الصراعات والمشاكل المحتملة"

CONFLICTS_FOUND=0

# Port conflicts
log_and_report "🔍 الصراعات المحتملة:"
for port in "${REQUIRED_PORTS[@]}"; do
    if netstat -tuln 2>/dev/null | grep -q ":$port "; then
        log_and_report "   ⚠️  المنفذ $port مستخدم - قد يسبب تعارض"
        CONFLICTS_FOUND=$((CONFLICTS_FOUND + 1))
    fi
done

# Process conflicts
WAF_PROCESSES=("uvicorn" "ollama" "redis-server")
for process in "${WAF_PROCESSES[@]}"; do
    if pgrep -f $process > /dev/null; then
        log_and_report "   ⚠️  عملية $process قائمة - قد تحتاج لإيقافها"
        CONFLICTS_FOUND=$((CONFLICTS_FOUND + 1))
    fi
done

# File system permissions
log_and_report "🔐 أذونات الملفات:"
if [ -w "/home/$USER" ]; then
    log_and_report "   ✅ صلاحية الكتابة في مجلد المستخدم"
else
    log_and_report "   ❌ لا توجد صلاحية الكتابة في مجلد المستخدم"
    CONFLICTS_FOUND=$((CONFLICTS_FOUND + 1))
fi

if [ -w "/tmp" ]; then
    log_and_report "   ✅ صلاحية الكتابة في /tmp"
else
    log_and_report "   ❌ لا توجد صلاحية الكتابة في /tmp"
    CONFLICTS_FOUND=$((CONFLICTS_FOUND + 1))
fi

# 📊 الفحص 10: التقييم النهائي
check_section "التقييم النهائي والتوصيات"

# Calculate scores
TOTAL_CHECKS=0
PASSED_CHECKS=0

# System requirements check
if [ "$RAM_GB" -ge 4 ]; then
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
fi
TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

if [ "$DISK_GB" -ge 5 ]; then
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
fi
TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

if [ "$CPU_CORES" -ge 2 ]; then
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
fi
TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

# Software requirements check
if [ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -ge 8 ]; then
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
fi
TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

if command -v docker &> /dev/null; then
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
fi
TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

if command -v redis-server &> /dev/null; then
    PASSED_CHECKS=$((PASSED_CHECKS + 1))
fi
TOTAL_CHECKS=$((TOTAL_CHECKS + 1))

# Calculate percentage
SCORE=$((PASSED_CHECKS * 100 / TOTAL_CHECKS))

log_and_report "📊 نتائج الفحص:"
log_and_report "   ✅ اجتاز: $PASSED_CHECKS/$TOTAL_CHECKS فحص"
log_and_report "   📈 النتيجة: $SCORE%"

if [ "$SCORE" -ge 80 ]; then
    log_and_report "🎉 ممتاز! النظام جاهز للتثبيت"
elif [ "$SCORE" -ge 60 ]; then
    log_and_report "✅ جيد! النظام جاهز مع بعض التحسينات"
elif [ "$SCORE" -ge 40 ]; then
    log_and_report "⚠️  مقبول! يحتاج لبعض الإعدادات"
else
    log_and_report "❌ ضعيف! يحتاج لتثبيت متطلبات أساسية"
fi

# 📋 التوصيات
check_section "التوصيات"

if [ "$RAM_GB" -lt 4 ]; then
    log_and_report "💾 زيادة الذاكرة RAM إلى 4GB على الأقل"
fi

if [ "$DISK_GB" -lt 10 ]; then
    log_and_report "💿 توفير مساحة قرص 10GB على الأقل"
fi

if ! command -v docker &> /dev/null; then
    log_and_report "🐳 تثبيت Docker: sudo apt install docker.io"
fi

if ! command -v redis-server &> /dev/null; then
    log_and_report "🔴 تثبيت Redis: sudo apt install redis-server"
fi

if ! command -v ollama &> /dev/null; then
    log_and_report "🤖 تثبيت Ollama: curl -fsSL https://ollama.com/install.sh | sh"
fi

if [ "$CONFLICTS_FOUND" -gt 0 ]; then
    log_and_report "🧹 حل الصراعات قبل التثبيت"
fi

# 🚀 أوامر التثبيت المقترحة
check_section "أوامر التثبيت المقترحة"

log_and_report "🚀 أوامر التثبيت (نفذ بالترتيب):"
log_and_report ""
log_and_report "# 1. تحديث النظام"
log_and_report "sudo apt update && sudo apt upgrade -y"
log_and_report ""
log_and_report "# 2. تثبيت الحزم الأساسية"
log_and_report "sudo apt install -y git curl wget unzip tar python3 python3-pip python3-venv"
log_and_report ""
log_and_report "# 3. تثبيت Docker (اختياري)"
log_and_report "sudo apt install -y docker.io"
log_and_report "sudo systemctl start docker"
log_and_report "sudo systemctl enable docker"
log_and_report ""
log_and_report "# 4. تثبيت Redis"
log_and_report "sudo apt install -y redis-server"
log_and_report "sudo systemctl start redis-server"
log_and_report "sudo systemctl enable redis-server"
log_and_report ""
log_and_report "# 5. تثبيت Ollama"
log_and_report "curl -fsSL https://ollama.com/install.sh | sh"
log_and_report ""
log_and_report "# 6. تحميل نموذج Ollama"
log_and_report "ollama pull llama3:9b"
log_and_report ""
log_and_report "# 7. إعداد WAF"
log_and_report "cd ~/waf_project"
log_and_report "python3 -m venv waf_venv"
log_and_report "source waf_venv/bin/activate"
log_and_report "pip install -r requirements.txt"

# 📝 ملخص نهائي
echo ""
log_and_report "📝 ملخص الفحص:"
log_and_report "📄 التقرير الكامل: $REPORT_FILE"
log_and_report "📊 النتيجة النهائية: $SCORE%"
log_and_report "🔍 الصراعات المكتشفة: $CONFLICTS_FOUND"

if [ "$SCORE" -ge 60 ] && [ "$CONFLICTS_FOUND" -eq 0 ]; then
    log_and_report "🎉 النظام جاهز للتثبيت! يمكن المتابعة."
    echo ""
    echo "🎉 النظام جاهز للتثبيت!"
    echo "📄 التقرير: $REPORT_FILE"
else
    log_and_report "⚠️  يحتاج النظام لبعض الإعدادات قبل التثبيت."
    echo ""
    echo "⚠️  يحتاج النظام لبعض الإعدادات."
    echo "📄 راجع التقرير: $REPORT_FILE"
fi

echo ""
echo "🔍 انتهى الفحص الشامل!"
echo "📄 التقرير الكامل: $REPORT_FILE"
