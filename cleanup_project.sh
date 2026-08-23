#!/bin/bash

# 🧹 تنظيف الملفات الغير ضرورية من مشروع WAF

echo "🧹 بدء تنظيف الملفات الغير ضرورية..."

# الملفات التي سيتم حذفها (غير ضرورية)
FILES_TO_DELETE=(
    "COMPREHENSIVE_SETUP.md"
    "DVWA_INTEGRATION.md" 
    "KALI_COMPLETE_GUIDE.md"
    "OLLAMA_SETUP.md"
    "kali_manual_setup.md"
    "test_ollama.py"
    "hacking/hacking.txt"
)

# المجلدات التي سيتم حذفها (غير ضرورية)
DIRS_TO_DELETE=(
    "hacking"
    "manifest"
)

echo "📋 سيتم حذف الملفات التالية:"
for file in "${FILES_TO_DELETE[@]}"; do
    if [ -f "$file" ]; then
        echo "   🗑️  $file"
        rm "$file"
    else
        echo "   ℹ️  $file (غير موجود)"
    fi
done

echo ""
echo "📁 سيتم حذف المجلدات التالية:"
for dir in "${DIRS_TO_DELETE[@]}"; do
    if [ -d "$dir" ]; then
        echo "   🗑️  $dir/"
        rm -rf "$dir"
    else
        echo "   ℹ️  $dir/ (غير موجود)"
    fi
done

# الملفات التي سيتم الاحتفاظ بها (ضرورية)
echo ""
echo "✅ الملفات التي تم الاحتفاظ بها (ضرورية):"
echo "   📄 README.md"
echo "   📄 README_AR.md"
echo "   📄 requirements.txt"
echo "   📄 .env.example"
echo "   📄 mock_backend.py"
echo "   📄 .gitignore"
echo "   📁 waf/ (المجلد الرئيسي)"
echo "   📁 tests/ (الاختبارات)"
echo "   📁 venv/ (البيئة الافتراضية)"

# السكربتات المفيدة التي سيتم الاحتفاظ بها
echo ""
echo "🛠️ السكربتات المفيدة التي تم الاحتفاظ بها:"
echo "   📄 PRE_INSTALL_CHECK.sh (فحص شامل)"
echo "   📄 QUICK_START.sh (تشغيل سريع)"
echo "   📄 DVWA_WAF_SETUP.sh (تكامل DVWA)"
echo "   📄 kali_clean_setup.sh (إعداد كالي نظيف)"

echo ""
echo "🎉 تم تنظيف المشروع بنجاح!"
echo "📊 الإحصائيات:"
echo "   🗑️  تم حذف: ${#FILES_TO_DELETE[@]} ملف"
echo "   🗑️  تم حذف: ${#DIRS_TO_DELETE[@]} مجلد"
echo "   ✅ تم الاحتفاظ بالملفات الأساسية والسكربتات المفيدة"
