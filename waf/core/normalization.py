import html
import re
import unicodedata
import urllib.parse


# =========================
# 🔹 Multi URL Decode
# =========================
def multi_url_decode(value: str, max_depth=5):
    decoded = value

    for _ in range(max_depth):
        new_value = urllib.parse.unquote(decoded)
        if new_value == decoded:
            break
        decoded = new_value

    return decoded


# =========================
# 🔹 Replace + with space
# =========================
def normalize_plus(value: str):
    return value.replace("+", " ")


# =========================
# 🔹 HTML Decode
# =========================
def html_decode(value: str):
    return html.unescape(value)


# =========================
# 🔹 Normalize Case
# =========================
def normalize_case(value: str):
    return value.casefold()


# =========================
# 🔹 Unicode Compatibility Normalization
# =========================
def normalize_unicode(value: str):
    return unicodedata.normalize("NFKC", value)


# =========================
# 🔹 Remove Null Bytes
# =========================
def remove_null_bytes(value: str):
    return value.replace("\x00", "")


def remove_invisible_controls(value: str):
    return "".join(
        char
        for char in value
        if char in "\t\n\r" or not unicodedata.category(char).startswith("C")
    )


# =========================
# 🔹 Normalize Whitespace
# =========================
def normalize_whitespace(value: str):
    return re.sub(r"\s+", " ", value).strip()


# =========================
# 🔹 Fix Duplicate Params (basic)
# =========================
def fix_duplicate_params(value: str):
    # مثال: id=?id=1 → id=1
    return re.sub(r"(\b\w+=)\?\1", r"\1", value)


# =========================
# 🔹 Extract & Normalize Query Params
# =========================
def normalize_query_string(data: str):
    try:
        parsed = urllib.parse.urlparse(data)
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        clean_query = []

        for key, values in query.items():
            for v in values:
                clean_query.append(f"{key}={v}")

        return " ".join(clean_query)

    except Exception:
        return data


# =========================
# 🔹 Main Normalization Engine
# =========================
def normalize_input(data: str) -> str:
    if not data:
        return ""

    # 1. Canonicalize Unicode before decoding to collapse lookalike forms.
    data = normalize_unicode(data)

    # 2. Multi URL decode
    data = multi_url_decode(data)

    # 3. Replace + → space
    data = normalize_plus(data)

    # 4. HTML decode
    data = html_decode(data)

    # 5. Re-run Unicode normalization after decoding entities.
    data = normalize_unicode(data)

    # 6. Remove null bytes and invisible controls.
    data = remove_invisible_controls(remove_null_bytes(data))

    # 7. Fix duplicate params
    data = fix_duplicate_params(data)

    # 8. Normalize query string (important)
    query_part = normalize_query_string(data)

    # 9. Normalize whitespace
    data = normalize_whitespace(query_part or data)

    # 10. Lowercase with Unicode-aware case folding.
    data = normalize_case(data)

    return data
