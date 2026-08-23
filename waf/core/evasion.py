import re
import urllib.parse


# =========================
# 🔹 Multi Decode
# =========================
def multi_decode(data: str, depth=3):
    for _ in range(depth):
        decoded = urllib.parse.unquote(data)
        if decoded == data:
            break
        data = decoded
    return data


# =========================
# 🔹 Remove Comments
# =========================
def remove_comments(data: str):
    # SQL comments
    # Replace comments with a space so token boundaries survive evasions like
    # `1/**/or/**/1=1`, which should normalize to `1 or 1=1` rather than `1or1=1`.
    data = re.sub(r"/\*.*?\*/", " ", data)
    data = re.sub(r"--.*?$", " ", data, flags=re.MULTILINE)
    data = re.sub(r"#.*?$", " ", data, flags=re.MULTILINE)
    return data


# =========================
# 🔹 Normalize Case
# =========================
def normalize_case(data: str):
    return data.lower()


# =========================
# 🔹 Normalize Spaces
# =========================
def normalize_spaces(data: str):
    return re.sub(r"\s+", " ", data)


# =========================
# 🔹 Remove Special Noise
# =========================
def remove_noise(data: str):
    return re.sub(r"[\"'`;]", "", data)


# =========================
# 🔥 MAIN EVASION NORMALIZER
# =========================
def normalize_evasion(data: str):

    if not data:
        return ""

    # 1. decode
    data = multi_decode(data)

    # 2. remove comments
    data = remove_comments(data)

    # 3. normalize case
    data = normalize_case(data)

    # 4. remove noise
    data = remove_noise(data)

    # 5. normalize spaces
    data = normalize_spaces(data)

    return data
