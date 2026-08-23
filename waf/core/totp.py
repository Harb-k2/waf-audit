from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time


_STEP_SECONDS = 30
_DIGITS = 6


def verify_totp(secret: str, code: str, *, now: float | None = None, window: int = 1) -> bool:
    """Verify a base32 TOTP code with a small clock-skew window."""
    normalized_secret = "".join((secret or "").split()).upper()
    normalized_code = "".join((code or "").split())
    if not normalized_secret or len(normalized_code) != _DIGITS or not normalized_code.isdigit():
        return False
    try:
        key = base64.b32decode(normalized_secret + "=" * (-len(normalized_secret) % 8), casefold=True)
    except (ValueError, base64.binascii.Error):
        return False

    timestamp = int(time.time() if now is None else now)
    counter = timestamp // _STEP_SECONDS
    for offset in range(-max(0, int(window)), max(0, int(window)) + 1):
        message = struct.pack(">Q", counter + offset)
        digest = hmac.new(key, message, hashlib.sha1).digest()
        index = digest[-1] & 0x0F
        binary = struct.unpack(">I", digest[index : index + 4])[0] & 0x7FFFFFFF
        expected = str(binary % (10**_DIGITS)).zfill(_DIGITS)
        if hmac.compare_digest(expected, normalized_code):
            return True
    return False
