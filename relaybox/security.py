"""API keys, request signatures, rate limiting and ETags.

All four are small enough to read in one sitting, which is the point: nothing
here needs a framework to be explained.
"""

import hashlib
import hmac
import secrets
import time

KEY_PREFIX = "rb_"


def new_api_key() -> tuple[str, str, str]:
    """(the key shown once, its prefix for the UI, its hash for storage)."""
    key = KEY_PREFIX + secrets.token_hex(20)
    return key, key[:12], hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def lookup_key(conn, key: str):
    from . import db
    if not key:
        return None
    return db.one(conn, "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
                  (hash_key(key),))


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not header:
        return False
    got = header.split("=", 1)[1] if header.startswith("sha256=") else header
    want = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(got.strip(), want)


def take_token(conn, bucket: str, limit: int, window_seconds: int = 60,
               now: float | None = None) -> dict:
    """Fixed-window counter. Returns allowed/remaining/reset_in for the headers."""
    now = time.time() if now is None else now
    window = int(now // window_seconds) * window_seconds
    conn.execute("DELETE FROM rate_limit WHERE window_start < ?", (window - window_seconds,))
    row = conn.execute("SELECT count FROM rate_limit WHERE key_id = ? AND window_start = ?",
                       (_bucket_id(bucket), window)).fetchone()
    used = (row["count"] if row else 0) + 1
    if used == 1:
        conn.execute("INSERT INTO rate_limit (key_id, window_start, count) VALUES (?, ?, 1)",
                     (_bucket_id(bucket), window))
    else:
        conn.execute("UPDATE rate_limit SET count = ? WHERE key_id = ? AND window_start = ?",
                     (used, _bucket_id(bucket), window))
    return {"allowed": used <= limit, "limit": limit,
            "remaining": max(0, limit - used),
            "reset_in": int(window + window_seconds - now)}


def _bucket_id(bucket: str) -> int:
    """Rate-limit rows are keyed by an integer; hash the label into one."""
    return int(hashlib.sha256(bucket.encode()).hexdigest()[:12], 16)


def etag(payload: str) -> str:
    return 'W/"' + hashlib.sha256(payload.encode()).hexdigest()[:24] + '"'
