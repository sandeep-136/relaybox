"""The forwarding worker: one pure function plus a thread that calls it.

run_once() takes the clock and the sender as arguments, so a test can drive it
through a full retry schedule without sleeping and without a network.
"""

import json
import threading
import time
import urllib.error
import urllib.request

from . import db, security

BASE_DELAY = 5          # seconds
MAX_DELAY = 300
TIMEOUT = 10


def backoff_seconds(attempt_no: int) -> int:
    """5s, 10s, 20s, 40s, 80s, 160s, then 300s for every later attempt."""
    return min(MAX_DELAY, BASE_DELAY * (2 ** max(0, attempt_no - 1)))


def http_sender(url: str, body: bytes, headers: dict) -> tuple[int | None, str]:
    """Deliver one request. Returns (status_code, error). 2xx is success."""
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={**headers, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            resp.read(2048)
            return resp.status, "" if 200 <= resp.status < 300 else "http_%d" % resp.status
    except urllib.error.HTTPError as exc:
        return exc.code, "http_%d" % exc.code
    except Exception as exc:                     # timeouts, DNS, refused
        return None, "%s: %s" % (type(exc).__name__, exc)


def due_deliveries(conn, now: float, limit: int = 20) -> list[dict]:
    return db.rows(conn, "SELECT * FROM deliveries WHERE state = 'pending' "
                         "AND (next_attempt_at IS NULL OR next_attempt_at <= ?) "
                         "ORDER BY next_attempt_at, id LIMIT ?", (now, limit))


def run_once(conn, now: float | None = None, sender=http_sender, limit: int = 20) -> dict:
    """Forward everything that is due. Returns counts for the log line."""
    now = time.time() if now is None else now
    sent = delivered = retried = failed = 0
    for d in due_deliveries(conn, now, limit):
        endpoint = db.one(conn, "SELECT * FROM endpoints WHERE id = ?", (d["endpoint_id"],))
        if not endpoint or endpoint["status"] != "active":
            continue
        attempt_no = d["attempts"] + 1
        started = now
        body = d["body"].encode()
        signature = security.sign(endpoint["secret"], body)
        headers = {"X-Relaybox-Delivery": str(d["id"]),
                   "X-Relaybox-Attempt": str(attempt_no),
                   "X-Relaybox-Signature": signature}
        status_code, error = sender(endpoint["target_url"], body, headers)
        sent += 1
        ok = status_code is not None and 200 <= status_code < 300
        db.insert(conn, "attempts", {
            "delivery_id": d["id"], "attempt_no": attempt_no,
            "started_at": started, "finished_at": now,
            "status_code": status_code, "duration_ms": 0, "error": error})
        if ok:
            delivered += 1
            db.update(conn, "deliveries", d["id"], {
                "state": "delivered", "attempts": attempt_no, "last_error": "",
                "next_attempt_at": None, "updated_at": now})
            continue
        if attempt_no >= endpoint["max_attempts"]:
            failed += 1
            db.update(conn, "deliveries", d["id"], {
                "state": "failed", "attempts": attempt_no, "last_error": error or "http error",
                "next_attempt_at": None, "updated_at": now})
            continue
        retried += 1
        db.update(conn, "deliveries", d["id"], {
            "attempts": attempt_no, "last_error": error or "http error",
            "next_attempt_at": now + backoff_seconds(attempt_no), "updated_at": now})
    return {"sent": sent, "delivered": delivered, "retried": retried, "failed": failed}


def start_thread(db_path: str, interval: float = 2.0) -> threading.Thread:
    stop = threading.Event()

    def loop():
        conn = db.connect(db_path)
        try:
            while not stop.is_set():
                try:
                    run_once(conn)
                except Exception:              # never kill the worker thread
                    pass
                stop.wait(interval)
        finally:
            conn.close()

    t = threading.Thread(target=loop, name="relaybox-worker", daemon=True)
    t.start()
    return t
