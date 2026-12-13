"""Relaybox - a webhook inbox with a retry queue. FastAPI application."""

import json
import os
import secrets
import time

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import db, security, worker

VERSION = "0.1.0"
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static")

app = FastAPI(title="Relaybox", version=VERSION,
              description="Receives webhooks, stores every delivery, forwards it to your "
                          "target URL and retries failures with exponential backoff.")

WORKER_ENABLED = os.environ.get("RELAYBOX_WORKER", "1") == "1"


def conn():
    c = db.connect()
    db.migrate(c)
    return c


def commit_sha() -> str:
    for path in (os.environ.get("RELAYBOX_COMMIT_FILE"),
                 os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "COMMIT")):
        if path and os.path.exists(path):
            return open(path, encoding="utf-8").read().strip()
    return os.environ.get("RELAYBOX_COMMIT", "dev")


@app.on_event("startup")
def startup() -> None:
    c = conn()
    c.close()
    if WORKER_ENABLED and os.environ.get("RELAYBOX_WORKER_THREAD", "1") == "1":
        worker.start_thread(os.environ.get("RELAYBOX_DB", db.DEFAULT_DB))


# ---------- helpers ----------

def require_key(request: Request):
    key = request.headers.get("x-api-key", "")
    c = conn()
    try:
        row = security.lookup_key(c, key)
        if not row:
            raise HTTPException(401, "invalid or missing API key")
        budget = security.take_token(c, "key:%d" % row["id"], 600, 60)
        if not budget["allowed"]:
            raise HTTPException(429, "rate limit exceeded", headers={
                "Retry-After": str(budget["reset_in"]),
                "X-RateLimit-Limit": str(budget["limit"]),
                "X-RateLimit-Remaining": "0"})
        return row
    finally:
        c.close()


def cached(request: Request, payload: dict):
    body = json.dumps(payload, sort_keys=True, default=str)
    tag = security.etag(body)
    if request.headers.get("if-none-match") == tag:
        return Response(status_code=304, headers={"ETag": tag, "Cache-Control": "no-cache"})
    return JSONResponse(payload, headers={"ETag": tag, "Cache-Control": "no-cache"})


def public_endpoint(row: dict) -> dict:
    """An endpoint as the API shows it: the secret only on creation."""
    return {k: row[k] for k in ("id", "name", "token", "target_url", "status", "created_at",
                                "rate_limit_per_minute", "max_body_bytes", "max_attempts")}


# ---------- ingest ----------

@app.post("/in/{token}", status_code=202)
async def ingest(token: str, request: Request):
    raw = await request.body()
    c = conn()
    try:
        ep = db.one(c, "SELECT * FROM endpoints WHERE token = ?", (token,))
        if not ep:
            raise HTTPException(404, "unknown endpoint")
        if ep["status"] != "active":
            raise HTTPException(409, "endpoint is paused")
        if len(raw) > ep["max_body_bytes"]:
            raise HTTPException(413, "payload larger than this endpoint accepts")
        budget = security.take_token(c, "ep:%d" % ep["id"], ep["rate_limit_per_minute"], 60)
        if not budget["allowed"]:
            raise HTTPException(429, "endpoint rate limit exceeded",
                                headers={"Retry-After": str(budget["reset_in"]),
                                         "X-RateLimit-Limit": str(budget["limit"]),
                                         "X-RateLimit-Remaining": "0"})
        sig = request.headers.get("x-relaybox-signature")
        signature_ok = True if not sig else security.verify_signature(ep["secret"], raw, sig)
        if sig and not signature_ok:
            raise HTTPException(401, "signature does not match this endpoint's secret")
        idem = request.headers.get("idempotency-key")
        if idem:
            seen = db.one(c, "SELECT id, state FROM deliveries WHERE endpoint_id = ? "
                             "AND idempotency_key = ?", (ep["id"], idem))
            if seen:
                return JSONResponse({"delivery_id": seen["id"], "state": seen["state"],
                                     "duplicate": True}, status_code=200,
                                    headers={"X-RateLimit-Remaining": str(budget["remaining"])})
        now = time.time()
        did = db.insert(c, "deliveries", {
            "endpoint_id": ep["id"], "received_at": now, "body": raw.decode("utf-8", "replace"),
            "body_bytes": len(raw), "idempotency_key": idem,
            "headers": json.dumps({k.lower(): v for k, v in request.headers.items()
                                   if k.lower() in ("content-type", "user-agent")}),
            "signature_ok": 1 if signature_ok else 0, "state": "pending",
            "next_attempt_at": now, "updated_at": now})
        return JSONResponse({"delivery_id": did, "state": "pending"},
                            status_code=202, headers={
                                "X-RateLimit-Limit": str(budget["limit"]),
                                "X-RateLimit-Remaining": str(budget["remaining"]),
                                "Location": "/api/deliveries/%d" % did})
    finally:
        c.close()


# ---------- endpoints ----------

@app.get("/api/endpoints")
def list_endpoints(request: Request):
    require_key(request)
    c = conn()
    try:
        rows = db.rows(c, "SELECT * FROM endpoints ORDER BY id DESC")
        return cached(request, {"count": len(rows), "endpoints": [public_endpoint(r) for r in rows]})
    finally:
        c.close()


@app.post("/api/endpoints", status_code=201)
def create_endpoint(request: Request, body: dict):
    require_key(request)
    name = (body.get("name") or "").strip()
    target = (body.get("target_url") or "").strip()
    if not name or not target.startswith(("http://", "https://")):
        raise HTTPException(422, "name and an http(s) target_url are required")
    c = conn()
    try:
        row = {"name": name, "token": secrets.token_urlsafe(18), "target_url": target,
               "secret": "whsec_" + secrets.token_hex(24), "status": "active",
               "created_at": time.time()}
        eid = db.insert(c, "endpoints", row)
        row = db.one(c, "SELECT * FROM endpoints WHERE id = ?", (eid,))
        out = public_endpoint(row)
        out["secret"] = row["secret"]          # shown once, at creation
        out["ingest_url"] = "/in/%s" % row["token"]
        return out
    finally:
        c.close()


@app.post("/api/endpoints/{eid}/pause")
def pause_endpoint(request: Request, eid: int):
    require_key(request)
    return _set_status(eid, "paused")


@app.post("/api/endpoints/{eid}/resume")
def resume_endpoint(request: Request, eid: int):
    require_key(request)
    return _set_status(eid, "active")


def _set_status(eid: int, status: str):
    c = conn()
    try:
        if not db.one(c, "SELECT id FROM endpoints WHERE id = ?", (eid,)):
            raise HTTPException(404, "endpoint not found")
        db.update(c, "endpoints", eid, {"status": status})
        return {"id": eid, "status": status}
    finally:
        c.close()


@app.post("/api/endpoints/{eid}/rotate-secret")
def rotate_secret(request: Request, eid: int):
    require_key(request)
    c = conn()
    try:
        if not db.one(c, "SELECT id FROM endpoints WHERE id = ?", (eid,)):
            raise HTTPException(404, "endpoint not found")
        secret = "whsec_" + secrets.token_hex(24)
        db.update(c, "endpoints", eid, {"secret": secret})
        return {"id": eid, "secret": secret}
    finally:
        c.close()


# ---------- deliveries ----------

@app.get("/api/deliveries")
def list_deliveries(request: Request, endpoint_id: int | None = None,
                    state: str | None = None, limit: int = 20, before_id: int | None = None):
    require_key(request)
    limit = max(1, min(limit, 100))
    sql = "SELECT id, endpoint_id, received_at, body_bytes, state, attempts, last_error, " \
          "signature_ok, idempotency_key FROM deliveries WHERE 1 = 1"
    params: list = []
    if endpoint_id:
        sql += " AND endpoint_id = ?"
        params.append(endpoint_id)
    if state:
        sql += " AND state = ?"
        params.append(state)
    if before_id:
        sql += " AND id < ?"
        params.append(before_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit + 1)
    c = conn()
    try:
        rows = db.rows(c, sql, tuple(params))
        more = len(rows) > limit
        rows = rows[:limit]
        return cached(request, {"count": len(rows), "has_more": more,
                                "next_before_id": rows[-1]["id"] if more and rows else None,
                                "deliveries": rows})
    finally:
        c.close()


@app.get("/api/deliveries/{did}")
def get_delivery(request: Request, did: int):
    require_key(request)
    c = conn()
    try:
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        if not row:
            raise HTTPException(404, "delivery not found")
        row["headers"] = json.loads(row["headers"] or "{}")
        row["attempt_log"] = db.rows(c, "SELECT * FROM attempts WHERE delivery_id = ? "
                                        "ORDER BY attempt_no", (did,))
        return cached(request, row)
    finally:
        c.close()


@app.post("/api/deliveries/{did}/replay")
def replay_delivery(request: Request, did: int):
    require_key(request)
    c = conn()
    try:
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        if not row:
            raise HTTPException(404, "delivery not found")
        now = time.time()
        db.update(c, "deliveries", did, {"state": "pending", "next_attempt_at": now,
                                         "updated_at": now})
        return {"id": did, "state": "pending", "queued_at": now}
    finally:
        c.close()


# ---------- keys ----------

@app.get("/api/keys")
def list_keys(request: Request):
    require_key(request)
    c = conn()
    try:
        rows = db.rows(c, "SELECT id, label, prefix, created_at, revoked_at FROM api_keys "
                          "ORDER BY id DESC")
        return cached(request, {"count": len(rows), "keys": rows})
    finally:
        c.close()


@app.post("/api/keys", status_code=201)
def create_key(request: Request, body: dict):
    require_key(request)
    label = (body.get("label") or "").strip()
    if not label:
        raise HTTPException(422, "label is required")
    key, prefix, hashed = security.new_api_key()
    c = conn()
    try:
        kid = db.insert(c, "api_keys", {"label": label, "prefix": prefix, "key_hash": hashed,
                                        "created_at": time.time()})
        return {"id": kid, "label": label, "prefix": prefix, "key": key}
    finally:
        c.close()


@app.delete("/api/keys/{kid}")
def revoke_key(request: Request, kid: int):
    require_key(request)
    c = conn()
    try:
        if not db.one(c, "SELECT id FROM api_keys WHERE id = ?", (kid,)):
            raise HTTPException(404, "key not found")
        db.update(c, "api_keys", kid, {"revoked_at": time.time()})
        return {"id": kid, "revoked": True}
    finally:
        c.close()


# ---------- ops ----------

@app.get("/api/status")
def status():
    c = conn()
    try:
        pending = db.one(c, "SELECT COUNT(*) AS n FROM deliveries WHERE state = 'pending'")["n"]
        delivered = db.one(c, "SELECT COUNT(*) AS n FROM deliveries WHERE state = 'delivered'")["n"]
        failed = db.one(c, "SELECT COUNT(*) AS n FROM deliveries WHERE state = 'failed'")["n"]
        endpoints = db.one(c, "SELECT COUNT(*) AS n FROM endpoints")["n"]
        return {"version": VERSION, "commit": commit_sha(), "worker": WORKER_ENABLED,
                "queue": {"pending": pending, "delivered": delivered, "failed": failed},
                "endpoints": endpoints,
                "migrations": [m["version"] for m in db.applied_migrations(c)]}
    finally:
        c.close()


@app.post("/api/worker/run-once")
def run_worker_once(request: Request):
    """Run one pass of the queue by hand. Handy in a demo and in a test."""
    require_key(request)
    c = conn()
    try:
        return worker.run_once(c)
    finally:
        c.close()


# ---------- UI ----------

app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))
