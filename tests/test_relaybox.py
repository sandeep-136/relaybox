"""Relaybox tests: migrations, auth, ingest rules, the retry queue and caching."""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_fd, DB_PATH = tempfile.mkstemp(suffix=".db")
os.close(_fd)
os.environ["RELAYBOX_DB"] = DB_PATH
os.environ["RELAYBOX_WORKER_THREAD"] = "0"

import pytest
from fastapi.testclient import TestClient

from relaybox import db, security, worker
from relaybox.main import app


@pytest.fixture()
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def key():
    """A fresh API key, created straight in the database."""
    c = db.connect()
    try:
        db.migrate(c)
        raw, prefix, hashed = security.new_api_key()
        db.insert(c, "api_keys", {"label": "test", "prefix": prefix, "key_hash": hashed,
                                  "created_at": time.time()})
        return raw
    finally:
        c.close()


def auth(key):
    return {"X-API-Key": key}


def make_endpoint(client, key, **kw):
    body = {"name": "Stripe", "target_url": "https://example.test/hook"}
    body.update(kw)
    r = client.post("/api/endpoints", json=body, headers=auth(key))
    assert r.status_code == 201, r.text
    return r.json()


# ---------- migrations ----------

def test_migrations_apply_once_and_are_recorded():
    c = db.connect()
    try:
        db.migrate(c)
        assert db.migrate(c) == []                     # idempotent
        versions = [m["version"] for m in db.applied_migrations(c)]
        assert versions == ["0001", "0002"]
        cols = [r["name"] for r in db.rows(c, "PRAGMA table_info(endpoints)")]
        assert "rate_limit_per_minute" in cols          # the second migration ran
    finally:
        c.close()


def test_status_is_public_and_reports_the_queue(client):
    r = client.get("/api/status")
    assert r.status_code == 200
    body = r.json()
    assert body["migrations"] == ["0001", "0002"]
    assert set(body["queue"]) == {"pending", "delivered", "failed"}


# ---------- auth ----------

def test_api_key_is_required(client):
    assert client.get("/api/endpoints").status_code == 401
    assert client.get("/api/endpoints", headers=auth("rb_nope")).status_code == 401


def test_a_working_key_gets_through(client, key):
    assert client.get("/api/endpoints", headers=auth(key)).status_code == 200


def test_revoked_key_stops_working(client, key):
    r = client.post("/api/keys", json={"label": "throwaway"}, headers=auth(key))
    assert r.status_code == 201
    new_key, kid = r.json()["key"], r.json()["id"]
    assert client.get("/api/endpoints", headers=auth(new_key)).status_code == 200
    assert client.delete("/api/keys/%d" % kid, headers=auth(key)).status_code == 200
    assert client.get("/api/endpoints", headers=auth(new_key)).status_code == 401


def test_key_list_never_shows_the_key_itself(client, key):
    client.post("/api/keys", json={"label": "deploy"}, headers=auth(key))
    rows = client.get("/api/keys", headers=auth(key)).json()["keys"]
    assert rows and all("key" not in r for r in rows)
    assert all(r["prefix"].startswith("rb_") for r in rows)


# ---------- endpoints ----------

def test_endpoint_creation_shows_the_secret_once(client, key):
    created = make_endpoint(client, key)
    assert created["secret"].startswith("whsec_")
    assert created["ingest_url"].startswith("/in/")
    listed = client.get("/api/endpoints", headers=auth(key)).json()["endpoints"]
    assert listed and all("secret" not in e for e in listed)


def test_rotate_secret_returns_a_new_one(client, key):
    ep = make_endpoint(client, key)
    r = client.post("/api/endpoints/%d/rotate-secret" % ep["id"], headers=auth(key))
    assert r.status_code == 200 and r.json()["secret"] != ep["secret"]


# ---------- ingest ----------

def test_ingest_stores_a_pending_delivery(client, key):
    ep = make_endpoint(client, key)
    r = client.post("/in/" + ep["token"], json={"event": "charge.succeeded"})
    assert r.status_code == 202
    did = r.json()["delivery_id"]
    detail = client.get("/api/deliveries/%d" % did, headers=auth(key)).json()
    assert detail["state"] == "pending" and detail["body_bytes"] > 0


def test_unknown_token_is_a_404(client):
    assert client.post("/in/nope", json={}).status_code == 404


def test_paused_endpoint_refuses_new_work(client, key):
    ep = make_endpoint(client, key)
    assert client.post("/api/endpoints/%d/pause" % ep["id"], headers=auth(key)).status_code == 200
    assert client.post("/in/" + ep["token"], json={}).status_code == 409
    assert client.post("/api/endpoints/%d/resume" % ep["id"], headers=auth(key)).status_code == 200
    assert client.post("/in/" + ep["token"], json={}).status_code == 202


def test_payload_over_the_endpoint_limit_is_rejected(client, key):
    ep = make_endpoint(client, key)
    c = db.connect()
    try:
        db.update(c, "endpoints", ep["id"], {"max_body_bytes": 32})
    finally:
        c.close()
    big = {"data": "x" * 200}
    assert client.post("/in/" + ep["token"], json=big).status_code == 413


def test_a_bad_signature_is_rejected_and_a_good_one_accepted(client, key):
    ep = make_endpoint(client, key)
    body = b'{"event":"charge.succeeded"}'
    bad = client.post("/in/" + ep["token"], content=body,
                      headers={"X-Relaybox-Signature": "sha256=deadbeef"})
    assert bad.status_code == 401
    good = client.post("/in/" + ep["token"], content=body,
                       headers={"X-Relaybox-Signature": security.sign(ep["secret"], body)})
    assert good.status_code == 202


def test_idempotency_key_returns_the_same_delivery(client, key):
    ep = make_endpoint(client, key)
    h = {"Idempotency-Key": "evt_123"}
    first = client.post("/in/" + ep["token"], json={"a": 1}, headers=h)
    second = client.post("/in/" + ep["token"], json={"a": 1}, headers=h)
    assert first.status_code == 202 and second.status_code == 200
    assert first.json()["delivery_id"] == second.json()["delivery_id"]
    assert second.json()["duplicate"] is True


def test_ingest_rate_limit_answers_429_with_retry_after(client, key):
    ep = make_endpoint(client, key)
    c = db.connect()
    try:
        db.update(c, "endpoints", ep["id"], {"rate_limit_per_minute": 2})
    finally:
        c.close()
    codes = [client.post("/in/" + ep["token"], json={"i": i}).status_code for i in range(3)]
    assert codes == [202, 202, 429]
    r = client.post("/in/" + ep["token"], json={"i": 9})
    assert r.headers["retry-after"].isdigit()
    assert r.headers["x-ratelimit-remaining"] == "0"


# ---------- the queue ----------

def _delivery_for(ep, client):
    return client.post("/in/" + ep["token"], json={"event": "x"}).json()["delivery_id"]


def test_worker_delivers_and_records_the_attempt(client, key):
    ep = make_endpoint(client, key)
    did = _delivery_for(ep, client)
    sent = []
    c = db.connect()
    try:
        out = worker.run_once(c, now=time.time(),
                              sender=lambda url, body, headers: (sent.append(headers) or (200, "")))
        assert out["delivered"] >= 1
        assert sent and sent[-1]["X-Relaybox-Signature"].startswith("sha256=")
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        assert row["state"] == "delivered" and row["attempts"] == 1
        attempts = db.rows(c, "SELECT * FROM attempts WHERE delivery_id = ?", (did,))
        assert len(attempts) == 1 and attempts[0]["status_code"] == 200
    finally:
        c.close()


def test_a_failure_is_retried_on_the_backoff_schedule(client, key):
    ep = make_endpoint(client, key)
    did = _delivery_for(ep, client)
    c = db.connect()
    try:
        now = time.time()
        worker.run_once(c, now=now, sender=lambda u, b, h: (500, "http_500"))
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        assert row["state"] == "pending" and row["attempts"] == 1
        assert row["next_attempt_at"] == pytest.approx(now + 5, abs=1)
        # not due yet: a second pass does nothing
        out = worker.run_once(c, now=now + 1, sender=lambda u, b, h: (500, "http_500"))
        assert out["sent"] == 0
        # due: attempt two, next wait doubles
        worker.run_once(c, now=now + 6, sender=lambda u, b, h: (500, "http_500"))
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        assert row["attempts"] == 2
        assert row["next_attempt_at"] == pytest.approx(now + 6 + 10, abs=1)
    finally:
        c.close()


def test_after_the_last_attempt_the_delivery_is_failed(client, key):
    ep = make_endpoint(client, key)
    did = _delivery_for(ep, client)
    c = db.connect()
    try:
        db.update(c, "endpoints", ep["id"], {"max_attempts": 2})
        now = time.time()
        worker.run_once(c, now=now, sender=lambda u, b, h: (503, "http_503"))
        worker.run_once(c, now=now + 6, sender=lambda u, b, h: (503, "http_503"))
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        assert row["state"] == "failed" and row["attempts"] == 2
        assert "503" in row["last_error"]
    finally:
        c.close()


def test_a_paused_endpoint_is_not_forwarded(client, key):
    ep = make_endpoint(client, key)
    did = _delivery_for(ep, client)
    client.post("/api/endpoints/%d/pause" % ep["id"], headers=auth(key))
    c = db.connect()
    try:
        out = worker.run_once(c, now=time.time(), sender=lambda u, b, h: (200, ""))
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        assert out["sent"] == 0 and row["state"] == "pending"
    finally:
        c.close()


def test_backoff_schedule_is_bounded():
    assert [worker.backoff_seconds(n) for n in range(1, 8)] == [5, 10, 20, 40, 80, 160, 300]
    assert worker.backoff_seconds(50) == 300


def test_replay_puts_a_failed_delivery_back_in_the_queue(client, key):
    ep = make_endpoint(client, key)
    did = _delivery_for(ep, client)
    c = db.connect()
    try:
        db.update(c, "deliveries", did, {"state": "failed", "attempts": 3})
    finally:
        c.close()
    r = client.post("/api/deliveries/%d/replay" % did, headers=auth(key))
    assert r.status_code == 200 and r.json()["state"] == "pending"
    c = db.connect()
    try:
        row = db.one(c, "SELECT * FROM deliveries WHERE id = ?", (did,))
        assert row["state"] == "pending" and row["next_attempt_at"] is not None
    finally:
        c.close()


# ---------- reads: cache, pagination ----------

def test_list_endpoints_sends_an_etag_and_honours_it(client, key):
    make_endpoint(client, key)
    first = client.get("/api/endpoints", headers=auth(key))
    tag = first.headers["etag"]
    assert tag.startswith('W/"')
    second = client.get("/api/endpoints", headers={**auth(key), "If-None-Match": tag})
    assert second.status_code == 304 and second.content == b""


def test_deliveries_paginate(client, key):
    ep = make_endpoint(client, key)
    for i in range(5):
        _delivery_for(ep, client)
    page1 = client.get("/api/deliveries", params={"endpoint_id": ep["id"], "limit": 2},
                       headers=auth(key)).json()
    assert page1["count"] == 2 and page1["has_more"] is True
    page2 = client.get("/api/deliveries", params={"endpoint_id": ep["id"], "limit": 2,
                                                  "before_id": page1["next_before_id"]},
                       headers=auth(key)).json()
    ids1 = {d["id"] for d in page1["deliveries"]}
    ids2 = {d["id"] for d in page2["deliveries"]}
    assert ids1.isdisjoint(ids2)


def test_delivery_detail_carries_the_attempt_log(client, key):
    ep = make_endpoint(client, key)
    did = _delivery_for(ep, client)
    c = db.connect()
    try:
        worker.run_once(c, now=time.time(), sender=lambda u, b, h: (500, "http_500"))
    finally:
        c.close()
    detail = client.get("/api/deliveries/%d" % did, headers=auth(key)).json()
    assert len(detail["attempt_log"]) == 1
    assert detail["attempt_log"][0]["status_code"] == 500


def test_worker_can_be_run_by_hand_through_the_api(client, key):
    ep = make_endpoint(client, key)
    _delivery_for(ep, client)
    r = client.post("/api/worker/run-once", headers=auth(key))
    assert r.status_code == 200 and "sent" in r.json()
