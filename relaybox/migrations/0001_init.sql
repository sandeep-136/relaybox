CREATE TABLE endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    target_url TEXT NOT NULL,
    secret TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',   -- active | paused
    created_at REAL NOT NULL
);

CREATE TABLE deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    received_at REAL NOT NULL,
    body TEXT NOT NULL,
    body_bytes INTEGER NOT NULL,
    headers TEXT NOT NULL DEFAULT '{}',
    idempotency_key TEXT,
    signature_ok INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL DEFAULT 'pending',   -- pending | delivered | failed
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);

CREATE UNIQUE INDEX idx_delivery_idempotency ON deliveries(endpoint_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_delivery_queue ON deliveries(state, next_attempt_at);
CREATE INDEX idx_delivery_endpoint ON deliveries(endpoint_id, received_at);

CREATE TABLE attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id INTEGER NOT NULL REFERENCES deliveries(id) ON DELETE CASCADE,
    attempt_no INTEGER NOT NULL,
    started_at REAL NOT NULL,
    finished_at REAL NOT NULL,
    status_code INTEGER,
    duration_ms INTEGER NOT NULL,
    error TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_attempt_delivery ON attempts(delivery_id, attempt_no);

CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_at REAL NOT NULL,
    revoked_at REAL
);

CREATE TABLE rate_limit (
    key_id INTEGER NOT NULL,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, window_start)
);
