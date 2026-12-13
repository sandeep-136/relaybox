# Relaybox

A webhook inbox with a retry queue. You create an endpoint, point a sender at
its ingest URL, and Relaybox stores every delivery, forwards it to your target
URL, and retries failures on a fixed backoff schedule. One process, one SQLite
file, no external services.

The repo is the link: Relaybox is a service, so there is no public deployment
of it. It runs with `docker compose up` or `python run.py` and takes about
twenty seconds to start.

## What it does

- **Ingest** `POST /in/{token}` accepts any JSON body, stores it and answers
  `202` with the delivery id. Unknown token `404`, paused endpoint `409`,
  oversized body `413`, wrong signature `401`, over the per-endpoint limit
  `429` with `Retry-After`.
- **Signatures**: if a request carries `X-Relaybox-Signature: sha256=<hex>`,
  it is checked as an HMAC-SHA256 of the raw body against that endpoint's
  secret. Requests without the header are accepted and marked
  `signature_ok: 0`; requests with a wrong one are refused.
- **Idempotency**: `Idempotency-Key` makes a repeat of the same delivery a
  `200` that returns the original id instead of a second row.
- **Retry queue**: a worker thread forwards due deliveries to the endpoint's
  target URL. A non-2xx answer or a network error schedules the next attempt
  at 5, 10, 20, 40, 80, 160, then 300 seconds, up to the endpoint's
  `max_attempts`, after which the delivery is marked `failed` with the last
  error. Every attempt is a row in `attempts` with its status code and error.
- **Replay**: any delivery can be put back in the queue from the UI or
  `POST /api/deliveries/{id}/replay`.
- **API keys**: `rb_` keys are stored as SHA-256 hashes with a 12-character
  prefix kept for display. Revoking is a timestamp, not a delete. Each key has
  its own 600 requests/minute budget, answered with `X-RateLimit-*` headers.
- **Caching**: list endpoints return a weak `ETag` and answer
  `304 Not Modified` when the client sends it back.
- **Migrations**: numbered SQL files under `relaybox/migrations`, applied in
  one transaction each and recorded in `schema_migrations`. Running them twice
  is a no-op; `0002` adds columns to a table that `0001` already created, which
  is what a real second deploy looks like.

## Running it

```bash
pip install -r requirements-dev.txt
python -m relaybox.cli migrate
python -m relaybox.cli key create --label laptop     # prints the key once
python run.py                                        # http://localhost:8000
```

Or with Docker:

```bash
docker compose up --build
docker compose exec relaybox python -m relaybox.cli key create --label me
```

Paste the key into the box at the top of the UI; it stays in that browser's
local storage and is sent as `X-API-Key`.

A round trip by hand:

```bash
KEY=rb_...                                   # from the CLI
EP=$(curl -s -X POST localhost:8000/api/endpoints -H "X-API-Key: $KEY" \
      -H 'Content-Type: application/json' \
      -d '{"name":"demo","target_url":"https://example.com/hook"}')
TOKEN=$(echo "$EP" | python -c 'import json,sys;print(json.load(sys.stdin)["token"])')
curl -i -X POST localhost:8000/in/$TOKEN -H 'Content-Type: application/json' -d '{"event":"ping"}'
curl -s -X POST localhost:8000/api/worker/run-once -H "X-API-Key: $KEY"
```

## API

| Method | Path | What it does |
| --- | --- | --- |
| POST | `/in/{token}` | ingest a delivery (no API key; the token is the credential) |
| GET | `/api/status` | version, commit, queue depth, applied migrations (public) |
| GET | `/api/endpoints` | list endpoints (secret never included) |
| POST | `/api/endpoints` | create one; the secret is returned once |
| POST | `/api/endpoints/{id}/pause` · `/resume` | stop or restart forwarding |
| POST | `/api/endpoints/{id}/rotate-secret` | new signing secret, shown once |
| GET | `/api/deliveries` | list, filter by endpoint and state, `limit` + `before_id` paging |
| GET | `/api/deliveries/{id}` | one delivery with its attempt log |
| POST | `/api/deliveries/{id}/replay` | put it back in the queue |
| GET · POST | `/api/keys` | list prefixes · create a key (returned once) |
| DELETE | `/api/keys/{id}` | revoke |
| POST | `/api/worker/run-once` | forward what is due right now, return the counts |

Everything under `/api/` except `/api/status` needs `X-API-Key`.

## Tests

```bash
python -m pytest tests -q      # 25 tests
```

They cover the migration runner (including running it twice), key auth and
revocation, the ingest rules above, the retry schedule driven by an injected
clock and an injected sender, replay, ETag `304`, and pagination. The worker
is tested as a pure function, so no test sleeps or touches the network.

## Limits worth knowing

- **One process.** The worker is a thread inside the web process, and SQLite
  is the queue. That is honest for a single instance and wrong for several:
  two processes would need a lease or a real queue. The code says so rather
  than pretending otherwise.
- **Fixed-window rate limiting** allows a burst across a window boundary. A
  sliding window or a token bucket would smooth it; this one is four lines and
  readable.
- **Retries are at-least-once.** A delivery can arrive twice if the target
  succeeds and the connection drops before the response is read. The
  `X-Relaybox-Delivery` header is the id to de-duplicate on.
- **No TLS termination, no auth on the ingest path beyond the token and the
  optional signature.** Run it behind a proxy if it is exposed.

A project by Sandeep Sagar
