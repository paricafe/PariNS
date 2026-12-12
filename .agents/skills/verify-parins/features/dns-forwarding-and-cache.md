# DNS forwarding and cache

DNS forwarding and cache answers client UDP queries via the configured upstream on a cache miss, serves repeated queries locally without touching the upstream, and exposes live cache inspection and epoch-checked invalidation.

## Sub-features

- `forward-miss` forwards an uncached A query to the loopback upstream and returns `192.0.2.42`.
- `cache-hit` answers the second identical query locally without incrementing upstream query logs.
- `cache-inspect` reports cached entries, remaining TTL, and current `cache_token` via `POST /api/cache/inspect`.
- `cache-invalidate` clears targeted entries when supplied the matching `cache_token` and forces a fresh upstream miss.

## How to get to it (user POV)

- Send DNS UDP queries to `127.0.0.1:<DNS_PORT>`.
- Open the console cache inspection view or call `POST /api/cache/inspect` and `POST /api/cache/invalidate`.

## Driving it with curl and dns-harness

Preconditions:

- Setup succeeded and `GET /api/status` reports `running == true` and `dns_health.ready == true`.
- `EVIDENCE_DIR/upstream-queries.jsonl` currently has 0 lines (or record its starting line count).

- **First query (miss).** Query `verify.example.test`:
  ```sh
  node .agents/skills/verify-parins/scripts/dns-harness.mjs query \
    --port "$DNS_PORT" --name "verify.example.test" --type A >"$EVIDENCE_DIR/dns-miss.json"
  ```
  Expect `rcode == 0`, answer data `"192.0.2.42"`, and upstream log count increased by `1`.
- **Second query (hit).** Query `verify.example.test` again:
  ```sh
  node .agents/skills/verify-parins/scripts/dns-harness.mjs query \
    --port "$DNS_PORT" --name "verify.example.test" --type A >"$EVIDENCE_DIR/dns-hit.json"
  ```
  Expect `rcode == 0`, answer data `"192.0.2.42"`, and upstream log line count unchanged (`1` total).
- **Inspect cache.** Call `POST /api/cache/inspect`:
  ```sh
  curl -fsS -b "$RUN_DIR/cookies.txt" \
    -H "Origin: http://127.0.0.1:$WEB_PORT" \
    -H "Content-Type: application/json" \
    -H "x-parins-session: $BINDING" \
    -d '{"name":"verify.example.test","qtype":"A"}' \
    "http://127.0.0.1:$WEB_PORT/api/cache/inspect" >"$EVIDENCE_DIR/cache-inspect.json"
  ```
  Expect `explanation.state == "fresh"`, at least 1 variant in `inspection.variants`, and a `cache_token` string (`<hex>:<epoch>`).
- **Invalidate and re-query.** Extract `cache_token`, call `POST /api/cache/invalidate` with `{"cache_token": "...", "name": "verify.example.test"}`, confirm `removed >= 1`, then run a third DNS query and verify upstream log line count increments to `2`.

## Gotchas

- `max_ttl_secs = 0` or bypass cache rules disable caching; keep `max_ttl_secs >= 10` in the setup config so the second query does not expire mid-test.
- `POST /api/cache/invalidate` returns `409 CACHE_EPOCH` if `cache_token` is stale after another invalidation or cache replacement.
