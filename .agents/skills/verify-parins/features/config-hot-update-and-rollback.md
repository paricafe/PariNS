# Configuration hot update and rollback

Configuration hot update applies supported cache and policy changes while keeping the DNS listeners and running `generation` intact, enforces optimistic `revision` concurrency, and restores the previous configuration via rollback.

## Sub-features

- `revision-conflict` rejects `PUT /api/config` carrying a stale `revision`.
- `cache-hot-apply` increments `revision` and replaces the cache instance while keeping `generation` unchanged (`restart_required: false`).
- `rollback-previous` restores the previous TOML via `POST /api/config/rollback` and increments `revision` again.

## How to get to it (user POV)

- Edit TOML in the console editor, validate, save, and use Undo last save.
- Call `GET /api/config`, `PUT /api/config`, and `POST /api/config/rollback`.

## Driving it with curl and dns-harness

Preconditions:

- Initial setup completed at `revision == 1`, `generation == 1`.

- **Reject stale revision.** Submit `PUT /api/config` with `"revision": 0` and capture HTTP code `409` with `error.code == "REVISION"`.
- **Apply cache-only edit.** Change `max_ttl_secs` from `60` to `120` in TOML and submit `PUT /api/config` with `"revision": 1`:
  ```sh
  sed 's/max_ttl_secs = 60/max_ttl_secs = 120/' "$RUN_DIR/init.toml" >"$RUN_DIR/hot.toml"
  node -e 'const fs=require("fs"); console.log(JSON.stringify({toml:fs.readFileSync(process.argv[1],"utf8"),revision:1}))' \
    "$RUN_DIR/hot.toml" >"$RUN_DIR/hot-body.json"
  curl -fsS -X PUT -b "$RUN_DIR/cookies.txt" \
    -H "Origin: http://127.0.0.1:$WEB_PORT" \
    -H "Content-Type: application/json" \
    -H "x-parins-session: $BINDING" \
    -d @"$RUN_DIR/hot-body.json" \
    "http://127.0.0.1:$WEB_PORT/api/config" >"$EVIDENCE_DIR/hot-apply.json"
  ```
  Expect `revision == 2` and `restart_required == false`.
- **Confirm live generation preserved.** Read `GET /api/status` and `GET /api/config`:
  ```sh
  curl -fsS -b "$RUN_DIR/cookies.txt" \
    -H "x-parins-session: $BINDING" \
    "http://127.0.0.1:$WEB_PORT/api/status" >"$EVIDENCE_DIR/status-after-hot.json"
  curl -fsS -b "$RUN_DIR/cookies.txt" \
    -H "x-parins-session: $BINDING" \
    "http://127.0.0.1:$WEB_PORT/api/config" >"$EVIDENCE_DIR/config-after-hot.json"
  ```
  Expect `status.revision == 2`, `status.generation == 1`, `status.running == true`, and `config.has_backup == true`.
- **Rollback.** Call `POST /api/config/rollback` with `{"revision": 2}` and confirm `revision == 3` and `GET /api/config` restores `max_ttl_secs = 60`.

## Gotchas

- Sending identical TOML text in `PUT /api/config` returns the current `revision` unchanged without creating a new backup (`src/manage/mod.rs:1013-1015`).
- Editing `[cache]` fields replaces the `Cache` instance (`Cache.epoch` resets to `0` and a new `cache_token` prefix is generated), so stale tokens from before the edit return `409 CACHE_EPOCH`.
