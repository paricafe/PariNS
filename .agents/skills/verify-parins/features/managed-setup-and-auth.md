# Managed setup and auth

Managed setup and auth initializes an empty PariNS state directory with an administrator account and DNS configuration, verifies cookie plus in-memory binding authentication, and revokes sessions on logout.

## Sub-features

- `setup-token-reject` denies initial setup when `x-parins-setup` is missing or wrong.
- `setup-commit` initializes `state.json` at `revision: 1`, returns an authenticated session binding, and starts the DNS listener.
- `session-binding-guard` rejects authenticated API calls missing `x-parins-session` or `Origin`.
- `login-logout` creates a fresh session with valid credentials and invalidates it on `POST /api/logout`.

## How to get to it (user POV)

- Open `http://127.0.0.1:<WEB_PORT>/` in a browser on an uninitialized state directory and complete the setup wizard with the printed `setup-token`.
- Call `POST /api/setup`, `GET /api/session`, `POST /api/login`, and `POST /api/logout` against the management listener.

## Driving it with curl and dns-harness

Preconditions:

- `Launch` and `Doctor` passed; `GET /api/session` reports `"setup_required": true`.
- `SETUP_TOKEN="$(cat "$RUN_DIR/state/setup-token")"` is a 64-character hex string.

- **Reject bad setup token.** Send `POST /api/setup` with a wrong `x-parins-setup` header:
  ```sh
  curl -sS -o "$EVIDENCE_DIR/bad-setup.json" -w "%{http_code}\n" \
    -H "Origin: http://127.0.0.1:$WEB_PORT" \
    -H "Content-Type: application/json" \
    -H "x-parins-setup: 0000000000000000000000000000000000000000000000000000000000000000" \
    -d '{"username":"admin","password":"verify-password-123","toml":"listen = \"127.0.0.1:0\""}' \
    "http://127.0.0.1:$WEB_PORT/api/setup"
  ```
  Expect HTTP `403` with `error.code == "SETUP_TOKEN"`.
- **Complete setup.** Build the initial TOML targeting `127.0.0.1:$DNS_PORT` and `udp://127.0.0.1:$UPSTREAM_PORT` with `[updates] auto_check = false` and post `POST /api/setup` saving cookies to `$RUN_DIR/cookies.txt`:
  ```sh
  cat >"$RUN_DIR/init.toml" <<EOF
  listen = "127.0.0.1:$DNS_PORT"
  query_timeout_ms = 2000
  tcp_io_timeout_ms = 500
  shutdown_grace_ms = 1000
  max_inflight = 64
  max_tcp_connections = 16

  [updates]
  auto_check = false

  [upstreams]
  servers = ["udp://127.0.0.1:$UPSTREAM_PORT"]

  [cache]
  enabled = true
  max_ttl_secs = 60
  EOF
  node -e 'const fs=require("fs"); console.log(JSON.stringify({username:"admin",password:"verify-password-123",toml:fs.readFileSync(process.argv[1],"utf8")}))' \
    "$RUN_DIR/init.toml" >"$RUN_DIR/setup-body.json"
  curl -fsS -c "$RUN_DIR/cookies.txt" \
    -H "Origin: http://127.0.0.1:$WEB_PORT" \
    -H "Content-Type: application/json" \
    -H "x-parins-setup: $SETUP_TOKEN" \
    -d @"$RUN_DIR/setup-body.json" \
    "http://127.0.0.1:$WEB_PORT/api/setup" >"$EVIDENCE_DIR/setup-ok.json"
  BINDING="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).session.binding)' "$EVIDENCE_DIR/setup-ok.json")"
  ```
  Expect `authenticated == true`, a non-empty `BINDING`, and `RUN_DIR/cookies.txt` containing `parins_session_http`.
- **Confirm status from second view.** Read `GET /api/status`:
  ```sh
  curl -fsS -b "$RUN_DIR/cookies.txt" \
    -H "x-parins-session: $BINDING" \
    "http://127.0.0.1:$WEB_PORT/api/status" >"$EVIDENCE_DIR/status-after-setup.json"
  ```
  Expect `running == true`, `lifecycle_phase == "stable"`, `revision == 1`, `generation == 1`, and `dns_health.ready == true`.
- **Logout and re-login.** Run `POST /api/logout`, confirm `GET /api/status` returns `401`, then run `POST /api/login`:
  ```sh
  curl -fsS -b "$RUN_DIR/cookies.txt" -c "$RUN_DIR/cookies.txt" \
    -H "Origin: http://127.0.0.1:$WEB_PORT" \
    -H "Content-Type: application/json" \
    -H "x-parins-session: $BINDING" \
    -d '{}' "http://127.0.0.1:$WEB_PORT/api/logout" >"$EVIDENCE_DIR/logout.json"
  ```

## Gotchas

- Passwords shorter than 12 bytes fail validation (`src/manage/store.rs`).
- Every unsafe HTTP method (`POST`, `PUT`) requires both `Origin: http://127.0.0.1:$WEB_PORT` and `Content-Type: application/json`.
- Missing or mismatched `x-parins-session` returns `409 SESSION_CHANGED` rather than `401`.
- Failed login/setup attempts share a per-IP attempt budget of 5 attempts (`src/manage/auth_budget.rs`); keep bad-credential checks to 1 attempt per run.
