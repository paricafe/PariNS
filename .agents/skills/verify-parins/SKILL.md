---
name: verify-parins
description: "End-to-end verification skill for PariNS in a fully isolated temporary directory on loopback high ports. Use when verifying the management HTTP API, embedded console document, setup/login/session binding, live UDP DNS forwarding and cache hits, or configuration hot-updates without touching host DNS, firewall rules, certificates, or system services."
---

# Verify PariNS end-to-end

This skill drives a real compiled `parins` binary in a disposable temporary state directory with loopback high ports and a synthetic local UDP upstream. Every check stays local to `127.0.0.1` and never changes host DNS, firewall rules, certificate trust, or system services.

Never run disposable-CI-only acceptance suites (`scripts/test-systemd.sh`, `scripts/test-udp.sh`, `scripts/test-update-reboot.py`) on a developer workstation.

## Feature map

Read [features/README.md](./features/README.md) before driving features. It indexes every verified user journey:

- [Managed setup and auth](./features/managed-setup-and-auth.md)
- [DNS forwarding and cache](./features/dns-forwarding-and-cache.md)
- [Configuration hot update and rollback](./features/config-hot-update-and-rollback.md)
- [CLI check and file mode](./features/cli-check-and-file-mode.md)

## Preconditions and build

`src/manage/assets.rs` embeds `web/dist/` at compile time. Build the web console and binary first if `./target/debug/parins` (or `./target/release/parins`) is missing:

```sh
cd web && npm ci --ignore-scripts && npm run build && cd ..
cargo build --locked --bin parins
```

Pick `PARINS_BIN="${PARINS_BIN:-./target/debug/parins}"`. Ensure `node` (`>= 22`) and `curl` are on `PATH`.

## Launch

Always create two separate temporary directories: `RUN_DIR` for ephemeral runtime state and `EVIDENCE_DIR` for proof artifacts that must survive cleanup.

```sh
RUN_DIR="$(mktemp -d)"
EVIDENCE_DIR="$(mktemp -d)"
mkdir -p "$RUN_DIR/state"
chmod 700 "$RUN_DIR/state"

PORTS_JSON="$(node .agents/skills/verify-parins/scripts/dns-harness.mjs free-ports)"
WEB_PORT="$(node -e "console.log(JSON.parse(process.argv[1]).webPort)" "$PORTS_JSON")"
DNS_PORT="$(node -e "console.log(JSON.parse(process.argv[1]).dnsPort)" "$PORTS_JSON")"
UPSTREAM_PORT="$(node -e "console.log(JSON.parse(process.argv[1]).upstreamPort)" "$PORTS_JSON")"

node .agents/skills/verify-parins/scripts/dns-harness.mjs mock-upstream \
  --port "$UPSTREAM_PORT" --ip 192.0.2.42 --ttl 60 \
  --pid-file "$RUN_DIR/upstream.pid" \
  --log-file "$EVIDENCE_DIR/upstream-queries.jsonl" \
  >"$EVIDENCE_DIR/mock-upstream.log" 2>&1 &

"$PARINS_BIN" --manage --state-dir "$RUN_DIR/state" --web-listen "127.0.0.1:$WEB_PORT" \
  >"$EVIDENCE_DIR/parins.stdout.log" 2>"$EVIDENCE_DIR/parins.stderr.log" &
echo "$!" >"$RUN_DIR/parins.pid"
```

Readiness wait (HTTP API ready and `setup-token` present, not bare TCP connect):

```sh
for _ in $(seq 1 40); do
  if [ -f "$RUN_DIR/state/setup-token" ] && \
     curl -fsS "http://127.0.0.1:$WEB_PORT/api/session" >"$EVIDENCE_DIR/initial-session.json" 2>/dev/null; then
    break
  fi
  sleep 0.25
done
```

## Doctor

Run this read-only health check before driving any journey or whenever a request fails unexpectedly:

```sh
kill -0 "$(cat "$RUN_DIR/parins.pid")"
kill -0 "$(cat "$RUN_DIR/upstream.pid")"
"$PARINS_BIN" --build-info=json >"$EVIDENCE_DIR/build-info.json"
curl -fsS -D "$EVIDENCE_DIR/console-headers.txt" "http://127.0.0.1:$WEB_PORT/" -o "$EVIDENCE_DIR/console-index.html"
curl -fsS "http://127.0.0.1:$WEB_PORT/api/session"
```

Confirm:
- Both recorded PIDs are alive.
- `GET /` returns `200` with `content-security-policy` and `x-frame-options: DENY`.
- `GET /api/session` returns valid JSON (`setup_required: true` before initial setup).
- `build-info.json` matches the active source commit.

## Drive

Management API mutations enforce `Host`, `Origin`, `Content-Type: application/json`, the `HttpOnly` cookie (`parins_session_http`), and the `x-parins-session` header binding returned on setup or login (`src/manage/mod.rs`). Follow the exact per-feature recipes under `features/`. Always include `[updates] auto_check = false` in test TOML configs so the background check scheduler never opens outbound network connections during verification.

## Evidence

Keep every proof artifact under `$EVIDENCE_DIR` (outside `$RUN_DIR` so cleanup never deletes evidence):

- Action transcripts (`curl` HTTP status + JSON responses, `dns-harness.mjs` JSON responses)
- Side-effect verification (`$EVIDENCE_DIR/upstream-queries.jsonl` proving cache misses hit upstream once and cache hits stay local, plus `/api/cache/inspect` and `/api/status` snapshots)
- Daemon logs (`parins.stdout.log`, `parins.stderr.log`, `mock-upstream.log`)

Never mock away the running `parins` binary. Only the external upstream resolver is replaced by the loopback `mock-upstream`.

## Cleanup

Kill only the exact PIDs started by this run (`parins.pid` and `upstream.pid`). Never use `pkill` or kill by process name.

```sh
for pid_file in "$RUN_DIR/parins.pid" "$RUN_DIR/upstream.pid"; do
  if [ -f "$pid_file" ]; then
    PID="$(cat "$pid_file")"
    kill -TERM "$PID" 2>/dev/null || true
    for _ in $(seq 1 20); do
      kill -0 "$PID" 2>/dev/null || break
      sleep 0.2
    done
    kill -KILL "$PID" 2>/dev/null || true
  fi
done
rm -rf "$RUN_DIR"
```

After cleanup, verify that both PIDs are dead (`! kill -0 ...`), `$RUN_DIR` is gone, and `$EVIDENCE_DIR` files remain intact.

## Helpers

`.agents/skills/verify-parins/scripts/dns-harness.mjs` provides three subcommands using only Node built-ins:

- `free-ports [--count N]`: binds ephemeral loopback sockets to report unused local ports as JSON.
- `mock-upstream --port <P> [--ip 192.0.2.42] [--ttl 60] --pid-file <F> --log-file <L>`: serves deterministic A responses on `127.0.0.1:<P>` and logs every received upstream query.
- `query --port <P> --name <domain> [--type A] [--timeout-ms 2000]`: sends a UDP DNS query to `127.0.0.1:<P>` and prints parsed flags, rcode, and answer records as JSON.

## Maintenance

Use `/maintain-verification-skill` whenever management routes, setup/auth headers, DNS listener lifecycle, or cache inspection fields change.
