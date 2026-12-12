# PariNS verification map

This directory is the maintained source for verifying the user-facing behavior of PariNS in an isolated loopback setup. Read this index before driving a feature, then follow the matching feature recipe.

## Baseline preconditions

- Launch `parins --manage` against a fresh `chmod 700` state directory on `127.0.0.1:<WEB_PORT>` using `.agents/skills/verify-parins/SKILL.md`.
- Start `dns-harness.mjs mock-upstream` on `127.0.0.1:<UPSTREAM_PORT>` serving `192.0.2.42` with TTL `60`.
- Configure `[updates] auto_check = false` in every test configuration so verification runs make no outbound internet requests.
- Keep `RUN_DIR` and `EVIDENCE_DIR` in separate temporary directories so cleanup removes runtime state while preserving proof artifacts.
- Never drive an already-running system instance or kill processes by name.

## Driving conventions

- Treat every `curl` header and JSON field literally (`Origin`, `Content-Type: application/json`, `-b`/`-c` cookie jar, `x-parins-setup`, `x-parins-session`).
- Send DNS wire traffic exclusively via `.agents/skills/verify-parins/scripts/dns-harness.mjs query` against `127.0.0.1:<DNS_PORT>`.
- Confirm mutations from a second read-only view (`GET /api/status`, `POST /api/cache/inspect`, or `$EVIDENCE_DIR/upstream-queries.jsonl`).
- Preserve all proof artifacts in `$EVIDENCE_DIR` across teardown.

## Proof and skip reporting

- Capture both the action response and the resulting state snapshot (`GET /api/status` or `GET /api/config`).
- For DNS cache behavior, prove both the client answer (`192.0.2.42`) and the upstream query log count (`upstream-queries.jsonl` grows on miss, stays unchanged on hit).
- Record an unreachable path with the exact command run and the unmet precondition; never report a skipped path as verified through another entry point.

## Feature entry contract

Each feature document follows four H2 sections in order: `Sub-features`, `How to get to it (user POV)`, `Driving it with curl and dns-harness`, and `Gotchas`.

## Features

- [Managed setup and auth](./features/managed-setup-and-auth.md) covers setup token validation, initial configuration apply, login, and logout.
- [DNS forwarding and cache](./features/dns-forwarding-and-cache.md) covers UDP resolution, cache hit deduplication against mock upstream, and `/api/cache/inspect` + `/api/cache/invalidate`.
- [Configuration hot update and rollback](./features/config-hot-update-and-rollback.md) covers optimistic `revision` concurrency, cache-only hot apply preserving `generation`, and `/api/config/rollback`.
- [CLI check and file mode](./features/cli-check-and-file-mode.md) covers `--version`, `--build-info=json`, and offline `--config ... --check`.
