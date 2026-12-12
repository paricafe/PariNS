# CLI check and file mode

CLI check and file mode let operators inspect binary metadata and validate static TOML configurations offline without starting network listeners or modifying system state.

## Sub-features

- `cli-version` prints the crate version via `--version`.
- `cli-build-info` emits deterministic JSON build metadata via `--build-info=json`.
- `cli-config-check` validates `parins.example.toml` or a custom TOML file via `--config <PATH> --check` without creating state directories or binding sockets.

## How to get to it (user POV)

- Run `parins --version`, `parins --build-info=json`, or `parins --config <PATH> --check` from a terminal.

## Driving it with curl and dns-harness

Preconditions:

- `PARINS_BIN` is built and executable.

- **Check version.** Run `"$PARINS_BIN" --version`. Expect exit `0` and output matching `parins <version>` with the package version from `Cargo.toml`.
- **Check build info JSON.** Run `"$PARINS_BIN" --build-info=json >"$EVIDENCE_DIR/build-info.json"`. Expect exit `0` and JSON containing `version`, `target`, `source_commit`, and `official_release`.
- **Check example config.** Run `"$PARINS_BIN" --config parins.example.toml --check >"$EVIDENCE_DIR/config-check.txt"`. Expect exit `0` and stdout `configuration valid`.
- **Reject invalid flag combination.** Run `"$PARINS_BIN" --manage --config parins.example.toml`. Expect non-zero exit mentioning `--manage cannot be combined with --config`.

## Gotchas

- `parins --config <PATH> --check` skips creating `parins-data/` when checking local files, but if `[filter_subscriptions]` lists enabled sources, `--check` requires prepared subscription material under `--data-dir` (`src/main.rs:121-125`).
- Never pass a live host config path containing private keys or non-loopback bindings unless strictly read-only testing.
