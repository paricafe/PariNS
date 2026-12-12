# Working on PariNS

PariNS is a self-hosted DNS forwarding, filtering, caching, and management service with optional validating recursive resolution (`[resolution] mode = "recursive"`).

## Scope and design policy

- Do not grow recursive mode beyond the pinned Hickory recursor fork into a general recursive server (RPZ, DNS64, local zones, forward/recursive mixing) without an explicit design decision.
- Target the current design, not backward compatibility with older PariNS versions: no legacy aliases, API adapters, parallel old/new implementations, automatic migrations, or silent legacy fallbacks. When replacing a contract, update callers, UI, examples, and tests together, remove the superseded path, document required user actions, and reject obsolete input clearly. DNS/transport standards, protocol negotiation, and their operational fallbacks still apply.
- Prefer existing mechanisms. Validate at the owning trust boundary and rely on established internal contracts; add a guard, retry, fallback, or abstraction only for a named requirement or reachable failure.
- Read the relevant implementation, tests, and module `//!` headers before changing behavior; architecture and state ownership live in `guide/architecture.md`.

## Security, privacy, and operational guardrails

- Preserve verified HTTPS/TLS everywhere. Never commit credentials, private keys, runtime state, or private configuration.
- Do not log query or client data by default; any query/client telemetry requires an explicit opt-in privacy and retention design.
- Releases that require new root updater behavior must raise `HELPER_PROTOCOL` in `src/update/contract.rs` so older helpers require a full reinstall before an online update.
- Never run `--ephemeral-ci` suites outside disposable CI runners, and never let tests alter host DNS, firewall rules, certificate trust, or system services.
- Keep separate positive and negative cache budgets; document capacity and utilization trade-offs before changing cache accounting.

## Verification and delivery

- Full CI gates live in `.github/workflows/ci.yml`; local commands, browser acceptance steps, benchmarks, and release procedures live in `guide/development.md`. Use the toolchain in `rust-toolchain.toml` and locked dependencies; run the smallest checks covering the change plus required gates, and stop when they pass.
- Preserve unrelated working-tree and staged changes. Stage explicit paths and keep committing, pushing, releasing, and deploying separate.
- Write focused English commit messages (for example, `docs: clarify cache ownership`).
- Keep `README.md` to overview, features, quick start, and license, public guides in `guide/`, and release/compatibility notes in `CHANGELOG.md` (distinguish unreleased `main` changes from releases). `docs/` holds intentionally ignored local plans; never force-add it.
- Keep this file concise and repository-portable: no personal paths, task history, test counts, temporary metrics, copied defaults, or rules already enforced by tests. When documentation and code disagree, investigate and report the mismatch before changing either.
