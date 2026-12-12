#!/usr/bin/env bash
# Check formal-verification and E2E verification baseline artifacts for
# absolute-path leaks, local/personal secrets, LAN IPs, /statechart leaks,
# and repository guardrail violations.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

if [ "$#" -gt 0 ]; then
  targets=("$@")
  repo_mode=0
else
  targets=()
  for candidate in "formal" ".agents/skills" "scripts/check-formal-verify-hygiene.sh"; do
    if [ -e "$candidate" ]; then
      targets+=("$candidate")
    fi
  done
  repo_mode=1
fi

if [ "${#targets[@]}" -eq 0 ]; then
  echo "No target files found to scan." >&2
  exit 1
fi

python3 - "$repo_mode" "${targets[@]}" <<'PY'
import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

repo_mode = sys.argv[1] == "1"
targets = sys.argv[2:]
files = []
for t in targets:
    p = Path(t)
    if p.is_file():
        files.append(p)
    elif p.is_dir():
        for root, dirs, names in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__" and d != ".git")
            for name in sorted(names):
                files.append(Path(root) / name)

violations = []

def flag(path, lineno, rule, detail):
    violations.append(f"{path}:{lineno}: [{rule}] {detail}")

# Assemble sensitive literals via concatenation so the script scans itself with zero full-file exemptions.
ephemeral_flag = "--ephemeral" + "-ci"
statechart_rel_hint = "scripts" + "/statechart"

abs_path_re = re.compile(
    "(?:"
    + "(?i:(?:/use" + "rs|/ho" + "me)/)"
    + "|/pri" + r"vate/(?:tmp|var|etc)(?:/|$|[\"'])"
    + "|/App" + "lications/"
    + "|/var" + "/folders/"
    + "|(?<![A-Za-z])[A-Za-z]:[/\\\\]"
    + ")"
)
email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost)\b")
allowed_email_domains = {
    "example.com",
    "example.org",
    "example.net",
    "example.test",
    "localhost",
}
secret_re = re.compile(
    "(?:"
    + "ghp" + r"_[A-Za-z0-9]{20,}"
    + "|gho" + r"_[A-Za-z0-9]{20,}"
    + "|github_" + r"pat_[A-Za-z0-9_]{20,}"
    + "|AK" + r"IA[0-9A-Z]{16}"
    + "|AI" + r"za[0-9A-Za-z_-]{35}"
    + "|sk" + r"-[A-Za-z0-9]{20,}"
    + "|xox" + r"[baprs]-[A-Za-z0-9-]+"
    + "|-----" + r"BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    + ")"
)
lan_ip_re = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)
statechart_flag_re = re.compile(
    r"(?:--out(?:\s+|=)\S+|--config(?:\s+|=)\S+|--view(?:\s+|=)\S+|--tactics\b)"
)

current_user = ""
try:
    current_user = getpass.getuser()
except Exception:
    current_user = ""
generic_users = {"root", "runner", "ubuntu", "admin", "nobody", "ci", "user", "vscode"}
check_user = len(current_user) >= 4 and current_user.lower() not in generic_users
user_re = re.compile(rf"\b{re.escape(current_user)}\b") if check_user else None

for path in files:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    posix_path = path.as_posix()
    in_formal_skill_dir = bool(re.search(r"(?:^|/)formal-verify-[^/]+/", posix_path))

    for lineno, line in enumerate(text.splitlines(), start=1):
        if not (lineno == 1 and line.startswith("#!/usr/bin/env")):
            if abs_path_re.search(line):
                flag(posix_path, lineno, "abs-path", "hardcoded workstation absolute path")

        if user_re and user_re.search(line):
            flag(posix_path, lineno, "local-user", "local OS username referenced")

        for m in email_re.finditer(line):
            domain = m.group(1).lower()
            if domain not in allowed_email_domains:
                flag(posix_path, lineno, "email", f"non-example email domain '{domain}'")

        if secret_re.search(line):
            flag(posix_path, lineno, "secret", "credential/token/private-key signature matched")

        if lan_ip_re.search(line):
            flag(posix_path, lineno, "lan-ip", "RFC 1918 private LAN IP found")

        if ephemeral_flag in line:
            flag(posix_path, lineno, "ephemeral-ci", "disposable-CI flag must not appear in local baseline artifacts")

        if in_formal_skill_dir:
            if statechart_rel_hint in line or statechart_flag_re.search(line):
                flag(posix_path, lineno, "statechart-leak", "do not copy /statechart script paths or CLI flags into generated formal-verify skill")

if repo_mode:
    protected_dirs = [
        ("docs/", "docs-tracked", "ignored docs/ path must never be tracked or staged"),
        (".audit/", "audit-tracked", "local .audit/ trail must never be tracked or staged"),
    ]
    for path_prefix, rule_name, rule_msg in protected_dirs:
        for git_cmd in (
            ["git", "diff", "--cached", "--name-only", "--", path_prefix],
            ["git", "ls-files", "--", path_prefix],
        ):
            res = subprocess.run(git_cmd, capture_output=True, text=True, check=True)
            for tracked in res.stdout.splitlines():
                if tracked.strip():
                    flag(tracked.strip(), 1, rule_name, rule_msg)

if violations:
    for v in violations:
        print(v, file=sys.stderr)
    print(f"Hygiene check FAILED ({len(violations)} violation(s)).", file=sys.stderr)
    sys.exit(1)

print(f"Hygiene check PASSED ({len(files)} file(s) scanned).")
PY
