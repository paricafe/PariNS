use std::{
    fs,
    path::{Path, PathBuf},
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn is_test_rs(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if name == "tests.rs" || name.ends_with("_tests.rs") {
        return true;
    }
    path.components()
        .any(|component| component.as_os_str() == "tests")
}

fn collect_rust_files(dir: &Path, exclude_tests: bool) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if !(exclude_tests && path.file_name().is_some_and(|n| n == "tests")) {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !(exclude_tests && is_test_rs(&path))
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn strip_cfg_test(source: &str) -> &str {
    let mut offset = 0;
    for line in source.split_inclusive('\n') {
        if line.trim() == "#[cfg(test)]" {
            return &source[..offset];
        }
        offset += line.len();
    }
    source
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn raw_string_hashes(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let mut j = i + 1;
    while bytes.get(j) == Some(&b'#') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some((j - i - 1, j + 1))
    } else {
        None
    }
}

fn strip_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        if let Some((hashes, start)) = raw_string_hashes(bytes, i) {
            out.push_str(&source[i..start]);
            i = start;
            while i < bytes.len() {
                if bytes[i] == b'"'
                    && bytes[i + 1..].len() >= hashes
                    && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                {
                    let end = i + 1 + hashes;
                    out.push_str(&source[i..end]);
                    i = end;
                    break;
                }
                let ch = source[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                let ch = source[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < bytes.len() {
                    let esc = source[i..].chars().next().unwrap();
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                out.push('\'');
                i += 1;
                while i < bytes.len() {
                    let ch = source[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                    if ch == '\\' && i < bytes.len() {
                        let esc = source[i..].chars().next().unwrap();
                        out.push(esc);
                        i += esc.len_utf8();
                    } else if ch == '\'' {
                        break;
                    }
                }
                continue;
            }
            if let Some(ch) = source[i + 1..].chars().next() {
                let after = i + 1 + ch.len_utf8();
                if bytes.get(after) == Some(&b'\'') {
                    out.push_str(&source[i..=after]);
                    i = after + 1;
                    continue;
                }
            }
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn contains_token(code: &str, needle: &str) -> bool {
    let bytes = code.as_bytes();
    let needle_bytes = needle.as_bytes();
    let ends_with_ident = needle_bytes.last().is_some_and(|&b| is_ident_byte(b));
    code.match_indices(needle).any(|(start, _)| {
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let end = start + needle.len();
        let after_ok = !ends_with_ident || end == bytes.len() || !is_ident_byte(bytes[end]);
        before_ok && after_ok
    })
}

fn assert_no_forbidden_tokens(files: &[PathBuf], forbidden: &[&str], rule: &str) {
    let root = repo_root();
    let mut violations = Vec::new();
    for path in files {
        let source = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let code = strip_comments(strip_cfg_test(&source));
        let rel = path.strip_prefix(root).unwrap_or(path);
        for token in forbidden {
            if contains_token(&code, token) {
                violations.push(format!("{} references `{token}`", rel.display()));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "{rule}\nViolations:\n- {}",
        violations.join("\n- ")
    );
}

#[test]
fn cache_has_no_network_io_or_http_policy() {
    let root = repo_root();
    let mut files = vec![root.join("src/cache.rs")];
    files.extend(collect_rust_files(&root.join("src/cache"), true));
    assert!(
        files.len() >= 4,
        "expected >= 4 cache source files, found {}",
        files.len()
    );
    assert_no_forbidden_tokens(
        &files,
        &[
            "tokio::net",
            "std::net::Tcp",
            "std::net::Udp",
            "quinn",
            "rustls",
            "tokio_rustls",
            "crate::upstreams",
            "crate::upstream",
            "crate::https_reader",
            "crate::doh",
            "crate::quic",
            "crate::tls",
            "http::",
            "hyper",
            "h2::",
            "h3::",
            "axum",
            "httpdate",
        ],
        "Cache modules must stay pure (no network IO or HTTP policy). Keep HTTP Age/header normalization in `src/upstreams/` and transport IO in `src/upstreams/`, `src/doh.rs`, `src/quic.rs`, or `src/tls.rs`.",
    );
}

#[test]
fn root_updater_has_no_dns_or_business_data() {
    let root = repo_root();
    let mut files = vec![root.join("src/bin/parins-updater.rs")];
    files.extend(collect_rust_files(&root.join("src/update/executor"), true));
    assert!(
        files.len() >= 5,
        "expected >= 5 root updater source files, found {}",
        files.len()
    );
    assert_no_forbidden_tokens(
        &files,
        &[
            "crate::cache",
            "crate::resolver",
            "crate::policy",
            "crate::storage",
            "crate::manage",
            "crate::upstreams",
            "crate::upstream",
            "crate::recursion",
            "crate::server",
            "crate::filter_subscriptions",
            "crate::query_log",
            "hickory_",
        ],
        "Privileged root updater (`parins-updater` / `src/update/executor/`) owns only installation and journal state and must never depend on DNS or business-data modules.",
    );
}

#[test]
fn data_plane_has_no_management_or_updater_dependency() {
    let root = repo_root();
    let mut files = Vec::new();
    for rel in [
        "src/resolver.rs",
        "src/cache.rs",
        "src/policy.rs",
        "src/server.rs",
        "src/upstreams.rs",
        "src/upstream.rs",
        "src/recursion.rs",
        "src/doh.rs",
        "src/quic.rs",
        "src/tls.rs",
        "src/ingress.rs",
        "src/flight.rs",
        "src/protocol.rs",
        "src/ecs.rs",
    ] {
        let path = root.join(rel);
        assert!(
            path.is_file(),
            "expected data-plane file {}",
            path.display()
        );
        files.push(path);
    }
    for rel_dir in [
        "src/resolver",
        "src/cache",
        "src/policy",
        "src/transport",
        "src/upstreams",
        "src/recursion",
        "src/doh",
        "src/quic",
        "src/tls",
        "src/flight",
    ] {
        files.extend(collect_rust_files(&root.join(rel_dir), true));
    }
    assert!(
        files.len() >= 20,
        "expected >= 20 data-plane files, found {}",
        files.len()
    );
    assert_no_forbidden_tokens(
        &files,
        &["crate::manage", "crate::update"],
        "DNS data-plane modules must stay decoupled from `crate::manage` (control plane) and `crate::update` (software updater). Use narrow handles or `RuntimeServices` callbacks instead.",
    );
}

#[test]
fn destructive_acceptance_scripts_keep_ephemeral_ci_guard() {
    let root = repo_root();
    for rel in [
        "scripts/test-systemd.sh",
        "scripts/test-udp.sh",
        "scripts/test-certificate-renewal-systemd.py",
        "scripts/test-update-reboot.py",
    ] {
        let path = root.join(rel);
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        assert!(
            content.contains("--ephemeral-ci"),
            "{rel} must preserve the `--ephemeral-ci` disposable-runner safety guard so host DNS, firewall, and systemd services are never modified accidentally."
        );
    }
}
