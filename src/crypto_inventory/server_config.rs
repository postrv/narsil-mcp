//! Scoped cryptographic configuration scanners for reverse proxies, SSH, OpenSSL,
//! Dockerfiles, and Azure Bicep templates.
//!
//! Only exact directive keys and known algorithm/protocol tokens are reported.
//! Arbitrary config values, hostnames, paths, and credentials are never exported.

use super::{
    algorithms::{literal, unresolved},
    shell, unquote, Asset, CryptoFinding, CryptoLayer,
    CryptoPurpose::*,
};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Clone, Copy)]
enum Kind {
    Conf,
    HaProxy,
    OpenSsh,
    OpenSslCnf,
    Caddy,
    Dockerfile,
    Bicep,
}

fn kind_for(path: &str) -> Option<Kind> {
    let p = Path::new(path);
    let name = p.file_name()?.to_str()?;
    if name == "Dockerfile" || name.starts_with("Dockerfile.") || name.ends_with(".Dockerfile") {
        return Some(Kind::Dockerfile);
    }
    if name == "Caddyfile" || name.starts_with("Caddyfile.") {
        return Some(Kind::Caddy);
    }
    if name == "sshd_config" || name == "ssh_config" || p.ends_with(".ssh/config") {
        return Some(Kind::OpenSsh);
    }
    match p.extension().and_then(|e| e.to_str()) {
        Some("conf") => Some(Kind::Conf),
        Some("cfg") => Some(Kind::HaProxy),
        Some("cnf") => Some(Kind::OpenSslCnf),
        Some("bicep") => Some(Kind::Bicep),
        _ => None,
    }
}

pub(super) fn supports_path(path: &str) -> bool {
    kind_for(path).is_some()
}

pub(super) fn scan(path: &str, contents: &str) -> (Vec<CryptoFinding>, bool) {
    let Some(kind) = kind_for(path) else {
        return (Vec::new(), false);
    };
    let mut findings = BTreeSet::new();
    let mut partial = false;
    match kind {
        Kind::Conf => scan_conf(path, contents, &mut findings),
        Kind::HaProxy => scan_haproxy(path, contents, &mut findings),
        Kind::OpenSsh => scan_openssh(path, contents, &mut findings),
        Kind::OpenSslCnf => scan_openssl_cnf(path, contents, &mut findings),
        Kind::Caddy => scan_caddy(path, contents, &mut findings),
        Kind::Dockerfile => partial = scan_dockerfile(path, contents, &mut findings),
        Kind::Bicep => partial = scan_bicep(path, contents, &mut findings),
    }
    (findings.into_iter().collect(), partial)
}

fn push(
    out: &mut BTreeSet<CryptoFinding>,
    path: &str,
    line: usize,
    asset: Asset,
    evidence: &'static str,
    layer: CryptoLayer,
) {
    out.insert(CryptoFinding {
        algorithm: asset.0,
        purpose: asset.1,
        path: path.to_owned(),
        line,
        offset: None,
        evidence,
        layer,
    });
}

fn scan_conf(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) {
    // Handles Nginx, Apache httpd, and OpenSSH drop-in .conf files.
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split_once('#').map_or(raw, |(before, _)| before).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cleaned = line.trim_end_matches(';').trim();
        let mut parts = cleaned.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        match directive {
            // Nginx
            "ssl_protocols" => {
                let mut any = false;
                for tok in parts {
                    if let Some(asset) = literal(tok).filter(|a| a.1 == Protocol) {
                        push(
                            out,
                            path,
                            line_no,
                            asset,
                            "Nginx ssl_protocols",
                            CryptoLayer::Configuration,
                        );
                        any = true;
                    }
                }
                if !any {
                    push(
                        out,
                        path,
                        line_no,
                        unresolved(Protocol),
                        "Nginx ssl_protocols",
                        CryptoLayer::Configuration,
                    );
                }
            }
            "ssl_ecdh_curve" => {
                let rest: Vec<&str> = parts.collect();
                let mut any = false;
                for token in rest.iter().flat_map(|s| s.split(':')) {
                    if let Some(asset) = literal(token).filter(|a| a.1 == KeyAgreement) {
                        push(
                            out,
                            path,
                            line_no,
                            asset,
                            "Nginx ssl_ecdh_curve",
                            CryptoLayer::Configuration,
                        );
                        any = true;
                    }
                }
                if !any {
                    push(
                        out,
                        path,
                        line_no,
                        unresolved(KeyAgreement),
                        "Nginx ssl_ecdh_curve",
                        CryptoLayer::Configuration,
                    );
                }
            }
            // Apache httpd
            "SSLProtocol" => {
                let mut any = false;
                for tok in parts {
                    if tok.starts_with('-') {
                        continue;
                    }
                    let tok = tok.trim_start_matches('+');
                    if let Some(asset) = literal(tok).filter(|a| a.1 == Protocol) {
                        push(
                            out,
                            path,
                            line_no,
                            asset,
                            "Apache SSLProtocol",
                            CryptoLayer::Configuration,
                        );
                        any = true;
                    }
                }
                if !any {
                    push(
                        out,
                        path,
                        line_no,
                        unresolved(Protocol),
                        "Apache SSLProtocol",
                        CryptoLayer::Configuration,
                    );
                }
            }
            // OpenSSH drop-in directives inside sshd_config.d/*.conf
            "KexAlgorithms"
            | "HostKeyAlgorithms"
            | "PubkeyAcceptedAlgorithms"
            | "PubkeyAcceptedKeyTypes"
            | "Ciphers"
            | "MACs" => {
                scan_openssh_directive(path, line_no, directive, parts.next(), out);
            }
            _ => {}
        }
    }
}

fn scan_openssh(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) {
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split_once('#').map_or(raw, |(before, _)| before).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((directive, args)) = line.split_once(|c: char| c.is_whitespace() || c == '=') {
            scan_openssh_directive(
                path,
                line_no,
                directive,
                args.trim_start()
                    .trim_start_matches('=')
                    .split_whitespace()
                    .next(),
                out,
            );
        }
    }
}

fn scan_openssh_directive(
    path: &str,
    line_no: usize,
    directive: &str,
    value: Option<&str>,
    out: &mut BTreeSet<CryptoFinding>,
) {
    let Some(raw_val) = value else {
        return;
    };
    let (expected, evidence) = match directive.to_ascii_lowercase().as_str() {
        "kexalgorithms" => (KeyAgreement, "OpenSSH KexAlgorithms"),
        "hostkeyalgorithms" | "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
            (Signature, "OpenSSH public-key algorithms")
        }
        "ciphers" => (Symmetric, "OpenSSH Ciphers"),
        "macs" => (Mac, "OpenSSH MACs"),
        _ => return,
    };
    if raw_val.starts_with('-') {
        return;
    } // OpenSSH removes the entire list from defaults.
    let val = raw_val.trim_start_matches(['+', '^']);
    let mut any = false;
    for tok in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(asset) = literal(tok).filter(|a| a.1 == expected) {
            push(
                out,
                path,
                line_no,
                asset,
                evidence,
                CryptoLayer::Configuration,
            );
            any = true;
        }
    }
    if !any {
        push(
            out,
            path,
            line_no,
            unresolved(expected),
            evidence,
            CryptoLayer::Configuration,
        );
    }
}

fn scan_haproxy(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) {
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split_once('#').map_or(raw, |(before, _)| before).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(directive) = tokens.first() else {
            continue;
        };
        let global = matches!(
            *directive,
            "ssl-default-bind-curves"
                | "ssl-default-server-curves"
                | "ssl-default-bind-options"
                | "ssl-default-server-options"
        );
        if !global
            && !matches!(
                *directive,
                "bind" | "server" | "server-template" | "default-server"
            )
        {
            continue;
        }
        for window in tokens.windows(2) {
            match window[0] {
                "ssl-min-ver" => {
                    let asset = literal(window[1])
                        .filter(|a| a.1 == Protocol)
                        .unwrap_or_else(|| unresolved(Protocol));
                    push(
                        out,
                        path,
                        line_no,
                        asset,
                        "HAProxy ssl-min-ver",
                        CryptoLayer::Configuration,
                    );
                }
                "ssl-default-bind-curves" | "ssl-default-server-curves" | "curves" => {
                    let mut any = false;
                    for tok in window[1].split(':') {
                        if let Some(asset) = literal(tok).filter(|a| a.1 == KeyAgreement) {
                            push(
                                out,
                                path,
                                line_no,
                                asset,
                                "HAProxy TLS curves",
                                CryptoLayer::Configuration,
                            );
                            any = true;
                        }
                    }
                    if !any && window[0] != "curves" {
                        push(
                            out,
                            path,
                            line_no,
                            unresolved(KeyAgreement),
                            "HAProxy TLS curves",
                            CryptoLayer::Configuration,
                        );
                    }
                }
                _ => {}
            }
        }
    }
}

fn scan_openssl_cnf(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) {
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split_once('#').map_or(raw, |(before, _)| before).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.split('#').next().unwrap_or("").trim();
        match key {
            "MinProtocol" | "MaxProtocol" => {
                let asset = literal(val)
                    .filter(|a| a.1 == Protocol)
                    .unwrap_or_else(|| unresolved(Protocol));
                push(
                    out,
                    path,
                    line_no,
                    asset,
                    "OpenSSL config protocol",
                    CryptoLayer::Configuration,
                );
            }
            "Groups" | "Curves" => {
                let mut any = false;
                for tok in val.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some(asset) = literal(tok).filter(|a| a.1 == KeyAgreement) {
                        push(
                            out,
                            path,
                            line_no,
                            asset,
                            "OpenSSL config TLS groups",
                            CryptoLayer::Configuration,
                        );
                        any = true;
                    }
                }
                if !any {
                    push(
                        out,
                        path,
                        line_no,
                        unresolved(KeyAgreement),
                        "OpenSSL config TLS groups",
                        CryptoLayer::Configuration,
                    );
                }
            }
            _ => {}
        }
    }
}

fn scan_caddy(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) {
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.split_once('#').map_or(raw, |(before, _)| before).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() == Some("protocols") {
            for tok in parts {
                if let Some(asset) = literal(tok).filter(|a| a.1 == Protocol) {
                    push(
                        out,
                        path,
                        line_no,
                        asset,
                        "Caddy TLS protocols",
                        CryptoLayer::Configuration,
                    );
                }
            }
        }
    }
}

fn scan_dockerfile(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) -> bool {
    let mut lines = contents.lines().enumerate();
    let mut partial = false;
    while let Some((row, line)) = lines.next() {
        let line = line.trim_start();
        if line.starts_with('#') {
            if line
                .strip_prefix('#')
                .is_some_and(|comment| comment.trim().eq_ignore_ascii_case("escape=`"))
            {
                return true;
            }
            continue;
        }
        let Some((instruction, args)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let mut script = args.trim_start().to_owned();
        // Preserve backslash-newline for Bash and retain physical source lines.
        while script.trim_end().ends_with('\\') {
            let Some((_, next)) = lines.next() else {
                return true;
            };
            script.push('\n');
            script.push_str(next);
        }
        let is_run = instruction.eq_ignore_ascii_case("RUN");
        if script.starts_with('[') {
            if is_run {
                match serde_json::from_str::<Vec<String>>(&script) {
                    Ok(argv) if !argv.is_empty() => {
                        let cmd = argv[0].as_str();
                        if let Some((asset, evidence)) =
                            shell::command_algorithm(cmd, argv[1..].iter().map(String::as_str))
                        {
                            push(
                                out,
                                path,
                                row + 1,
                                asset,
                                evidence,
                                CryptoLayer::Infrastructure,
                            );
                        } else if matches!(cmd, "sh" | "/bin/sh" | "bash" | "/bin/bash") {
                            partial = true;
                        }
                    }
                    _ => partial = true,
                }
            }
            continue;
        }
        // COPY/ADD here-documents contain file data. A RUN here-document may
        // use another interpreter; skip its body and record incomplete scope.
        if script.contains("<<") {
            if is_run {
                partial = true;
            }
            let mut delimited = false;
            for tok in script.split_whitespace() {
                if let Some(marker) = tok.strip_prefix("<<") {
                    let marker = marker.trim_start_matches('-').trim_matches(['\'', '"']);
                    if marker.is_empty() {
                        return true;
                    }
                    if !lines
                        .by_ref()
                        .any(|(_, line)| line.trim_end().trim_start_matches('\t') == marker)
                    {
                        return true;
                    }
                    delimited = true;
                }
            }
            if !delimited {
                return true;
            }
            continue;
        }
        if is_run {
            if script.starts_with("--") {
                partial = true;
                continue;
            }
            let (found, incomplete) =
                shell::scan_bash_snippet(path, row + 1, CryptoLayer::Infrastructure, &script);
            out.extend(found);
            partial |= incomplete;
        }
    }
    partial
}

// Azure resource declarations and property settings are inspected line by
// line. Strip comment blocks and triple-quoted examples before tracking braces.
#[derive(Default, PartialEq, Eq)]
enum BicepText {
    #[default]
    Code,
    Comment,
    MultilineString,
}

fn bicep_line(line: &str, mode: &mut BicepText) -> (String, i32) {
    let mut code = String::new();
    let mut braces = 0;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match mode {
            BicepText::Comment => {
                if c == '*' && chars.next_if_eq(&'/').is_some() {
                    *mode = BicepText::Code;
                }
            }
            BicepText::MultilineString => {
                if c == '\''
                    && chars.next_if_eq(&'\'').is_some()
                    && chars.next_if_eq(&'\'').is_some()
                {
                    *mode = BicepText::Code;
                }
            }
            BicepText::Code if c == '/' && chars.next_if_eq(&'/').is_some() => break,
            BicepText::Code if c == '/' && chars.next_if_eq(&'*').is_some() => {
                code.push(' ');
                *mode = BicepText::Comment;
            }
            BicepText::Code if c == '\'' => {
                code.push(c);
                if chars.next_if_eq(&'\'').is_some() {
                    code.push(c);
                    if chars.next_if_eq(&'\'').is_some() {
                        *mode = BicepText::MultilineString;
                    }
                    continue;
                }
                while let Some(ch) = chars.next() {
                    code.push(ch);
                    if ch == '\\' {
                        if let Some(escaped) = chars.next() {
                            code.push(escaped);
                        }
                    } else if ch == '\'' {
                        break;
                    }
                }
            }
            BicepText::Code => {
                braces += match c {
                    '{' => 1,
                    '}' => -1,
                    _ => 0,
                };
                code.push(c);
            }
        }
    }
    (code, braces)
}

fn scan_bicep(path: &str, contents: &str, out: &mut BTreeSet<CryptoFinding>) -> bool {
    let mut mode = BicepText::Code;
    let mut depth = 0;
    let mut resources = Vec::new();
    let mut partial = false;
    for (row, raw) in contents.lines().enumerate() {
        let (code, change) = bicep_line(raw, &mut mode);
        let line = code.trim();
        if let Some(decl) = line.strip_prefix("resource ") {
            let ty = decl
                .split_whitespace()
                .nth(1)
                .and_then(unquote)
                .and_then(|v| v.split_once('@'))
                .map(|(ty, _)| ty);
            if change > 0 {
                resources.push((
                    depth,
                    ty.unwrap_or("")
                        .eq_ignore_ascii_case("Microsoft.KeyVault/vaults/keys"),
                ));
            } else {
                partial = true;
            }
        } else if let (Some(&(_, key_vault)), Some((key, value))) =
            (resources.last(), line.split_once(':'))
        {
            if let Some((asset, evidence)) = bicep_property(key.trim(), value.trim(), key_vault) {
                push(
                    out,
                    path,
                    row + 1,
                    asset,
                    evidence,
                    CryptoLayer::Infrastructure,
                );
            }
        }
        depth += change;
        while resources.last().is_some_and(|(start, _)| *start >= depth) {
            resources.pop();
        }
    }
    partial || depth != 0 || mode != BicepText::Code
}

fn bicep_property(key: &str, value: &str, key_vault: bool) -> Option<(Asset, &'static str)> {
    match key {
        "kty" if key_vault => Some((
            unquote(value)
                .and_then(literal)
                .filter(|a| matches!(a.0, "RSA" | "EC"))
                .unwrap_or_else(|| unresolved(PublicKey)),
            "Azure Bicep Key Vault key type",
        )),
        "minimumTlsVersion" | "minTlsVersion" => {
            let version = match unquote(value).unwrap_or("") {
                "1.0" => "TLS1.0",
                "1.1" => "TLS1.1",
                "1.2" => "TLS1.2",
                "1.3" => "TLS1.3",
                v => v,
            };
            Some((
                literal(version)
                    .filter(|a| a.1 == Protocol)
                    .unwrap_or_else(|| unresolved(Protocol)),
                "Azure Bicep minimum TLS version",
            ))
        }
        _ => None,
    }
}
