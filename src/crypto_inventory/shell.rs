//! Identify literal algorithm selections in common deployment commands.
use super::{
    algorithms::{literal, unresolved},
    text, unquote, Asset, CryptoFinding, CryptoLayer,
    CryptoPurpose::*,
    Detection,
};
use tree_sitter::{Node, Parser};

pub(super) fn detect(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "command" {
        return;
    }
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let name = text(name_node, source);
    let mut cursor = node.walk();
    let args = node
        .children_by_field_name("argument", &mut cursor)
        .map(|n| {
            let raw = text(n, source);
            unquote(raw).unwrap_or(raw)
        });
    if let Some((asset, evidence)) = command_algorithm(name, args) {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
    }
}

pub(super) fn command_algorithm<'a>(
    name: &str,
    mut args: impl Iterator<Item = &'a str>,
) -> Option<(Asset, &'static str)> {
    match name {
        "openssl" | "/usr/bin/openssl" => match args.next() {
            Some("genrsa") => Some((Asset("RSA", PublicKey), "openssl genrsa")),
            Some("genpkey") => option(
                args,
                "-algorithm",
                &[
                    "-out",
                    "-outform",
                    "-pass",
                    "-pkeyopt",
                    "-provider",
                    "-provider-path",
                    "-propquery",
                ],
            )
            .map(|alg| {
                (
                    literal(alg)
                        .filter(|a| {
                            matches!(
                                a.1,
                                KeyAgreement | Signature | PublicKey | PublicKeyEncryption
                            )
                        })
                        .unwrap_or_else(|| unresolved(PublicKey)),
                    "openssl genpkey -algorithm",
                )
            }),
            Some("ecparam") => option(args, "-name", &["-out", "-outform", "-in"]).map(|curve| {
                (
                    literal(curve)
                        .map(|_| Asset("EC", PublicKey))
                        .unwrap_or_else(|| unresolved(PublicKey)),
                    "openssl ecparam -name",
                )
            }),
            Some("req") => option(
                args,
                "-newkey",
                &["-keyout", "-out", "-subj", "-config", "-days", "-passout"],
            )
            .map(|spec| {
                let family = spec.split(':').next().unwrap_or(spec);
                let asset = match family.to_ascii_lowercase().as_str() {
                    "rsa" | "rsa-pss" => Asset("RSA", PublicKey),
                    "ec" => Asset("EC", PublicKey),
                    "dsa" => Asset("DSA", Signature),
                    "ed25519" => Asset("Ed25519", Signature),
                    "ed448" => Asset("Ed448", Signature),
                    other => literal(other).unwrap_or_else(|| unresolved(PublicKey)),
                };
                (asset, "openssl req -newkey")
            }),
            Some("dgst") => args
                .find_map(|arg| {
                    arg.strip_prefix('-')
                        .and_then(literal)
                        .filter(|a| a.1 == Hash)
                })
                .map(|digest| (digest, "openssl dgst")),
            Some("enc") => args
                .next()
                .and_then(|arg| arg.strip_prefix('-'))
                .and_then(literal)
                .filter(|a| a.1 == Symmetric)
                .map(|cipher| (cipher, "openssl enc cipher")),
            Some("s_client") => args
                .find_map(|arg| {
                    arg.strip_prefix('-')
                        .and_then(literal)
                        .filter(|a| a.1 == Protocol)
                })
                .map(|proto| (proto, "openssl s_client protocol")),
            _ => None,
        },
        "ssh-keygen" | "/usr/bin/ssh-keygen" => option(
            args,
            "-t",
            &["-b", "-C", "-f", "-N", "-P", "-m", "-O", "-a"],
        )
        .map(|key_type| {
            let asset = match key_type {
                "rsa" => Asset("RSA", Signature),
                "ecdsa" | "ecdsa-sk" => Asset("ECDSA", Signature),
                "ed25519" | "ed25519-sk" => Asset("Ed25519", Signature),
                "dsa" => Asset("DSA", Signature),
                _ => unresolved(PublicKey),
            };
            (asset, "OpenSSH key type")
        }),
        "keytool" | "/usr/bin/keytool" => option(
            args,
            "-keyalg",
            &[
                "-alias",
                "-keystore",
                "-storepass",
                "-keypass",
                "-keysize",
                "-validity",
                "-dname",
                "-sigalg",
            ],
        )
        .map(|alg| {
            (
                literal(alg)
                    .filter(|a| {
                        matches!(
                            a.1,
                            PublicKey | Signature | KeyAgreement | PublicKeyEncryption
                        )
                    })
                    .unwrap_or_else(|| unresolved(PublicKey)),
                "Java keytool -keyalg",
            )
        }),
        "gpg" | "/usr/bin/gpg" => option(
            args,
            "--cipher-algo",
            &["--output", "-o", "--recipient", "-r", "--local-user", "-u"],
        )
        .map(|alg| {
            (
                literal(alg)
                    .filter(|a| a.1 == Symmetric)
                    .unwrap_or_else(|| unresolved(Symmetric)),
                "gpg --cipher-algo",
            )
        }),
        _ => None,
    }
}

/// Scan an inline shell snippet (for example a Dockerfile `RUN` instruction).
pub(super) fn scan_bash_snippet(
    path: &str,
    base_line: usize,
    layer: CryptoLayer,
    script: &str,
) -> (Vec<CryptoFinding>, bool) {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .is_err()
    {
        return (Vec::new(), true);
    }
    let Some(tree) = parser.parse(script, None) else {
        return (Vec::new(), true);
    };
    let mut out = Vec::new();
    let mut detections = Vec::new();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        detections.clear();
        detect(node, script, &mut detections);
        for d in detections.drain(..) {
            out.push(CryptoFinding {
                algorithm: d.asset.0,
                purpose: d.asset.1,
                path: path.to_owned(),
                line: base_line + node.start_position().row,
                offset: None,
                evidence: d.evidence,
                layer,
            });
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return (out, tree.root_node().has_error());
            }
        }
    }
}

fn option<'a>(
    mut args: impl Iterator<Item = &'a str>,
    wanted: &str,
    with_value: &[&str],
) -> Option<&'a str> {
    while let Some(arg) = args.next() {
        if arg == wanted {
            return args.next();
        }
        if arg == "--" {
            break;
        }
        if with_value.contains(&arg) {
            args.next();
        }
    }
    None
}
