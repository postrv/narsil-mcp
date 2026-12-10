//! Identify cryptographic operations from call, constructor, and selector AST nodes
//! across 18 programming languages.
use super::{
    algorithms::{jca_transformation, jwt_algorithm, literal, unresolved},
    text, unquote, Asset, CryptoLayer,
    CryptoPurpose::*,
    Detection, Syntax,
};
use std::collections::HashMap;
use tree_sitter::Node;

// Resolve the short hmac:: path from explicit lexical imports. Cache each
// enclosing scope so a file with many constructors scans its imports once.
#[derive(Default)]
pub(super) struct RingImports(HashMap<usize, Option<bool>>);

impl RingImports {
    fn in_scope(&mut self, mut node: Node<'_>, source: &str) -> bool {
        while let Some(parent) = node.parent() {
            node = parent;
            if node.kind() == "mod_item" {
                break;
            }
            if !matches!(node.kind(), "block" | "declaration_list" | "source_file") {
                continue;
            }
            let bound = self.0.entry(node.id()).or_insert_with(|| {
                node.named_children(&mut node.walk()).find_map(|item| {
                    if item.kind() == "mod_item"
                        && item
                            .child_by_field_name("name")
                            .is_some_and(|n| text(n, source) == "hmac")
                    {
                        return Some(false);
                    }
                    let arg = item
                        .child_by_field_name("argument")
                        .filter(|_| item.kind() == "use_declaration")?;
                    let path = text(arg, source).trim_start_matches("::");
                    path.ends_with("::hmac").then_some(path == "ring::hmac")
                })
            });
            if let Some(ring) = *bound {
                return ring;
            }
        }
        false
    }
}

pub(super) fn detect(
    syntax: Syntax,
    node: Node<'_>,
    source: &str,
    js_imports: &super::js_imports::Imports<'_>,
    ring_imports: &mut RingImports,
    out: &mut Vec<Detection>,
) {
    // Handle language-specific constant/type references (e.g. TLS versions, ring constants, constructors).
    if detect_constants_and_constructors(syntax, node, source, out) {
        return;
    }

    match syntax {
        Syntax::Kotlin => {
            detect_kotlin(node, source, out);
            return;
        }
        Syntax::Scala => {
            detect_scala(node, source, out);
            return;
        }
        Syntax::Php => {
            detect_php(node, source, out);
            return;
        }
        Syntax::Ruby => {
            detect_ruby(node, source, out);
            return;
        }
        Syntax::Swift => {
            detect_swift(node, source, out);
            return;
        }
        Syntax::Elixir => {
            detect_elixir(node, source, out);
            return;
        }
        Syntax::Dart => {
            detect_dart(node, source, out);
            return;
        }
        Syntax::Zig => {
            detect_zig(node, source, out);
            return;
        }
        _ => {}
    }

    if !matches!(
        node.kind(),
        "call" | "call_expression" | "method_invocation" | "invocation_expression"
    ) {
        return;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return;
    };
    let java_method;
    let callee = if syntax == Syntax::Java {
        let (Some(obj), Some(name)) = (
            node.child_by_field_name("object"),
            node.child_by_field_name("name"),
        ) else {
            return;
        };
        let receiver = text(obj, source);
        let method = text(name, source);
        if receiver.len() + method.len() > 120 {
            return;
        }
        let receiver = receiver
            .strip_prefix("java.security.")
            .or_else(|| receiver.strip_prefix("javax.crypto."))
            .or_else(|| receiver.strip_prefix("javax.net.ssl."))
            .unwrap_or(receiver);
        java_method = format!("{receiver}.{method}");
        java_method.as_str()
    } else {
        let Some(func) = node.child_by_field_name("function") else {
            return;
        };
        text(func, source)
    };
    let callee = if matches!(syntax, Syntax::Js | Syntax::Ts | Syntax::Tsx) {
        if let Some(asset) = js_imports.noble_algorithm(callee) {
            out.push(Detection {
                asset,
                evidence: "@noble/post-quantum API",
                layer: CryptoLayer::Source,
            });
            return;
        }
        let Some(resolved) = js_imports.resolve(callee) else {
            return;
        };
        resolved
    } else {
        callee
    };

    if matches!(
        (syntax, callee),
        (Syntax::Python, "jwt.encode" | "jwt.decode")
            | (
                Syntax::Js | Syntax::Ts | Syntax::Tsx,
                "jwt.sign" | "jwt.verify"
            )
    ) {
        detect_jwt(callee, arguments, source, out);
        return;
    }
    // Multi-algorithm group list in OpenSSL C/C++ (e.g. SSL_CTX_set1_groups_list("X25519MLKEM768:X25519"))
    if matches!(syntax, Syntax::C | Syntax::Cpp)
        && matches!(
            callee,
            "SSL_CTX_set1_groups_list" | "SSL_set1_groups_list" | "SSL_CTX_set1_curves_list"
        )
    {
        if let Some(arg) = nth_arg(arguments, 1) {
            if let Some(groups) = unquote(text(arg, source)) {
                let mut found_any = false;
                for group in groups.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some(asset) = literal(group).filter(|a| a.1 == KeyAgreement) {
                        out.push(Detection {
                            asset,
                            evidence: "OpenSSL TLS key exchange group",
                            layer: CryptoLayer::Source,
                        });
                        found_any = true;
                    }
                }
                if !found_any {
                    out.push(Detection {
                        asset: unresolved(KeyAgreement),
                        evidence: "OpenSSL TLS key exchange group",
                        layer: CryptoLayer::Source,
                    });
                }
            } else {
                out.push(Detection {
                    asset: unresolved(KeyAgreement),
                    evidence: "OpenSSL TLS key exchange group",
                    layer: CryptoLayer::Source,
                });
            }
        }
        return;
    }

    if matches!(syntax, Syntax::C | Syntax::Cpp)
        && matches!(
            callee,
            "SSL_CTX_set_min_proto_version" | "SSL_set_min_proto_version"
        )
    {
        if let Some(arg) = nth_arg(arguments, 1) {
            let asset = match text(arg, source) {
                "SSL3_VERSION" => Asset("SSL 3.0", Protocol),
                "TLS1_VERSION" => Asset("TLS 1.0", Protocol),
                "TLS1_1_VERSION" => Asset("TLS 1.1", Protocol),
                "TLS1_2_VERSION" => Asset("TLS 1.2", Protocol),
                "TLS1_3_VERSION" => Asset("TLS 1.3", Protocol),
                _ => unresolved(Protocol),
            };
            out.push(Detection {
                asset,
                evidence: "OpenSSL minimum TLS version",
                layer: CryptoLayer::Source,
            });
        }
        return;
    }

    let fixed = match syntax {
        Syntax::Python => detect_python_fixed(callee),
        Syntax::Go => detect_go_fixed(callee),
        Syntax::Rust => detect_rust_fixed(callee, node, arguments, source, ring_imports),
        Syntax::C | Syntax::Cpp => detect_c_fixed(callee),
        Syntax::CSharp => detect_csharp_fixed(callee),
        Syntax::Js | Syntax::Ts | Syntax::Tsx => detect_js_fixed(callee),
        _ => None,
    };
    if let Some((asset, evidence)) = fixed.or_else(|| selector(syntax, callee, arguments, source)) {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
    }
}

fn detect_constants_and_constructors(
    syntax: Syntax,
    node: Node<'_>,
    source: &str,
    out: &mut Vec<Detection>,
) -> bool {
    match (syntax, node.kind()) {
        // Go TLS constants & hybrid PQ CurveID
        (Syntax::Go, "selector_expression") => {
            let raw = text(node, source);
            let hit = match raw {
                "tls.VersionTLS10" => Some((Asset("TLS 1.0", Protocol), "crypto/tls version")),
                "tls.VersionTLS11" => Some((Asset("TLS 1.1", Protocol), "crypto/tls version")),
                "tls.VersionTLS12" => Some((Asset("TLS 1.2", Protocol), "crypto/tls version")),
                "tls.VersionTLS13" => Some((Asset("TLS 1.3", Protocol), "crypto/tls version")),
                "tls.X25519MLKEM768" => {
                    Some((Asset("X25519MLKEM768", KeyAgreement), "crypto/tls PQ group"))
                }
                _ => None,
            };
            if let Some((asset, evidence)) = hit {
                out.push(Detection {
                    asset,
                    evidence,
                    layer: CryptoLayer::Source,
                });
                return true;
            }
            false
        }
        // Python ssl.TLSVersion.*
        (Syntax::Python, "attribute") => {
            let raw = text(node, source);
            let hit = match raw {
                "TLSVersion.SSLv3" | "ssl.TLSVersion.SSLv3" => {
                    Some((Asset("SSL 3.0", Protocol), "ssl.TLSVersion"))
                }
                "TLSVersion.TLSv1" | "ssl.TLSVersion.TLSv1" => {
                    Some((Asset("TLS 1.0", Protocol), "ssl.TLSVersion"))
                }
                "TLSVersion.TLSv1_1" | "ssl.TLSVersion.TLSv1_1" => {
                    Some((Asset("TLS 1.1", Protocol), "ssl.TLSVersion"))
                }
                "TLSVersion.TLSv1_2" | "ssl.TLSVersion.TLSv1_2" => {
                    Some((Asset("TLS 1.2", Protocol), "ssl.TLSVersion"))
                }
                "TLSVersion.TLSv1_3" | "ssl.TLSVersion.TLSv1_3" => {
                    Some((Asset("TLS 1.3", Protocol), "ssl.TLSVersion"))
                }
                _ => None,
            };
            if let Some((asset, evidence)) = hit {
                out.push(Detection {
                    asset,
                    evidence,
                    layer: CryptoLayer::Source,
                });
                return true;
            }
            false
        }
        // Rust well-known qualified algorithm constants (ring, aws-lc-rs, rustls)
        (Syntax::Rust, "scoped_identifier") => {
            // Avoid double-matching when this scoped_identifier is the function of a call_expression.
            if node.parent().is_some_and(|p| {
                p.kind() == "call_expression" && p.child_by_field_name("function") == Some(node)
            }) {
                return false;
            }
            let raw = text(node, source).trim_start_matches("::");
            let hit = match raw {
                "rustls::version::TLS12" => {
                    Some((Asset("TLS 1.2", Protocol), "rustls TLS version"))
                }
                "rustls::version::TLS13" => {
                    Some((Asset("TLS 1.3", Protocol), "rustls TLS version"))
                }
                "ring::agreement::X25519" | "aws_lc_rs::agreement::X25519" => {
                    Some((Asset("X25519", KeyAgreement), "ring/aws-lc agreement"))
                }
                "ring::agreement::ECDH_P256"
                | "ring::agreement::ECDH_P384"
                | "aws_lc_rs::agreement::ECDH_P256"
                | "aws_lc_rs::agreement::ECDH_P384" => {
                    Some((Asset("ECDH", KeyAgreement), "ring/aws-lc agreement"))
                }
                "ring::signature::ED25519" | "aws_lc_rs::signature::ED25519" => {
                    Some((Asset("Ed25519", Signature), "ring/aws-lc signature"))
                }
                "ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING"
                | "ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING"
                | "ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING"
                | "ring::signature::ECDSA_P256_SHA256_ASN1"
                | "ring::signature::ECDSA_P384_SHA384_ASN1"
                | "aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING"
                | "aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING" => {
                    Some((Asset("ECDSA", Signature), "ring/aws-lc signature"))
                }
                "ring::signature::RSA_PKCS1_SHA256"
                | "ring::signature::RSA_PKCS1_SHA384"
                | "ring::signature::RSA_PKCS1_SHA512"
                | "ring::signature::RSA_PSS_SHA256"
                | "ring::signature::RSA_PSS_SHA384"
                | "ring::signature::RSA_PSS_SHA512"
                | "aws_lc_rs::signature::RSA_PKCS1_SHA256"
                | "aws_lc_rs::signature::RSA_PSS_SHA256" => {
                    Some((Asset("RSA", Signature), "ring/aws-lc signature"))
                }
                "ring::aead::AES_128_GCM" | "aws_lc_rs::aead::AES_128_GCM" => {
                    Some((Asset("AES-128", Symmetric), "ring/aws-lc AEAD"))
                }
                "ring::aead::AES_256_GCM" | "aws_lc_rs::aead::AES_256_GCM" => {
                    Some((Asset("AES-256", Symmetric), "ring/aws-lc AEAD"))
                }
                "ring::aead::CHACHA20_POLY1305" | "aws_lc_rs::aead::CHACHA20_POLY1305" => {
                    Some((Asset("ChaCha20-Poly1305", Symmetric), "ring/aws-lc AEAD"))
                }
                "ring::digest::SHA256" | "aws_lc_rs::digest::SHA256" => {
                    Some((Asset("SHA-256", Hash), "ring/aws-lc digest"))
                }
                "ring::digest::SHA384" | "aws_lc_rs::digest::SHA384" => {
                    Some((Asset("SHA-384", Hash), "ring/aws-lc digest"))
                }
                "ring::digest::SHA512" | "aws_lc_rs::digest::SHA512" => {
                    Some((Asset("SHA-512", Hash), "ring/aws-lc digest"))
                }
                "ring::digest::SHA1_FOR_LEGACY_USE_ONLY" => {
                    Some((Asset("SHA-1", Hash), "ring legacy digest"))
                }
                "aws_lc_rs::kem::ML_KEM_512" => {
                    Some((Asset("ML-KEM-512", KeyAgreement), "aws-lc-rs ML-KEM"))
                }
                "aws_lc_rs::kem::ML_KEM_768" => {
                    Some((Asset("ML-KEM-768", KeyAgreement), "aws-lc-rs ML-KEM"))
                }
                "aws_lc_rs::kem::ML_KEM_1024" => {
                    Some((Asset("ML-KEM-1024", KeyAgreement), "aws-lc-rs ML-KEM"))
                }
                _ => None,
            };
            if let Some((asset, evidence)) = hit {
                out.push(Detection {
                    asset,
                    evidence,
                    layer: CryptoLayer::Source,
                });
                return true;
            }
            false
        }
        // C# object creation (`new RSACryptoServiceProvider()`, `new AesGcm(...)`) and `SslProtocols.*`
        (Syntax::CSharp, "object_creation_expression") => {
            let Some(ty) = node.child_by_field_name("type") else {
                return false;
            };
            let raw = text(ty, source)
                .strip_prefix("System.Security.Cryptography.")
                .unwrap_or_else(|| text(ty, source));
            let hit = match raw {
                "RSACryptoServiceProvider" | "RSACng" => {
                    Some((Asset("RSA", PublicKey), ".NET RSA constructor"))
                }
                "ECDsaCng" => Some((Asset("ECDSA", Signature), ".NET ECDsa constructor")),
                "ECDiffieHellmanCng" => {
                    Some((Asset("ECDH", KeyAgreement), ".NET ECDH constructor"))
                }
                "DSACryptoServiceProvider" | "DSACng" => {
                    Some((Asset("DSA", Signature), ".NET DSA constructor"))
                }
                "AesGcm" | "AesCcm" | "AesManaged" | "RijndaelManaged" => {
                    Some((Asset("AES", Symmetric), ".NET AES constructor"))
                }
                "ChaCha20Poly1305" => Some((
                    Asset("ChaCha20-Poly1305", Symmetric),
                    ".NET ChaCha20Poly1305 constructor",
                )),
                "TripleDESCryptoServiceProvider" => {
                    Some((Asset("3DES", Symmetric), ".NET TripleDES constructor"))
                }
                "DESCryptoServiceProvider" => {
                    Some((Asset("DES", Symmetric), ".NET DES constructor"))
                }
                "RC2CryptoServiceProvider" => {
                    Some((Asset("RC2", Symmetric), ".NET RC2 constructor"))
                }
                "HMACSHA256" => Some((Asset("HMAC-SHA-256", Mac), ".NET HMAC constructor")),
                "HMACSHA384" => Some((Asset("HMAC-SHA-384", Mac), ".NET HMAC constructor")),
                "HMACSHA512" => Some((Asset("HMAC-SHA-512", Mac), ".NET HMAC constructor")),
                "HMACSHA1" => Some((Asset("HMAC-SHA-1", Mac), ".NET HMAC constructor")),
                "Rfc2898DeriveBytes" => Some((Asset("PBKDF2", Kdf), ".NET PBKDF2 constructor")),
                _ => None,
            };
            if let Some((asset, evidence)) = hit {
                out.push(Detection {
                    asset,
                    evidence,
                    layer: CryptoLayer::Source,
                });
                return true;
            }
            false
        }
        (Syntax::CSharp, "member_access_expression") => {
            let hit = match text(node, source) {
                "SslProtocols.Ssl3" => Some((Asset("SSL 3.0", Protocol), ".NET SslProtocols")),
                "SslProtocols.Tls" => Some((Asset("TLS 1.0", Protocol), ".NET SslProtocols")),
                "SslProtocols.Tls11" => Some((Asset("TLS 1.1", Protocol), ".NET SslProtocols")),
                "SslProtocols.Tls12" => Some((Asset("TLS 1.2", Protocol), ".NET SslProtocols")),
                "SslProtocols.Tls13" => Some((Asset("TLS 1.3", Protocol), ".NET SslProtocols")),
                _ => None,
            };
            if let Some((asset, evidence)) = hit {
                out.push(Detection {
                    asset,
                    evidence,
                    layer: CryptoLayer::Source,
                });
                return true;
            }
            false
        }
        // Java `new SecretKeySpec(bytes, "AES")`
        (Syntax::Java, "object_creation_expression") => {
            let Some(ty) = node.child_by_field_name("type") else {
                return false;
            };
            let ty_name = text(ty, source)
                .strip_prefix("javax.crypto.spec.")
                .unwrap_or_else(|| text(ty, source));
            if ty_name == "SecretKeySpec" {
                if let Some(args) = node.child_by_field_name("arguments") {
                    if let Some(arg) = nth_arg(args, 1) {
                        let asset = unquote(text(arg, source))
                            .and_then(literal)
                            .unwrap_or_else(|| unresolved(Symmetric));
                        out.push(Detection {
                            asset,
                            evidence: "Java SecretKeySpec",
                            layer: CryptoLayer::Source,
                        });
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn detect_python_fixed(callee: &str) -> Option<(Asset, &'static str)> {
    match callee {
        "rsa.generate_private_key" | "RSA.generate" | "Crypto.PublicKey.RSA.generate" => {
            Some((Asset("RSA", PublicKey), "RSA key generation"))
        }
        "ec.generate_private_key" | "ECC.generate" | "Crypto.PublicKey.ECC.generate" => {
            Some((Asset("EC", PublicKey), "EC key generation"))
        }
        "ec.ECDH" => Some((Asset("ECDH", KeyAgreement), "ec.ECDH")),
        "ec.ECDSA" => Some((Asset("ECDSA", Signature), "ec.ECDSA")),
        "padding.OAEP" | "PKCS1_OAEP.new" | "PKCS1_v1_5.new" => {
            Some((Asset("RSA", PublicKeyEncryption), "RSA encryption padding"))
        }
        "padding.PSS" | "pss.new" | "pkcs1_15.new" => {
            Some((Asset("RSA", Signature), "RSA signature padding"))
        }
        "x25519.X25519PrivateKey.generate"
        | "X25519PrivateKey.generate"
        | "nacl.public.PrivateKey.generate" => {
            Some((Asset("X25519", KeyAgreement), "X25519 key generation"))
        }
        "x448.X448PrivateKey.generate" | "X448PrivateKey.generate" => {
            Some((Asset("X448", KeyAgreement), "X448 key generation"))
        }
        "ed25519.Ed25519PrivateKey.generate"
        | "Ed25519PrivateKey.generate"
        | "nacl.signing.SigningKey.generate" => {
            Some((Asset("Ed25519", Signature), "Ed25519 key generation"))
        }
        "ed448.Ed448PrivateKey.generate" | "Ed448PrivateKey.generate" => {
            Some((Asset("Ed448", Signature), "Ed448 key generation"))
        }
        "dsa.generate_private_key" | "DSA.generate" => {
            Some((Asset("DSA", Signature), "DSA key generation"))
        }
        "dh.generate_parameters" => Some((Asset("DH", KeyAgreement), "DH parameter generation")),
        "AES.new" | "algorithms.AES" | "AESGCM" | "AESCCM" => {
            Some((Asset("AES", Symmetric), "AES cipher API"))
        }
        "ChaCha20Poly1305" | "ChaCha20_Poly1305.new" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "ChaCha20-Poly1305 API",
        )),
        "algorithms.ChaCha20" | "ChaCha20.new" => {
            Some((Asset("ChaCha20", Symmetric), "ChaCha20 cipher API"))
        }
        "DES.new" => Some((Asset("DES", Symmetric), "DES cipher API")),
        "DES3.new" | "algorithms.TripleDES" => Some((Asset("3DES", Symmetric), "3DES cipher API")),
        "ARC4.new" | "algorithms.ARC4" => Some((Asset("RC4", Symmetric), "RC4 cipher API")),
        "Blowfish.new" | "algorithms.Blowfish" => {
            Some((Asset("Blowfish", Symmetric), "Blowfish cipher API"))
        }
        "hashlib.md5" | "hashes.MD5" => Some((Asset("MD5", Hash), "digest API")),
        "hashlib.sha1" | "hashes.SHA1" => Some((Asset("SHA-1", Hash), "digest API")),
        "hashlib.sha256" | "hashes.SHA256" => Some((Asset("SHA-256", Hash), "digest API")),
        "hashlib.sha384" | "hashes.SHA384" => Some((Asset("SHA-384", Hash), "digest API")),
        "hashlib.sha512" | "hashes.SHA512" => Some((Asset("SHA-512", Hash), "digest API")),
        "hashlib.sha3_256" | "hashes.SHA3_256" => Some((Asset("SHA3-256", Hash), "digest API")),
        "hashlib.sha3_384" | "hashes.SHA3_384" => Some((Asset("SHA3-384", Hash), "digest API")),
        "hashlib.sha3_512" | "hashes.SHA3_512" => Some((Asset("SHA3-512", Hash), "digest API")),
        "hashlib.blake2b" | "hashes.BLAKE2b" => Some((Asset("BLAKE2b", Hash), "digest API")),
        "hashlib.blake2s" | "hashes.BLAKE2s" => Some((Asset("BLAKE2s", Hash), "digest API")),
        "hashlib.pbkdf2_hmac" | "PBKDF2HMAC" => Some((Asset("PBKDF2", Kdf), "PBKDF2 KDF API")),
        "hashlib.scrypt" | "Scrypt" => Some((Asset("scrypt", Kdf), "scrypt KDF API")),
        "HKDF" | "HKDFExpand" => Some((Asset("HKDF", Kdf), "HKDF KDF API")),
        "PasswordHasher" | "argon2.PasswordHasher" => {
            Some((Asset("Argon2", Kdf), "Argon2 KDF API"))
        }
        "bcrypt.hashpw" | "bcrypt.gensalt" => Some((Asset("bcrypt", Kdf), "bcrypt KDF API")),
        _ => None,
    }
}

fn detect_go_fixed(callee: &str) -> Option<(Asset, &'static str)> {
    match callee {
        "rsa.GenerateKey" => Some((Asset("RSA", PublicKey), "crypto/rsa key generation")),
        "rsa.EncryptOAEP" | "rsa.DecryptOAEP" | "rsa.EncryptPKCS1v15" | "rsa.DecryptPKCS1v15" => {
            Some((
                Asset("RSA", PublicKeyEncryption),
                "crypto/rsa encryption API",
            ))
        }
        "rsa.SignPSS" | "rsa.VerifyPSS" | "rsa.SignPKCS1v15" | "rsa.VerifyPKCS1v15" => {
            Some((Asset("RSA", Signature), "crypto/rsa signature API"))
        }
        "ecdsa.GenerateKey" | "ecdsa.SignASN1" | "ecdsa.VerifyASN1" | "ecdsa.Sign"
        | "ecdsa.Verify" => Some((Asset("ECDSA", Signature), "crypto/ecdsa API")),
        "ecdh.X25519" | "curve25519.X25519" => Some((Asset("X25519", KeyAgreement), "ecdh.X25519")),
        "ecdh.P256" | "ecdh.P384" | "ecdh.P521" => {
            Some((Asset("ECDH", KeyAgreement), "crypto/ecdh API"))
        }
        "elliptic.P256" | "elliptic.P384" | "elliptic.P521" => {
            Some((Asset("EC", PublicKey), "crypto/elliptic curve"))
        }
        "ed25519.GenerateKey" | "ed25519.Sign" | "ed25519.Verify" => {
            Some((Asset("Ed25519", Signature), "crypto/ed25519 API"))
        }
        "dsa.GenerateKey" | "dsa.Sign" | "dsa.Verify" => {
            Some((Asset("DSA", Signature), "crypto/dsa API"))
        }
        "mlkem.GenerateKey768"
        | "mlkem.NewDecapsulationKey768"
        | "mlkem.NewEncapsulationKey768"
        | "mlkem768.GenerateKeyPair" => {
            Some((Asset("ML-KEM-768", KeyAgreement), "crypto/mlkem API"))
        }
        "mlkem.GenerateKey1024"
        | "mlkem.NewDecapsulationKey1024"
        | "mlkem.NewEncapsulationKey1024"
        | "mlkem1024.GenerateKeyPair" => {
            Some((Asset("ML-KEM-1024", KeyAgreement), "crypto/mlkem API"))
        }
        "mldsa44.GenerateKey" | "mldsa44.SignTo" => {
            Some((Asset("ML-DSA-44", Signature), "CIRCL ML-DSA API"))
        }
        "mldsa65.GenerateKey" | "mldsa65.SignTo" => {
            Some((Asset("ML-DSA-65", Signature), "CIRCL ML-DSA API"))
        }
        "mldsa87.GenerateKey" | "mldsa87.SignTo" => {
            Some((Asset("ML-DSA-87", Signature), "CIRCL ML-DSA API"))
        }
        "kyber512.GenerateKeyPair" | "kyber768.GenerateKeyPair" | "kyber1024.GenerateKeyPair" => {
            Some((Asset("Kyber", KeyAgreement), "CIRCL pre-standard Kyber API"))
        }
        "dilithium2.GenerateKey" | "dilithium3.GenerateKey" | "dilithium5.GenerateKey" => Some((
            Asset("Dilithium", Signature),
            "CIRCL pre-standard Dilithium API",
        )),
        "aes.NewCipher" => Some((Asset("AES", Symmetric), "aes.NewCipher")),
        "chacha20poly1305.New" | "chacha20poly1305.NewX" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "chacha20poly1305 API",
        )),
        "des.NewCipher" => Some((Asset("DES", Symmetric), "crypto/des API")),
        "des.NewTripleDESCipher" => Some((Asset("3DES", Symmetric), "crypto/des 3DES API")),
        "rc4.NewCipher" => Some((Asset("RC4", Symmetric), "crypto/rc4 API")),
        "hmac.New" => Some((Asset("HMAC", Mac), "crypto/hmac API")),
        "md5.New" | "md5.Sum" => Some((Asset("MD5", Hash), "crypto/md5 API")),
        "sha1.New" | "sha1.Sum" => Some((Asset("SHA-1", Hash), "crypto/sha1 API")),
        "sha256.New" | "sha256.Sum256" => Some((Asset("SHA-256", Hash), "crypto/sha256 API")),
        "sha512.New384" | "sha512.Sum384" => Some((Asset("SHA-384", Hash), "crypto/sha512 API")),
        "sha512.New" | "sha512.Sum512" => Some((Asset("SHA-512", Hash), "crypto/sha512 API")),
        "sha3.New256" | "sha3.Sum256" => Some((Asset("SHA3-256", Hash), "crypto/sha3 API")),
        "sha3.New384" | "sha3.Sum384" => Some((Asset("SHA3-384", Hash), "crypto/sha3 API")),
        "sha3.New512" | "sha3.Sum512" => Some((Asset("SHA3-512", Hash), "crypto/sha3 API")),
        "blake2b.New256" | "blake2b.New512" | "blake2b.Sum256" => {
            Some((Asset("BLAKE2b", Hash), "x/crypto/blake2b API"))
        }
        "pbkdf2.Key" => Some((Asset("PBKDF2", Kdf), "pbkdf2.Key")),
        "hkdf.New" | "hkdf.Key" => Some((Asset("HKDF", Kdf), "hkdf API")),
        "scrypt.Key" => Some((Asset("scrypt", Kdf), "scrypt.Key")),
        "argon2.IDKey" | "argon2.Key" => Some((Asset("Argon2", Kdf), "argon2 KDF API")),
        "bcrypt.GenerateFromPassword" => Some((Asset("bcrypt", Kdf), "bcrypt KDF API")),
        _ => None,
    }
}

fn detect_rust_fixed(
    callee: &str,
    node: Node<'_>,
    arguments: Node<'_>,
    source: &str,
    ring_imports: &mut RingImports,
) -> Option<(Asset, &'static str)> {
    match callee.trim_start_matches("::") {
        "ring::hmac::Key::new"
        | "ring::hmac::Key::generate"
        | "aws_lc_rs::hmac::Key::new"
        | "aws_lc_rs::hmac::Key::generate" => Some(ring_hmac(arguments, source, ring_imports)),
        "hmac::Key::new" | "hmac::Key::generate" if ring_imports.in_scope(node, source) => {
            Some(ring_hmac(arguments, source, ring_imports))
        }
        "RsaPrivateKey::new"
        | "rsa::RsaPrivateKey::new"
        | "openssl::rsa::Rsa::generate"
        | "Rsa::generate" => Some((Asset("RSA", PublicKey), "RSA key generation")),
        "Oaep::new" | "rsa::Oaep::new" | "Pkcs1v15Encrypt" => {
            Some((Asset("RSA", PublicKeyEncryption), "Rust RSA encryption"))
        }
        "Pkcs1v15Sign::new" | "rsa::Pkcs1v15Sign::new" | "Pss::new" | "rsa::Pss::new" => {
            Some((Asset("RSA", Signature), "Rust RSA signature"))
        }
        "p256::ecdsa::SigningKey::random"
        | "p384::ecdsa::SigningKey::random"
        | "k256::ecdsa::SigningKey::random" => {
            Some((Asset("ECDSA", Signature), "RustCrypto ECDSA API"))
        }
        "p256::ecdh::EphemeralSecret::random"
        | "p384::ecdh::EphemeralSecret::random"
        | "k256::ecdh::EphemeralSecret::random" => {
            Some((Asset("ECDH", KeyAgreement), "RustCrypto ECDH API"))
        }
        "Aes256Gcm::new" | "Aes256Gcm::new_from_slice" | "aes_gcm::Aes256Gcm::new" => {
            Some((Asset("AES-256", Symmetric), "Aes256Gcm construction"))
        }
        "Aes128Gcm::new" | "Aes128Gcm::new_from_slice" | "aes_gcm::Aes128Gcm::new" => {
            Some((Asset("AES-128", Symmetric), "Aes128Gcm construction"))
        }
        "ChaCha20Poly1305::new"
        | "ChaCha20Poly1305::new_from_slice"
        | "chacha20poly1305::ChaCha20Poly1305::new" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "ChaCha20Poly1305 construction",
        )),
        "Md5::new" | "Md5::digest" | "md5::Md5::digest" => {
            Some((Asset("MD5", Hash), "Md5 digest API"))
        }
        "Sha1::new" | "Sha1::digest" | "sha1::Sha1::digest" => {
            Some((Asset("SHA-1", Hash), "Sha1 digest API"))
        }
        "Sha256::new" | "Sha256::digest" | "sha2::Sha256::digest" => {
            Some((Asset("SHA-256", Hash), "Sha256 digest API"))
        }
        "Sha384::new" | "Sha384::digest" | "sha2::Sha384::digest" => {
            Some((Asset("SHA-384", Hash), "Sha384 digest API"))
        }
        "Sha512::new" | "Sha512::digest" | "sha2::Sha512::digest" => {
            Some((Asset("SHA-512", Hash), "Sha512 digest API"))
        }
        "Sha3_256::new" | "Sha3_256::digest" | "sha3::Sha3_256::digest" => {
            Some((Asset("SHA3-256", Hash), "Sha3_256 digest API"))
        }
        "Sha3_384::new" | "Sha3_384::digest" | "sha3::Sha3_384::digest" => {
            Some((Asset("SHA3-384", Hash), "Sha3_384 digest API"))
        }
        "Sha3_512::new" | "Sha3_512::digest" | "sha3::Sha3_512::digest" => {
            Some((Asset("SHA3-512", Hash), "Sha3_512 digest API"))
        }
        "blake3::hash" | "blake3::Hasher::new" => Some((Asset("BLAKE3", Hash), "BLAKE3 API")),
        "x25519_dalek::x25519"
        | "x25519_dalek::StaticSecret::random_from_rng"
        | "x25519_dalek::EphemeralSecret::random_from_rng" => {
            Some((Asset("X25519", KeyAgreement), "x25519-dalek API"))
        }
        "ed25519_dalek::SigningKey::generate" | "ed25519_dalek::VerifyingKey::from_bytes" => {
            Some((Asset("Ed25519", Signature), "ed25519-dalek API"))
        }
        "MlKem512::generate"
        | "ml_kem::MlKem512::generate"
        | "fips203::ml_kem_512::KG::try_keygen" => {
            Some((Asset("ML-KEM-512", KeyAgreement), "MlKem512 key generation"))
        }
        "MlKem768::generate"
        | "ml_kem::MlKem768::generate"
        | "fips203::ml_kem_768::KG::try_keygen"
        | "pqcrypto_mlkem::mlkem768::keypair" => {
            Some((Asset("ML-KEM-768", KeyAgreement), "MlKem768 key generation"))
        }
        "MlKem1024::generate"
        | "ml_kem::MlKem1024::generate"
        | "fips203::ml_kem_1024::KG::try_keygen"
        | "pqcrypto_mlkem::mlkem1024::keypair" => Some((
            Asset("ML-KEM-1024", KeyAgreement),
            "MlKem1024 key generation",
        )),
        "MlDsa44::key_gen"
        | "ml_dsa::MlDsa44::key_gen"
        | "fips204::ml_dsa_44::try_keygen"
        | "pqcrypto_mldsa::mldsa44::keypair" => {
            Some((Asset("ML-DSA-44", Signature), "MlDsa44 key generation"))
        }
        "MlDsa65::key_gen"
        | "ml_dsa::MlDsa65::key_gen"
        | "fips204::ml_dsa_65::try_keygen"
        | "pqcrypto_mldsa::mldsa65::keypair" => {
            Some((Asset("ML-DSA-65", Signature), "MlDsa65 key generation"))
        }
        "MlDsa87::key_gen"
        | "ml_dsa::MlDsa87::key_gen"
        | "fips204::ml_dsa_87::try_keygen"
        | "pqcrypto_mldsa::mldsa87::keypair" => {
            Some((Asset("ML-DSA-87", Signature), "MlDsa87 key generation"))
        }
        "pqcrypto_kyber::kyber512::keypair"
        | "pqcrypto_kyber::kyber768::keypair"
        | "pqcrypto_kyber::kyber1024::keypair" => {
            Some((Asset("Kyber", KeyAgreement), "pqcrypto pre-standard Kyber"))
        }
        "pqcrypto_dilithium::dilithium2::keypair"
        | "pqcrypto_dilithium::dilithium3::keypair"
        | "pqcrypto_dilithium::dilithium5::keypair" => Some((
            Asset("Dilithium", Signature),
            "pqcrypto pre-standard Dilithium",
        )),
        "Argon2::default" | "argon2::Argon2::default" => {
            Some((Asset("Argon2", Kdf), "Argon2 KDF API"))
        }
        "pbkdf2::pbkdf2_hmac" | "ring::pbkdf2::derive" => {
            Some((Asset("PBKDF2", Kdf), "PBKDF2 KDF API"))
        }
        "hkdf::Hkdf::new" => Some((Asset("HKDF", Kdf), "HKDF KDF API")),
        _ => None,
    }
}

fn detect_c_fixed(callee: &str) -> Option<(Asset, &'static str)> {
    match callee {
        "RSA_generate_key_ex" | "RSA_generate_key" => {
            Some((Asset("RSA", PublicKey), "OpenSSL RSA key generation"))
        }
        "RSA_public_encrypt" | "RSA_private_decrypt" => Some((
            Asset("RSA", PublicKeyEncryption),
            "OpenSSL RSA encryption API",
        )),
        "RSA_sign" | "RSA_verify" => Some((Asset("RSA", Signature), "OpenSSL RSA signature API")),
        "ECDSA_sign" | "ECDSA_verify" => Some((Asset("ECDSA", Signature), "OpenSSL ECDSA API")),
        "ECDH_compute_key" => Some((Asset("ECDH", KeyAgreement), "ECDH_compute_key")),
        "EVP_aes_128_gcm" | "EVP_aes_128_cbc" | "EVP_aes_128_ctr" => {
            Some((Asset("AES-128", Symmetric), "OpenSSL EVP cipher"))
        }
        "EVP_aes_192_gcm" | "EVP_aes_192_cbc" => {
            Some((Asset("AES-192", Symmetric), "OpenSSL EVP cipher"))
        }
        "EVP_aes_256_gcm" | "EVP_aes_256_cbc" | "EVP_aes_256_ctr" => {
            Some((Asset("AES-256", Symmetric), "OpenSSL EVP cipher"))
        }
        "EVP_chacha20_poly1305" => {
            Some((Asset("ChaCha20-Poly1305", Symmetric), "OpenSSL EVP cipher"))
        }
        "EVP_des_ede3_cbc" | "EVP_des_ede3" => {
            Some((Asset("3DES", Symmetric), "OpenSSL legacy 3DES cipher"))
        }
        "EVP_des_cbc" | "EVP_des_ecb" => {
            Some((Asset("DES", Symmetric), "OpenSSL legacy DES cipher"))
        }
        "EVP_rc4" => Some((Asset("RC4", Symmetric), "OpenSSL legacy RC4 cipher")),
        "EVP_sha1" | "SHA1" => Some((Asset("SHA-1", Hash), "OpenSSL digest API")),
        "EVP_sha256" | "SHA256" => Some((Asset("SHA-256", Hash), "OpenSSL digest API")),
        "EVP_sha384" | "SHA384" => Some((Asset("SHA-384", Hash), "OpenSSL digest API")),
        "EVP_sha512" | "SHA512" => Some((Asset("SHA-512", Hash), "OpenSSL digest API")),
        "EVP_sha3_256" => Some((Asset("SHA3-256", Hash), "OpenSSL digest API")),
        "EVP_sha3_384" => Some((Asset("SHA3-384", Hash), "OpenSSL digest API")),
        "EVP_sha3_512" => Some((Asset("SHA3-512", Hash), "OpenSSL digest API")),
        "EVP_md5" | "MD5" => Some((Asset("MD5", Hash), "OpenSSL digest API")),
        // libsodium
        "crypto_box_keypair" | "crypto_box_easy" | "crypto_box_seal" | "crypto_scalarmult"
        | "crypto_kx_keypair" => Some((Asset("X25519", KeyAgreement), "libsodium X25519 API")),
        "crypto_sign_keypair" | "crypto_sign_detached" | "crypto_sign_verify_detached" => {
            Some((Asset("Ed25519", Signature), "libsodium Ed25519 API"))
        }
        "crypto_aead_chacha20poly1305_ietf_encrypt"
        | "crypto_aead_xchacha20poly1305_ietf_encrypt" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "libsodium ChaCha20-Poly1305 API",
        )),
        "crypto_aead_aes256gcm_encrypt" => {
            Some((Asset("AES-256", Symmetric), "libsodium AES-256-GCM API"))
        }
        "crypto_pwhash" | "crypto_pwhash_str" => {
            Some((Asset("Argon2", Kdf), "libsodium Argon2 KDF API"))
        }
        // mbedTLS
        "mbedtls_rsa_gen_key" | "mbedtls_rsa_pkcs1_encrypt" | "mbedtls_rsa_pkcs1_decrypt" => {
            Some((Asset("RSA", PublicKeyEncryption), "mbedTLS RSA API"))
        }
        "mbedtls_rsa_pkcs1_sign" | "mbedtls_rsa_pkcs1_verify" => {
            Some((Asset("RSA", Signature), "mbedTLS RSA signature API"))
        }
        "mbedtls_ecdsa_sign" | "mbedtls_ecdsa_verify" | "mbedtls_ecdsa_genkey" => {
            Some((Asset("ECDSA", Signature), "mbedTLS ECDSA API"))
        }
        "mbedtls_ecdh_compute_shared" | "mbedtls_ecdh_gen_public" => {
            Some((Asset("ECDH", KeyAgreement), "mbedTLS ECDH API"))
        }
        _ => None,
    }
}

fn detect_csharp_fixed(callee: &str) -> Option<(Asset, &'static str)> {
    match callee
        .strip_prefix("System.Security.Cryptography.")
        .unwrap_or(callee)
    {
        "RSA.Create" => Some((Asset("RSA", PublicKey), "RSA.Create")),
        "ECDsa.Create" => Some((Asset("ECDSA", Signature), "ECDsa.Create")),
        "ECDiffieHellman.Create" => Some((Asset("ECDH", KeyAgreement), "ECDiffieHellman.Create")),
        "DSA.Create" => Some((Asset("DSA", Signature), "DSA.Create")),
        "MLKem.GenerateKey" | "MLKem.ImportEncapsulationKey" => {
            Some((Asset("ML-KEM", KeyAgreement), ".NET MLKem API"))
        }
        "MLDsa.GenerateKey" | "MLDsa.ImportMLDsaPublicKey" => {
            Some((Asset("ML-DSA", Signature), ".NET MLDsa API"))
        }
        "SlhDsa.GenerateKey" | "SlhDsa.ImportSlhDsaPublicKey" => {
            Some((Asset("SLH-DSA", Signature), ".NET SlhDsa API"))
        }
        "Aes.Create" => Some((Asset("AES", Symmetric), "Aes.Create")),
        "TripleDES.Create" => Some((Asset("3DES", Symmetric), "TripleDES.Create")),
        "DES.Create" => Some((Asset("DES", Symmetric), "DES.Create")),
        "RC2.Create" => Some((Asset("RC2", Symmetric), "RC2.Create")),
        "SHA256.HashData" | "SHA256.Create" => Some((Asset("SHA-256", Hash), ".NET digest API")),
        "SHA384.HashData" | "SHA384.Create" => Some((Asset("SHA-384", Hash), ".NET digest API")),
        "SHA512.HashData" | "SHA512.Create" => Some((Asset("SHA-512", Hash), ".NET digest API")),
        "SHA3_256.HashData" | "SHA3_256.Create" => {
            Some((Asset("SHA3-256", Hash), ".NET SHA-3 API"))
        }
        "SHA3_384.HashData" | "SHA3_384.Create" => {
            Some((Asset("SHA3-384", Hash), ".NET SHA-3 API"))
        }
        "SHA3_512.HashData" | "SHA3_512.Create" => {
            Some((Asset("SHA3-512", Hash), ".NET SHA-3 API"))
        }
        "SHA1.HashData" | "SHA1.Create" => Some((Asset("SHA-1", Hash), ".NET digest API")),
        "MD5.HashData" | "MD5.Create" => Some((Asset("MD5", Hash), ".NET digest API")),
        "HMACSHA256.HashData" => Some((Asset("HMAC-SHA-256", Mac), ".NET HMAC API")),
        "HMACSHA384.HashData" => Some((Asset("HMAC-SHA-384", Mac), ".NET HMAC API")),
        "HMACSHA512.HashData" => Some((Asset("HMAC-SHA-512", Mac), ".NET HMAC API")),
        "HMACSHA1.HashData" => Some((Asset("HMAC-SHA-1", Mac), ".NET HMAC API")),
        "HKDF.DeriveKey" | "HKDF.Extract" | "HKDF.Expand" => {
            Some((Asset("HKDF", Kdf), ".NET HKDF API"))
        }
        "Rfc2898DeriveBytes.Pbkdf2" => Some((Asset("PBKDF2", Kdf), ".NET PBKDF2 API")),
        _ => None,
    }
}

fn detect_js_fixed(callee: &str) -> Option<(Asset, &'static str)> {
    match callee {
        "createDiffieHellman" | "createDiffieHellmanGroup" | "getDiffieHellman" => {
            Some((Asset("DH", KeyAgreement), "Node.js Diffie-Hellman API"))
        }
        "createECDH" => Some((Asset("ECDH", KeyAgreement), "Node.js createECDH")),
        "diffieHellman" => Some((unresolved(KeyAgreement), "Node.js diffieHellman")),
        "publicEncrypt" | "privateDecrypt" => Some((
            Asset("RSA", PublicKeyEncryption),
            "Node.js RSA encryption API",
        )),
        "pbkdf2" | "pbkdf2Sync" => Some((Asset("PBKDF2", Kdf), "Node.js PBKDF2 API")),
        "scrypt" | "scryptSync" => Some((Asset("scrypt", Kdf), "Node.js scrypt API")),
        "hkdf" | "hkdfSync" => Some((Asset("HKDF", Kdf), "Node.js HKDF API")),
        _ => None,
    }
}

// --- New languages using already-bundled tree-sitter grammars ---

fn jca_call_detect(callee: &str, first_arg: Option<&str>, out: &mut Vec<Detection>) {
    let callee = callee
        .strip_prefix("java.security.")
        .or_else(|| callee.strip_prefix("javax.crypto."))
        .or_else(|| callee.strip_prefix("javax.net.ssl."))
        .unwrap_or(callee);
    let (purpose, evidence, is_cipher) = match callee {
        "Signature.getInstance" => (Signature, "JCA Signature.getInstance", false),
        "KeyPairGenerator.getInstance" => (PublicKey, "JCA KeyPairGenerator.getInstance", false),
        "Cipher.getInstance" => (Unknown, "JCA Cipher.getInstance", true),
        "MessageDigest.getInstance" => (Hash, "JCA MessageDigest.getInstance", false),
        "Mac.getInstance" => (Mac, "JCA Mac.getInstance", false),
        "KeyGenerator.getInstance" => (Symmetric, "JCA KeyGenerator.getInstance", false),
        "SecretKeyFactory.getInstance" => (Kdf, "JCA SecretKeyFactory.getInstance", false),
        "KeyAgreement.getInstance" | "KEM.getInstance" => {
            (KeyAgreement, "JCA key establishment API", false)
        }
        "SSLContext.getInstance" => (Protocol, "JCA SSLContext.getInstance", false),
        _ => return,
    };
    let parsed = first_arg.and_then(|v| {
        if is_cipher {
            jca_transformation(v)
        } else {
            literal(v)
        }
    });
    let asset = parsed
        .filter(|a| purpose_matches(purpose, a.1))
        .unwrap_or_else(|| unresolved(purpose));
    out.push(Detection {
        asset,
        evidence,
        layer: CryptoLayer::Source,
    });
}

fn detect_kotlin(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "call_expression" {
        return;
    }
    let Some(callee_node) = node.named_child(0) else {
        return;
    };
    let callee = text(callee_node, source);
    if callee.len() > 120 {
        return;
    }
    let mut cursor = node.walk();
    let suffix = node
        .named_children(&mut cursor)
        .find(|n| n.kind() == "call_suffix");
    let first_arg = suffix.and_then(|s| first_string_literal(s, source));
    jca_call_detect(callee, first_arg, out);
}

fn detect_scala(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "call_expression" {
        return;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = text(func, source);
    if callee.len() > 120 {
        return;
    }
    let first_arg = node
        .child_by_field_name("arguments")
        .and_then(|a| first_string_literal(a, source));
    jca_call_detect(callee, first_arg, out);
}

fn detect_php(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "function_call_expression" {
        return;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let callee = text(func, source).trim_start_matches('\\');
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let fixed = match callee {
        "md5" => Some((Asset("MD5", Hash), "PHP md5()")),
        "sha1" => Some((Asset("SHA-1", Hash), "PHP sha1()")),
        "openssl_public_encrypt" | "openssl_private_decrypt" => Some((
            Asset("RSA", PublicKeyEncryption),
            "PHP OpenSSL asymmetric encryption",
        )),
        "openssl_sign" | "openssl_verify" => {
            Some((unresolved(Signature), "PHP OpenSSL signature API"))
        }
        "openssl_pkey_new" => Some((unresolved(PublicKey), "PHP openssl_pkey_new")),
        "sodium_crypto_box"
        | "sodium_crypto_box_keypair"
        | "sodium_crypto_box_seal"
        | "sodium_crypto_scalarmult" => {
            Some((Asset("X25519", KeyAgreement), "PHP libsodium X25519 API"))
        }
        "sodium_crypto_sign"
        | "sodium_crypto_sign_detached"
        | "sodium_crypto_sign_verify_detached"
        | "sodium_crypto_sign_keypair" => {
            Some((Asset("Ed25519", Signature), "PHP libsodium Ed25519 API"))
        }
        "sodium_crypto_aead_chacha20poly1305_ietf_encrypt"
        | "sodium_crypto_aead_xchacha20poly1305_ietf_encrypt" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "PHP libsodium ChaCha20-Poly1305 API",
        )),
        "sodium_crypto_aead_aes256gcm_encrypt" => {
            Some((Asset("AES-256", Symmetric), "PHP libsodium AES-256-GCM API"))
        }
        "sodium_crypto_pwhash" | "sodium_crypto_pwhash_str" => {
            Some((Asset("Argon2", Kdf), "PHP libsodium Argon2 KDF"))
        }
        _ => None,
    };
    if let Some((asset, evidence)) = fixed {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
        return;
    }
    let (pos, purpose, evidence) = match callee {
        "hash" => (0, Hash, "PHP hash()"),
        "hash_hmac" => (0, Mac, "PHP hash_hmac()"),
        "hash_pbkdf2" => {
            out.push(Detection {
                asset: Asset("PBKDF2", Kdf),
                evidence: "PHP hash_pbkdf2()",
                layer: CryptoLayer::Source,
            });
            return;
        }
        "openssl_digest" => (1, Hash, "PHP openssl_digest()"),
        "openssl_encrypt" | "openssl_decrypt" => (1, Symmetric, "PHP openssl_encrypt/decrypt"),
        _ => return,
    };
    let arg_val = nth_php_arg(args, pos).and_then(|n| unquote(text(n, source)));
    let asset = if purpose == Mac {
        arg_val
            .and_then(|v| literal(&format!("HMAC-{v}")))
            .unwrap_or_else(|| unresolved(Mac))
    } else {
        arg_val
            .and_then(literal)
            .filter(|a| purpose_matches(purpose, a.1))
            .unwrap_or_else(|| unresolved(purpose))
    };
    out.push(Detection {
        asset,
        evidence,
        layer: CryptoLayer::Source,
    });
}

fn nth_php_arg<'a>(args: Node<'a>, pos: usize) -> Option<Node<'a>> {
    let mut cursor = args.walk();
    let arg = args
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "argument")
        .nth(pos)?;
    arg.named_child(0)
}

fn detect_ruby(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "call" {
        return;
    }
    let (Some(recv), Some(method)) = (
        node.child_by_field_name("receiver"),
        node.child_by_field_name("method"),
    ) else {
        return;
    };
    let receiver = text(recv, source).trim_start_matches("::");
    let method_name = text(method, source);
    let fixed = match (receiver, method_name) {
        ("OpenSSL::PKey::RSA", "new" | "generate") => {
            Some((Asset("RSA", PublicKey), "Ruby OpenSSL::PKey::RSA"))
        }
        ("OpenSSL::PKey::EC", "new" | "generate") => {
            Some((Asset("EC", PublicKey), "Ruby OpenSSL::PKey::EC"))
        }
        ("OpenSSL::PKey::DSA", "new" | "generate") => {
            Some((Asset("DSA", Signature), "Ruby OpenSSL::PKey::DSA"))
        }
        ("OpenSSL::PKey::DH", "new" | "generate") => {
            Some((Asset("DH", KeyAgreement), "Ruby OpenSSL::PKey::DH"))
        }
        ("Digest::MD5", "hexdigest" | "digest" | "new") => {
            Some((Asset("MD5", Hash), "Ruby Digest::MD5"))
        }
        ("Digest::SHA1", "hexdigest" | "digest" | "new") => {
            Some((Asset("SHA-1", Hash), "Ruby Digest::SHA1"))
        }
        ("Digest::SHA256", "hexdigest" | "digest" | "new") => {
            Some((Asset("SHA-256", Hash), "Ruby Digest::SHA256"))
        }
        ("Digest::SHA384", "hexdigest" | "digest" | "new") => {
            Some((Asset("SHA-384", Hash), "Ruby Digest::SHA384"))
        }
        ("Digest::SHA512", "hexdigest" | "digest" | "new") => {
            Some((Asset("SHA-512", Hash), "Ruby Digest::SHA512"))
        }
        ("OpenSSL::KDF", "pbkdf2_hmac") => Some((Asset("PBKDF2", Kdf), "Ruby OpenSSL::KDF")),
        ("OpenSSL::KDF", "scrypt") => Some((Asset("scrypt", Kdf), "Ruby OpenSSL::KDF")),
        ("RbNaCl::PrivateKey", "generate") => {
            Some((Asset("X25519", KeyAgreement), "Ruby RbNaCl X25519"))
        }
        ("RbNaCl::SigningKey", "generate") => {
            Some((Asset("Ed25519", Signature), "Ruby RbNaCl Ed25519"))
        }
        _ => None,
    };
    if let Some((asset, evidence)) = fixed {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
        return;
    }
    let first_arg = node
        .child_by_field_name("arguments")
        .and_then(|a| first_string_literal(a, source));
    let (purpose, evidence) = match (receiver, method_name) {
        ("OpenSSL::PKey", "generate_key") => (PublicKey, "Ruby OpenSSL::PKey.generate_key"),
        ("OpenSSL::Cipher", "new") => (Symmetric, "Ruby OpenSSL::Cipher.new"),
        ("OpenSSL::Digest", "new" | "digest" | "hexdigest") => (Hash, "Ruby OpenSSL::Digest"),
        ("OpenSSL::HMAC", "digest" | "hexdigest") => (Mac, "Ruby OpenSSL::HMAC"),
        _ => return,
    };
    let asset = if purpose == Mac {
        first_arg
            .and_then(|v| literal(&format!("HMAC-{v}")))
            .unwrap_or_else(|| unresolved(Mac))
    } else {
        first_arg
            .and_then(literal)
            .filter(|a| purpose_matches(purpose, a.1))
            .unwrap_or_else(|| unresolved(purpose))
    };
    out.push(Detection {
        asset,
        evidence,
        layer: CryptoLayer::Source,
    });
}

fn detect_swift(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "call_expression" {
        return;
    }
    let Some(callee_node) = node.named_child(0) else {
        return;
    };
    let callee = text(callee_node, source);
    let callee = callee
        .strip_prefix("CryptoKit.")
        .or_else(|| callee.strip_prefix("Crypto."))
        .unwrap_or(callee);
    let hit = match callee {
        "Curve25519.KeyAgreement.PrivateKey" => {
            Some((Asset("X25519", KeyAgreement), "Swift CryptoKit X25519"))
        }
        "Curve25519.Signing.PrivateKey" => {
            Some((Asset("Ed25519", Signature), "Swift CryptoKit Ed25519"))
        }
        "P256.KeyAgreement.PrivateKey"
        | "P384.KeyAgreement.PrivateKey"
        | "P521.KeyAgreement.PrivateKey" => {
            Some((Asset("ECDH", KeyAgreement), "Swift CryptoKit ECDH"))
        }
        "P256.Signing.PrivateKey" | "P384.Signing.PrivateKey" | "P521.Signing.PrivateKey" => {
            Some((Asset("ECDSA", Signature), "Swift CryptoKit ECDSA"))
        }
        "MLKEM768.PrivateKey" | "MLKEM768.PublicKey" => {
            Some((Asset("ML-KEM-768", KeyAgreement), "Swift CryptoKit ML-KEM"))
        }
        "MLKEM1024.PrivateKey" | "MLKEM1024.PublicKey" => {
            Some((Asset("ML-KEM-1024", KeyAgreement), "Swift CryptoKit ML-KEM"))
        }
        "MLDSA65.PrivateKey" | "MLDSA65.PublicKey" => {
            Some((Asset("ML-DSA-65", Signature), "Swift CryptoKit ML-DSA"))
        }
        "MLDSA87.PrivateKey" | "MLDSA87.PublicKey" => {
            Some((Asset("ML-DSA-87", Signature), "Swift CryptoKit ML-DSA"))
        }
        "AES.GCM.seal" | "AES.GCM.open" => {
            Some((Asset("AES", Symmetric), "Swift CryptoKit AES-GCM"))
        }
        "ChaChaPoly.seal" | "ChaChaPoly.open" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "Swift CryptoKit ChaChaPoly",
        )),
        "SHA256.hash" | "CC_SHA256" => Some((Asset("SHA-256", Hash), "Swift SHA-256")),
        "SHA384.hash" | "CC_SHA384" => Some((Asset("SHA-384", Hash), "Swift SHA-384")),
        "SHA512.hash" | "CC_SHA512" => Some((Asset("SHA-512", Hash), "Swift SHA-512")),
        "Insecure.SHA1.hash" | "CC_SHA1" => Some((Asset("SHA-1", Hash), "Swift legacy SHA-1")),
        "Insecure.MD5.hash" | "CC_MD5" => Some((Asset("MD5", Hash), "Swift legacy MD5")),
        "SecKeyCreateRandomKey" => Some((
            unresolved(PublicKey),
            "Apple Security SecKeyCreateRandomKey",
        )),
        "SecKeyCreateSignature" => Some((
            unresolved(Signature),
            "Apple Security SecKeyCreateSignature",
        )),
        "SecKeyCreateEncryptedData" => Some((
            unresolved(PublicKeyEncryption),
            "Apple Security SecKeyCreateEncryptedData",
        )),
        _ => None,
    };
    if let Some((asset, evidence)) = hit {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
    }
}

fn eddsa_atom(curve: Option<&str>) -> Asset {
    match curve {
        Some("ed25519") => Asset("Ed25519", Signature),
        Some("ed448") => Asset("Ed448", Signature),
        _ => Asset("EdDSA", Signature),
    }
}

fn detect_elixir(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    if node.kind() != "call" {
        return;
    }
    let Some(target) = node.child_by_field_name("target") else {
        return;
    };
    let callee = text(target, source);
    let mut cursor = node.walk();
    let args = node
        .named_children(&mut cursor)
        .find(|n| n.kind() == "arguments");
    let atom = |n: Node<'_>| (n.kind() == "atom").then(|| text(n, source).trim_start_matches(':'));
    let first_atom = args.and_then(|a| nth_arg(a, 0)).and_then(atom);
    let detected = match callee {
        ":crypto.generate_key" => {
            let asset = match first_atom {
                Some("rsa") => Asset("RSA", PublicKey),
                Some("ecdh") => Asset("ECDH", KeyAgreement),
                Some("dh") => Asset("DH", KeyAgreement),
                Some("eddsa") => eddsa_atom(args.and_then(|a| nth_arg(a, 1)).and_then(atom)),
                Some("srp") => unresolved(KeyAgreement),
                _ => unresolved(PublicKey),
            };
            Some((asset, "Erlang/Elixir :crypto.generate_key"))
        }
        ":crypto.compute_key" => {
            let asset = match first_atom {
                Some("ecdh") => Asset("ECDH", KeyAgreement),
                Some("dh") => Asset("DH", KeyAgreement),
                _ => unresolved(KeyAgreement),
            };
            Some((asset, "Erlang/Elixir :crypto.compute_key"))
        }
        ":crypto.sign" | ":crypto.verify" => {
            let asset = match first_atom {
                Some("rsa") => Asset("RSA", Signature),
                Some("ecdsa") => Asset("ECDSA", Signature),
                Some("eddsa") => {
                    let pos = if callee == ":crypto.sign" { 3 } else { 4 };
                    let curve = args
                        .and_then(|a| nth_arg(a, pos))
                        .filter(|n| n.kind() == "list")
                        .and_then(|a| nth_arg(a, 1))
                        .and_then(atom);
                    eddsa_atom(curve)
                }
                Some("dss") => Asset("DSA", Signature),
                _ => unresolved(Signature),
            };
            Some((asset, "Erlang/Elixir :crypto signature"))
        }
        ":crypto.public_encrypt" | ":crypto.private_decrypt" => {
            let asset = match first_atom {
                Some("rsa") => Asset("RSA", PublicKeyEncryption),
                _ => unresolved(PublicKeyEncryption),
            };
            Some((asset, "Erlang/Elixir :crypto public-key encryption"))
        }
        ":crypto.hash" => {
            let asset = first_atom
                .and_then(literal)
                .filter(|a| a.1 == Hash)
                .unwrap_or_else(|| unresolved(Hash));
            Some((asset, "Erlang/Elixir :crypto.hash"))
        }
        ":crypto.crypto_one_time" => {
            let asset = first_atom
                .map(|a| a.replace('_', "-"))
                .and_then(|s| literal(&s))
                .filter(|a| a.1 == Symmetric)
                .unwrap_or_else(|| unresolved(Symmetric));
            Some((asset, "Erlang/Elixir :crypto.crypto_one_time"))
        }
        ":crypto.mac" => {
            let second_atom = args.and_then(|a| a.named_child(1)).and_then(atom);
            let asset = if first_atom == Some("hmac") {
                second_atom
                    .and_then(|v| literal(&format!("HMAC-{v}")))
                    .unwrap_or(Asset("HMAC", Mac))
            } else {
                unresolved(Mac)
            };
            Some((asset, "Erlang/Elixir :crypto.mac"))
        }
        _ => None,
    };
    if let Some((asset, evidence)) = detected {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
    }
}

fn detect_dart(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    // tree-sitter-dart-orchard represents calls as a `selector` containing `argument_part`,
    // immediately preceded by an `identifier` or `identifier` + member `selector` sibling.
    if node.kind() != "selector" {
        return;
    }
    let has_args = {
        let mut cursor = node.walk();
        let found = node
            .named_children(&mut cursor)
            .any(|c| c.kind() == "argument_part");
        found
    };
    if !has_args {
        return;
    }
    let Some(prev) = node.prev_named_sibling() else {
        return;
    };
    let combined;
    let callee = if prev.kind() == "selector" {
        if let Some(base) = prev.prev_named_sibling() {
            combined = format!("{}{}", text(base, source), text(prev, source));
            combined.as_str()
        } else {
            return;
        }
    } else {
        text(prev, source)
    };
    let hit = match callee {
        "Ed25519" => Some((Asset("Ed25519", Signature), "Dart cryptography Ed25519")),
        "X25519" => Some((Asset("X25519", KeyAgreement), "Dart cryptography X25519")),
        "Ecdsa.p256" | "Ecdsa.p384" | "Ecdsa.p521" => {
            Some((Asset("ECDSA", Signature), "Dart cryptography ECDSA"))
        }
        "Ecdh.p256" | "Ecdh.p384" | "Ecdh.p521" => {
            Some((Asset("ECDH", KeyAgreement), "Dart cryptography ECDH"))
        }
        "RSAKeyGenerator" => Some((Asset("RSA", PublicKey), "Dart PointyCastle RSA")),
        "ECKeyGenerator" => Some((Asset("EC", PublicKey), "Dart PointyCastle EC")),
        "AesGcm.with128bits" => Some((Asset("AES-128", Symmetric), "Dart cryptography AES-128")),
        "AesGcm.with192bits" => Some((Asset("AES-192", Symmetric), "Dart cryptography AES-192")),
        "AesGcm.with256bits" => Some((Asset("AES-256", Symmetric), "Dart cryptography AES-256")),
        "Chacha20.poly1305Aead" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "Dart cryptography ChaCha20-Poly1305",
        )),
        "Sha256" | "SHA256Digest" => Some((Asset("SHA-256", Hash), "Dart SHA-256")),
        "Sha384" | "SHA384Digest" => Some((Asset("SHA-384", Hash), "Dart SHA-384")),
        "Sha512" | "SHA512Digest" => Some((Asset("SHA-512", Hash), "Dart SHA-512")),
        "Sha1" | "SHA1Digest" => Some((Asset("SHA-1", Hash), "Dart legacy SHA-1")),
        "Md5" | "MD5Digest" => Some((Asset("MD5", Hash), "Dart legacy MD5")),
        "Hmac.sha256" => Some((Asset("HMAC-SHA-256", Mac), "Dart HMAC-SHA-256")),
        "Hmac.sha512" => Some((Asset("HMAC-SHA-512", Mac), "Dart HMAC-SHA-512")),
        "Pbkdf2" => Some((Asset("PBKDF2", Kdf), "Dart PBKDF2")),
        "Hkdf" => Some((Asset("HKDF", Kdf), "Dart HKDF")),
        "Argon2id" => Some((Asset("Argon2", Kdf), "Dart Argon2")),
        _ => None,
    };
    if let Some((asset, evidence)) = hit {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
    }
}

fn detect_zig(node: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    // Match qualified `std.crypto.*` field/member expressions in Zig ASTs.
    if node.kind() != "field_expression" {
        return;
    }
    let raw = text(node, source);
    if !raw.starts_with("std.crypto.") && !raw.starts_with("crypto.") {
        return;
    }
    let suffix = raw
        .strip_prefix("std.crypto.")
        .or_else(|| raw.strip_prefix("crypto."))
        .unwrap_or(raw);
    let hit = match suffix {
        "dh.X25519" => Some((Asset("X25519", KeyAgreement), "Zig std.crypto X25519")),
        "sign.Ed25519" => Some((Asset("Ed25519", Signature), "Zig std.crypto Ed25519")),
        "sign.ecdsa.EcdsaP256Sha256" | "sign.ecdsa.EcdsaP384Sha384" => {
            Some((Asset("ECDSA", Signature), "Zig std.crypto ECDSA"))
        }
        "kem.ml_kem.MLKem512" => Some((Asset("ML-KEM-512", KeyAgreement), "Zig std.crypto ML-KEM")),
        "kem.ml_kem.MLKem768" => Some((Asset("ML-KEM-768", KeyAgreement), "Zig std.crypto ML-KEM")),
        "kem.ml_kem.MLKem1024" => {
            Some((Asset("ML-KEM-1024", KeyAgreement), "Zig std.crypto ML-KEM"))
        }
        "kem.kyber_d00.Kyber768" | "kem.kyber_d00.Kyber1024" => Some((
            Asset("Kyber", KeyAgreement),
            "Zig std.crypto pre-standard Kyber",
        )),
        "aead.aes_gcm.Aes128Gcm" => {
            Some((Asset("AES-128", Symmetric), "Zig std.crypto AES-128-GCM"))
        }
        "aead.aes_gcm.Aes256Gcm" => {
            Some((Asset("AES-256", Symmetric), "Zig std.crypto AES-256-GCM"))
        }
        "aead.chacha_poly.ChaCha20Poly1305" | "aead.chacha_poly.XChaCha20Poly1305" => Some((
            Asset("ChaCha20-Poly1305", Symmetric),
            "Zig std.crypto ChaCha20-Poly1305",
        )),
        "hash.sha2.Sha256" => Some((Asset("SHA-256", Hash), "Zig std.crypto SHA-256")),
        "hash.sha2.Sha384" => Some((Asset("SHA-384", Hash), "Zig std.crypto SHA-384")),
        "hash.sha2.Sha512" => Some((Asset("SHA-512", Hash), "Zig std.crypto SHA-512")),
        "hash.sha3.Sha3_256" => Some((Asset("SHA3-256", Hash), "Zig std.crypto SHA3-256")),
        "hash.sha3.Sha3_512" => Some((Asset("SHA3-512", Hash), "Zig std.crypto SHA3-512")),
        "hash.Blake3" => Some((Asset("BLAKE3", Hash), "Zig std.crypto BLAKE3")),
        "hash.Sha1" => Some((Asset("SHA-1", Hash), "Zig std.crypto legacy SHA-1")),
        "hash.Md5" => Some((Asset("MD5", Hash), "Zig std.crypto legacy MD5")),
        "auth.hmac.sha2.HmacSha256" => {
            Some((Asset("HMAC-SHA-256", Mac), "Zig std.crypto HMAC-SHA-256"))
        }
        "auth.hmac.sha2.HmacSha384" => {
            Some((Asset("HMAC-SHA-384", Mac), "Zig std.crypto HMAC-SHA-384"))
        }
        "auth.hmac.sha2.HmacSha512" => {
            Some((Asset("HMAC-SHA-512", Mac), "Zig std.crypto HMAC-SHA-512"))
        }
        "pwhash.argon2" => Some((Asset("Argon2", Kdf), "Zig std.crypto Argon2")),
        "pwhash.pbkdf2" => Some((Asset("PBKDF2", Kdf), "Zig std.crypto PBKDF2")),
        "pwhash.scrypt" => Some((Asset("scrypt", Kdf), "Zig std.crypto scrypt")),
        "kdf.hkdf.HkdfSha256" | "kdf.hkdf.HkdfSha512" => {
            Some((Asset("HKDF", Kdf), "Zig std.crypto HKDF"))
        }
        _ => None,
    };
    if let Some((asset, evidence)) = hit {
        out.push(Detection {
            asset,
            evidence,
            layer: CryptoLayer::Source,
        });
    }
}

fn first_string_literal<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let args = if node.kind() == "call_suffix" {
        node.named_children(&mut node.walk())
            .find(|n| n.kind() == "value_arguments")?
    } else {
        node
    };
    let mut arg = nth_arg(args, 0)?;
    if arg.kind() == "value_argument" {
        arg = nth_arg(arg, 0)?;
    }
    unquote(text(arg, source))
}

fn nth_arg<'a>(arguments: Node<'a>, position: usize) -> Option<Node<'a>> {
    let mut cursor = arguments.walk();
    let result = arguments
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .nth(position);
    result
}

fn purpose_matches(expected: super::CryptoPurpose, actual: super::CryptoPurpose) -> bool {
    match expected {
        Unknown => true,
        PublicKey => matches!(
            actual,
            PublicKey | PublicKeyEncryption | Signature | KeyAgreement
        ),
        _ => actual == expected,
    }
}

fn ring_hmac(
    arguments: Node<'_>,
    source: &str,
    imports: &mut RingImports,
) -> (Asset, &'static str) {
    let mut cursor = arguments.walk();
    let selector = arguments
        .named_children(&mut cursor)
        .find(|n| !n.is_extra())
        .filter(|n| n.kind() == "scoped_identifier")
        .and_then(|n| {
            let path = text(n, source).trim_start_matches("::");
            path.strip_prefix("ring::hmac::")
                .or_else(|| path.strip_prefix("aws_lc_rs::hmac::"))
                .or_else(|| {
                    path.strip_prefix("hmac::")
                        .filter(|_| imports.in_scope(n, source))
                })
        });
    let asset = match selector {
        Some("HMAC_SHA256") => Asset("HMAC-SHA-256", Mac),
        Some("HMAC_SHA384") => Asset("HMAC-SHA-384", Mac),
        Some("HMAC_SHA512") => Asset("HMAC-SHA-512", Mac),
        Some("HMAC_SHA1_FOR_LEGACY_USE_ONLY") => Asset("HMAC-SHA-1", Mac),
        _ => unresolved(Mac),
    };
    (asset, "ring HMAC key construction")
}

fn detect_jwt(callee: &str, args: Node<'_>, source: &str, out: &mut Vec<Detection>) {
    let verify = matches!(callee, "jwt.verify" | "jwt.decode");
    let selector = if verify { "algorithms" } else { "algorithm" };
    let value = if matches!(callee, "jwt.encode" | "jwt.decode") {
        let keyword = args.named_children(&mut args.walk()).find_map(|arg| {
            let name = arg.child_by_field_name("name")?;
            (arg.kind() == "keyword_argument" && text(name, source) == selector)
                .then(|| arg.child_by_field_name("value"))
                .flatten()
        });
        keyword.or_else(|| nth_arg(args, 2).filter(|n| n.kind() != "keyword_argument"))
    } else {
        nth_arg(args, 2)
            .filter(|n| n.kind() == "object")
            .and_then(|opts| {
                opts.named_children(&mut opts.walk()).find_map(|pair| {
                    let key = text(pair.child_by_field_name("key")?, source);
                    (unquote(key).unwrap_or(key) == selector)
                        .then(|| pair.child_by_field_name("value"))
                        .flatten()
                })
            })
    };
    let mut report = |value: Option<&str>| {
        out.push(Detection {
            asset: value
                .and_then(jwt_algorithm)
                .unwrap_or_else(|| unresolved(Signature)),
            evidence: "JWT signature algorithm selection",
            layer: CryptoLayer::Source,
        })
    };
    match value {
        Some(list) if verify && matches!(list.kind(), "array" | "list") => {
            for element in list
                .named_children(&mut list.walk())
                .filter(|n| !n.is_extra())
            {
                report(unquote(text(element, source)));
            }
        }
        val => report(val.and_then(|n| unquote(text(n, source)))),
    }
}

fn selector(
    syntax: Syntax,
    callee: &str,
    arguments: Node<'_>,
    source: &str,
) -> Option<(Asset, &'static str)> {
    // Python hmac.new(key, msg, hashlib.sha256 | 'sha256') / hmac.digest(key, msg, 'sha256')
    if syntax == Syntax::Python && matches!(callee, "hmac.new" | "hmac.digest") {
        let arg = nth_arg(arguments, 2);
        let digest = arg.and_then(|n| {
            let raw = text(n, source);
            let name = unquote(raw)
                .or_else(|| raw.strip_prefix("hashlib."))
                .unwrap_or(raw);
            literal(&format!("HMAC-{name}"))
        });
        return Some((digest.unwrap_or(Asset("HMAC", Mac)), "Python hmac API"));
    }

    let (position, purpose, evidence, is_jca_cipher, is_hmac_hash_arg) = match (syntax, callee) {
        (Syntax::Java, "Signature.getInstance") => {
            (0, Signature, "Signature.getInstance", false, false)
        }
        (Syntax::Java, "KeyPairGenerator.getInstance") => {
            (0, PublicKey, "KeyPairGenerator.getInstance", false, false)
        }
        (Syntax::Java, "Cipher.getInstance") => (0, Unknown, "Cipher.getInstance", true, false),
        (Syntax::Java, "MessageDigest.getInstance") => {
            (0, Hash, "MessageDigest.getInstance", false, false)
        }
        (Syntax::Java, "Mac.getInstance") => (0, Mac, "Mac.getInstance", false, false),
        (Syntax::Java, "KeyGenerator.getInstance") => {
            (0, Symmetric, "KeyGenerator.getInstance", false, false)
        }
        (Syntax::Java, "SecretKeyFactory.getInstance") => {
            (0, Kdf, "SecretKeyFactory.getInstance", false, false)
        }
        (Syntax::Java, "KeyFactory.getInstance") => {
            (0, PublicKey, "KeyFactory.getInstance", false, false)
        }
        (Syntax::Java, "SSLContext.getInstance") => {
            (0, Protocol, "SSLContext.getInstance", false, false)
        }
        (Syntax::Java, "KeyAgreement.getInstance" | "KEM.getInstance") => {
            (0, KeyAgreement, "Java key establishment API", false, false)
        }
        (Syntax::Python, "hashlib.new") => (0, Hash, "hashlib.new", false, false),
        (Syntax::Python, "oqs.KeyEncapsulation") => {
            (0, KeyAgreement, "oqs.KeyEncapsulation", false, false)
        }
        (Syntax::Python, "oqs.Signature") => (0, Signature, "oqs.Signature", false, false),
        (Syntax::C | Syntax::Cpp, "OQS_KEM_new") => (0, KeyAgreement, "OQS_KEM_new", false, false),
        (Syntax::C | Syntax::Cpp, "OQS_SIG_new") => (0, Signature, "OQS_SIG_new", false, false),
        (Syntax::C | Syntax::Cpp, "EVP_PKEY_CTX_new_from_name") => {
            (1, PublicKey, "EVP_PKEY_CTX_new_from_name", false, false)
        }
        (Syntax::C | Syntax::Cpp, "EVP_PKEY_Q_keygen") => {
            (2, PublicKey, "EVP_PKEY_Q_keygen", false, false)
        }
        (Syntax::C | Syntax::Cpp, "EVP_CIPHER_fetch") => {
            (1, Symmetric, "EVP_CIPHER_fetch", false, false)
        }
        (Syntax::C | Syntax::Cpp, "EVP_MD_fetch" | "EVP_Q_digest") => {
            (1, Hash, "EVP_MD_fetch", false, false)
        }
        (Syntax::C | Syntax::Cpp, "EVP_KEM_fetch") => {
            (1, KeyAgreement, "EVP_KEM_fetch", false, false)
        }
        (Syntax::C | Syntax::Cpp, "EVP_SIGNATURE_fetch") => {
            (1, Signature, "EVP_SIGNATURE_fetch", false, false)
        }
        (Syntax::C | Syntax::Cpp, "EVP_MAC_fetch") => (1, Mac, "EVP_MAC_fetch", false, false),
        (Syntax::C | Syntax::Cpp, "EVP_KDF_fetch") => (1, Kdf, "EVP_KDF_fetch", false, false),
        (Syntax::Js | Syntax::Ts | Syntax::Tsx, _) => match callee {
            "createHash" => (0, Hash, "Node.js createHash", false, false),
            "createHmac" => (0, Mac, "Node.js createHmac", false, true),
            "createSign" | "createVerify" => (0, Signature, "Node.js signature API", false, false),
            "generateKeyPair" | "generateKeyPairSync" => (
                0,
                PublicKey,
                "Node.js asymmetric key generation",
                false,
                false,
            ),
            "createCipheriv" | "createDecipheriv" => {
                (0, Symmetric, "Node.js cipher API", false, false)
            }
            "subtle.generateKey" | "subtle.encrypt" | "subtle.decrypt" | "subtle.deriveBits"
            | "subtle.deriveKey" => (0, Unknown, "Web Crypto algorithm", false, false),
            "subtle.importKey" => (2, Unknown, "Web Crypto algorithm", false, false),
            "subtle.wrapKey" | "subtle.unwrapKey" => {
                (3, Unknown, "Web Crypto algorithm", false, false)
            }
            "subtle.sign" | "subtle.verify" => (0, Signature, "Web Crypto signature", false, false),
            "subtle.digest" => (0, Hash, "Web Crypto digest", false, false),
            _ => return None,
        },
        _ => return None,
    };
    let argument = nth_arg(arguments, position)?;
    let value = match argument.kind() {
        "object" if evidence.starts_with("Web Crypto") => {
            let mut cursor = argument.walk();
            let value = argument.named_children(&mut cursor).find_map(|pair| {
                let key = text(pair.child_by_field_name("key")?, source);
                (unquote(key).unwrap_or(key) == "name")
                    .then(|| pair.child_by_field_name("value"))
                    .flatten()
            });
            value.and_then(|v| unquote(text(v, source)))
        }
        "identifier" if callee == "OQS_KEM_new" => {
            text(argument, source).strip_prefix("OQS_KEM_alg_")
        }
        "identifier" if callee == "OQS_SIG_new" => {
            text(argument, source).strip_prefix("OQS_SIG_alg_")
        }
        _ => unquote(text(argument, source)),
    };
    let asset = if is_hmac_hash_arg {
        value
            .and_then(|v| literal(&format!("HMAC-{v}")))
            .unwrap_or_else(|| unresolved(Mac))
    } else if is_jca_cipher {
        value
            .and_then(jca_transformation)
            .filter(|a| purpose_matches(purpose, a.1))
            .unwrap_or_else(|| unresolved(purpose))
    } else {
        value
            .and_then(literal)
            .filter(|a| purpose_matches(purpose, a.1))
            .unwrap_or_else(|| unresolved(purpose))
    };
    Some((asset, evidence))
}
