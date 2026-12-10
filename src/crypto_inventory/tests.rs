use super::*;

#[test]
fn shell_crypto_tool_arguments_report_only_the_selected_algorithm() {
    let sh = "#!/bin/sh\n# openssl genrsa 1024\nopenssl genpkey -out \"$private_path\" -algorithm RSA\nssh-keygen -q -t ed25519 -f /private/secret\nopenssl enc -aes-256-cbc -pass \"$secret\"\nprintf 'openssl genrsa 2048'\nopenssl genpkey -algorithm \"$selector\"\n";
    let f = scan_file("container/start.sh", sh);
    assert_eq!(f.len(), 4, "{f:?}");
    for (name, line) in [
        ("RSA", 3),
        ("Ed25519", 4),
        ("AES-256", 5),
        ("Unresolved", 7),
    ] {
        assert!(
            f.iter().any(|v| v.algorithm == name && v.line == line),
            "{name}"
        );
    }
    assert!(!format!("{f:?}").contains("secret"));
}

#[test]
fn source_calls_are_not_comments_or_string_examples() {
    let samples = [
        ("api/auth.py", "logger.info('rsa.generate_private_key()')\n# rsa.generate_private_key()\nrsa.generate_private_key(\n public_exponent=65537, key_size=3072)\n", "RSA", CryptoPurpose::PublicKey, 3),
        ("api/tls.go", "package tls\nfunc exchange() {\n _ = ecdh.X25519()\n}", "X25519", CryptoPurpose::KeyAgreement, 3),
        ("service/Sign.java", "class Sign { Object sign() {\n return Signature.getInstance(\n \"SHA256withRSA\"); } }", "RSA", CryptoPurpose::Signature, 2),
        ("service/key.ts", "const key = await crypto.subtle.generateKey(\n { name: 'ECDH', namedCurve: 'P-256' }, true, []);", "ECDH", CryptoPurpose::KeyAgreement, 1),
        ("core/key.c", "void init() { OQS_KEM_new(OQS_KEM_alg_ml_kem_768); }", "ML-KEM-768", CryptoPurpose::KeyAgreement, 1),
        ("src/lib.rs", "fn key() { let _ = RsaPrivateKey::new(&mut rng, 3072); }", "RSA", CryptoPurpose::PublicKey, 1),
        ("core/Auth.cs", "class Auth { void Sign() { ECDsa.Create(); } }", "ECDSA", CryptoPurpose::Signature, 1),
    ];
    for (path, content, algorithm, purpose, line) in samples {
        let findings = scan_file(path, content);
        assert_eq!(findings.len(), 1, "{path}: {findings:?}");
        assert_eq!(
            (findings[0].algorithm, findings[0].purpose, findings[0].line),
            (algorithm, purpose, line),
            "{path}"
        );
        assert_eq!(findings[0].path, path);
        assert_eq!(findings[0].layer, CryptoLayer::Source);
    }
}

#[test]
fn hcl_key_usage_is_scoped_to_the_same_resource_even_when_order_changes() {
    let source = r#"resource "aws_kms_key" "signer" {
  customer_master_key_spec = "RSA_3072"
  key_usage = "SIGN_VERIFY"
}
resource "aws_kms_key" "decrypt" {
  key_usage = "ENCRYPT_DECRYPT"
  customer_master_key_spec = "RSA_2048"
}
resource "tls_private_key" "dynamic" {
  algorithm = var.never_echo_this_value
}
resource "custom_example" "skip" {
  algorithm = "RSA"
  description = "customer_master_key_spec = RSA_3072"
}"#;
    let f = scan_file("mod/main.tf", source);
    assert_eq!(f.len(), 3, "{f:?}");
    assert!(f
        .iter()
        .any(|v| v.algorithm == "RSA" && v.line == 2 && v.purpose == CryptoPurpose::Signature));
    assert!(f.iter().any(|v| v.algorithm == "RSA"
        && v.line == 7
        && v.purpose == CryptoPurpose::PublicKeyEncryption));
    assert!(f
        .iter()
        .any(|v| v.algorithm == "Unresolved" && v.line == 10));
    assert!(!format!("{f:?}").contains("never_echo"));
}

#[test]
fn structured_infrastructure_evidence_preserves_location() {
    let samples = [
        ("iac/cloud.tf.json", "{\"resource\":{\"tls_private_key\":{\"a\":{\n\"algorithm\":\"ECDSA\"}}}}", "ECDSA", 2),
        ("stack/cloud.yml", "Resources:\n  Signer:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_4096\n      KeyUsage: SIGN_VERIFY", "RSA", 5),
        ("k8s/cert.yaml", "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: Ed25519\n", "Ed25519", 5),
        ("iac/cdn.tf", "resource \"aws_cloudfront_distribution\" \"cdn\" {\n viewer_certificate {\n minimum_protocol_version = \"TLSv1.2_2021\"\n }\n}", "TLS 1.2", 3),
    ];
    for (path, contents, algorithm, line) in samples {
        let f = scan_file(path, contents);
        assert_eq!(f.len(), 1, "{path}: {f:?}");
        assert_eq!((f[0].algorithm, f[0].line), (algorithm, line), "{path}");
    }
}

#[test]
fn supported_paths_and_unknown_algorithms() {
    assert!(!supports_path("secret.key"));
    assert!(!supports_path("README.md"));
    assert!(supports_path("iac/keys.tf.json"));
    let f = scan_file("app.js", "crypto.createCipheriv(userInput, key, iv);\n// crypto.createCipheriv('aes-256-gcm', key, iv);");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].algorithm, "Unresolved");
    assert!(scan_file("README.md", "crypto.createHash('md5')").is_empty());
}

#[test]
fn bare_node_helpers_need_matching_imports_and_preserve_aliases() {
    let source = r#"import { createHash as makeDigest } from "node:crypto";
import { createCipheriv } from "local-package";
function createHash() { return 7 }
makeDigest("sha384");
createHash("md5");
createCipheriv("aes-256-gcm", key, iv);
"#;
    let findings = scan_file("app.js", source);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].algorithm, "SHA-384");
}

#[test]
fn omit_algorithm_claims_when_an_api_cannot_use_the_selector() {
    let f = scan_file("bad.js", "crypto.createHash('rsa')");
    assert_eq!(f[0].algorithm, "Unresolved");
    assert_eq!(f[0].purpose, CryptoPurpose::Hash);
}

#[test]
fn absent_provider_key_spec_is_discoverable_with_no_assumed_algorithm() {
    for (path, contents) in [
        ("iac/kms.tf", "resource \"aws_kms_key\" \"test\" { description = \"not an algorithm\" }"),
        ("iac/kms.tf.json", "{\"resource\":{\"aws_kms_key\":{\"test\":{}}}}"),
        ("stack/kms.yml", "Resources:\n  Key:\n    Type: AWS::KMS::Key\n    Properties:\n      Description: kms\n"),
    ] {
        let f = scan_file(path, contents);
        assert_eq!(f.len(), 1, "{path}: {f:?}");
        assert_eq!(f[0].algorithm, "Unresolved");
    }
}

#[test]
fn malformed_syntax_is_reported_and_cross_resource_metadata_does_not_leak() {
    let (_, partial) = scan_file_checked("a.tf", "resource \"");
    assert!(partial);
    let cloud = "Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties: {KeySpec: RSA_3072}\n  Other:\n    Type: Other\n    Properties: {KeySpec: ECDSA}\n";
    let f = scan_file("infra.yml", cloud);
    assert_eq!(f.len(), 1, "{f:?}");
    assert_eq!(f[0].purpose, CryptoPurpose::PublicKey);
}

#[test]
fn distinguish_final_and_prestandard_kems_and_observed_rsa_transport() {
    let f = scan_file(
        "lib.py",
        "oqs.KeyEncapsulation('Kyber768')\noqs.KeyEncapsulation('ML-KEM-768')",
    );
    assert_eq!(
        f.iter().map(|f| f.algorithm).collect::<Vec<_>>(),
        vec!["Kyber", "ML-KEM-768"]
    );
    let g = scan_file(
        "x.go",
        "package main\nfunc a() { rsa.EncryptOAEP(h, src, pub, data, nil) }",
    );
    assert_eq!(g[0].purpose, CryptoPurpose::PublicKeyEncryption);
}

#[test]
fn literal_settings_and_google_kms_selectors_are_scoped_and_typed() {
    let hcl = r#"resource "tls_private_key" "var" { algorithm = RSA }
resource "google_kms_crypto_key" "signer" {
  version_template { algorithm = "PQ_SIGN_ML_DSA_65" }
}
resource "google_kms_crypto_key" "classical" {
  version_template { algorithm = "RSA_DECRYPT_OAEP_3072_SHA256" }
}
resource "aws_kms_key" "bad" { customer_master_key_spec = "MD5" }"#;
    let f = scan_file("mod/main.tf", hcl);
    assert_eq!(f.len(), 4, "{f:?}");
    assert!(f.iter().any(|v| v.algorithm == "Unresolved" && v.line == 1));
    assert!(f.iter().any(|v| v.algorithm == "ML-DSA-65"
        && v.line == 3
        && v.purpose == CryptoPurpose::Signature));
    assert!(f.iter().any(|v| v.algorithm == "RSA"
        && v.line == 6
        && v.purpose == CryptoPurpose::PublicKeyEncryption));
    assert!(f.iter().any(|v| v.algorithm == "Unresolved" && v.line == 8));
}

#[test]
fn handles_wide_infrastructure_mappings_and_preserves_occurrence_counts() {
    let mut template = String::from("{\"resource\":{\"aws_kms_key\":{\n");
    for i in 0..2048 {
        if i != 0 {
            template.push(',');
        }
        template.push_str(&format!("\"r{i}\":{{\"customer_master_key_spec\":\"RSA_3072\", \"key_usage\":\"SIGN_VERIFY\"}}\n"));
    }
    template.push_str("}}}");
    let (observations, partial) = scan_file_checked("wide.tf.json", &template);
    assert!(!partial);
    assert_eq!(observations.len(), 2048);
    assert!(observations
        .iter()
        .all(|v| v.algorithm == "RSA" && v.purpose == CryptoPurpose::Signature));
}

#[test]
fn minified_documents_preserve_distinct_resource_occurrences() {
    let source = r#"{"resource":{"tls_private_key":{"first":{"algorithm":"RSA"},"second":{"algorithm":"RSA"}}}}"#;
    let f = scan_file("keys.tf.json", source);
    assert_eq!(f.len(), 2);
    assert!(f.iter().all(|f| f.line == 1 && f.algorithm == "RSA"));
    assert_eq!(f[0].offset, source.find("\"algorithm\""));
    assert_eq!(f[1].offset, source.rfind("\"algorithm\""));
}

#[test]
fn ring_hmac_key_selectors_use_the_algorithm_argument_only() {
    let source = r#"use ring::hmac;
fn make_keys() {
    hmac::Key::new(hmac::HMAC_SHA256, b"never-export-this");
    ring::hmac::Key::generate(ring::hmac::HMAC_SHA384, &rng);
    ring::hmac::Key::new(ring::hmac::HMAC_SHA512, &key);
    hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    hmac::Key::new(runtime_choice, b"HMAC_SHA512");
    unrelated::Key::new(hmac::HMAC_SHA256, &key);
}"#;
    let findings = scan_file("src/service.rs", source);
    assert_eq!(findings.len(), 5, "{findings:?}");
    for (line, algorithm) in [
        (3, "HMAC-SHA-256"),
        (4, "HMAC-SHA-384"),
        (5, "HMAC-SHA-512"),
        (6, "HMAC-SHA-1"),
        (7, "Unresolved"),
    ] {
        assert!(
            findings.iter().any(|v| v.line == line
                && v.algorithm == algorithm
                && v.purpose == CryptoPurpose::Mac),
            "{line}"
        );
    }
    assert!(!format!("{findings:?}").contains("never-export"));
    assert!(scan_file(
        "src/other.rs",
        "use other::hmac; fn make() { hmac::Key::new(hmac::HMAC_SHA256, b\"data\"); }"
    )
    .is_empty());
}

#[test]
fn polyglot_source_languages_detect_classical_and_pqc_apis() {
    let cases = [
        (
            "app/Auth.kt",
            "fun sign() { val s = Signature.getInstance(\"SHA256withECDSA\"); val c = Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\") }",
            vec![("ECDSA", CryptoPurpose::Signature), ("RSA", CryptoPurpose::PublicKeyEncryption)],
        ),
        (
            "app/Crypto.scala",
            "object Crypto { val d = MessageDigest.getInstance(\"SHA-384\"); val ssl = SSLContext.getInstance(\"TLSv1.3\") }",
            vec![("SHA-384", CryptoPurpose::Hash), ("TLS 1.3", CryptoPurpose::Protocol)],
        ),
        (
            "web/auth.php",
            "<?php $h = hash('sha256', $x); $k = sodium_crypto_box_keypair(); $e = openssl_encrypt($d, 'aes-256-gcm', $k); ?>",
            vec![("AES-256", CryptoPurpose::Symmetric), ("SHA-256", CryptoPurpose::Hash), ("X25519", CryptoPurpose::KeyAgreement)],
        ),
        (
            "lib/crypto.rb",
            "k = OpenSSL::PKey::RSA.generate(3072)\nc = OpenSSL::Cipher.new('aes-256-gcm')\nd = Digest::SHA256.hexdigest(x)\n",
            vec![("AES-256", CryptoPurpose::Symmetric), ("RSA", CryptoPurpose::PublicKey), ("SHA-256", CryptoPurpose::Hash)],
        ),
        (
            "ios/Keys.swift",
            "let k = Curve25519.KeyAgreement.PrivateKey()\nlet pq = MLKEM768.PrivateKey()\nlet h = Insecure.SHA1.hash(data: d)\n",
            vec![("ML-KEM-768", CryptoPurpose::KeyAgreement), ("SHA-1", CryptoPurpose::Hash), ("X25519", CryptoPurpose::KeyAgreement)],
        ),
        (
            "lib/crypto.ex",
            "defmodule C do\n  def k, do: :crypto.generate_key(:ecdh, :x25519)\n  def s(m, k), do: :crypto.sign(:eddsa, :none, m, [k, :ed25519])\n  def h(m), do: :crypto.hash(:sha256, m)\nend\n",
            vec![("ECDH", CryptoPurpose::KeyAgreement), ("Ed25519", CryptoPurpose::Signature), ("SHA-256", CryptoPurpose::Hash)],
        ),
        (
            "lib/crypto.dart",
            "void main() {\n  final k = X25519();\n  final c = AesGcm.with256bits();\n  final s = Ed25519();\n}\n",
            vec![("AES-256", CryptoPurpose::Symmetric), ("Ed25519", CryptoPurpose::Signature), ("X25519", CryptoPurpose::KeyAgreement)],
        ),
        (
            "src/crypto.zig",
            "const std = @import(\"std\");\npub fn f() void {\n  const kp = std.crypto.kem.ml_kem.MLKem768.KeyPair.create(undefined);\n  const d = std.crypto.sign.Ed25519;\n}\n",
            vec![("Ed25519", CryptoPurpose::Signature), ("ML-KEM-768", CryptoPurpose::KeyAgreement)],
        ),
    ];
    for (path, src, expected) in cases {
        let found = scan_file(path, src);
        for (alg, purpose) in expected {
            assert!(
                found
                    .iter()
                    .any(|f| f.algorithm == alg && f.purpose == purpose),
                "{path}: expected ({alg}, {purpose:?}), got {found:?}"
            );
        }
    }
}

#[test]
fn deepened_apis_across_existing_languages() {
    // Java JCA RSA transformation + SSLContext + SecretKeySpec
    let java = scan_file(
        "App.java",
        "class A { void f() { Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\"); SSLContext.getInstance(\"TLSv1.2\"); new SecretKeySpec(k, \"AES\"); } }",
    );
    assert!(java
        .iter()
        .any(|f| f.algorithm == "RSA" && f.purpose == CryptoPurpose::PublicKeyEncryption));
    assert!(java
        .iter()
        .any(|f| f.algorithm == "TLS 1.2" && f.purpose == CryptoPurpose::Protocol));
    assert!(java
        .iter()
        .any(|f| f.algorithm == "AES" && f.purpose == CryptoPurpose::Symmetric));

    // C OpenSSL 3 TLS groups list + min proto + libsodium
    let c = scan_file(
        "tls.c",
        "void f(SSL_CTX *ctx) { SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION); SSL_CTX_set1_groups_list(ctx, \"X25519MLKEM768:X25519\"); crypto_sign_keypair(pk, sk); }",
    );
    assert!(c.iter().any(|f| f.algorithm == "TLS 1.3"));
    assert!(c
        .iter()
        .any(|f| f.algorithm == "X25519MLKEM768" && f.purpose == CryptoPurpose::KeyAgreement));
    assert!(c
        .iter()
        .any(|f| f.algorithm == "X25519" && f.purpose == CryptoPurpose::KeyAgreement));
    assert!(c
        .iter()
        .any(|f| f.algorithm == "Ed25519" && f.purpose == CryptoPurpose::Signature));

    // Go TLS hybrid PQ group + version
    let go = scan_file(
        "server.go",
        "package s\nfunc cfg() { _ = tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n",
    );
    assert!(go.iter().any(|f| f.algorithm == "TLS 1.3"));
    assert!(go.iter().any(|f| f.algorithm == "X25519MLKEM768"));

    // C# .NET constructors + PQC + SslProtocols
    let cs = scan_file(
        "Auth.cs",
        "class A { void F() { var r = new RSACryptoServiceProvider(); var m = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); var p = SslProtocols.Tls13; } }",
    );
    assert!(cs.iter().any(|f| f.algorithm == "RSA"));
    assert!(cs.iter().any(|f| f.algorithm == "ML-KEM"));
    assert!(cs.iter().any(|f| f.algorithm == "TLS 1.3"));

    // JS @noble/post-quantum + jsonwebtoken + Node createHmac
    let js = scan_file(
        "pqc.ts",
        "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\nimport jwt from 'jsonwebtoken';\nimport { createHmac } from 'node:crypto';\nml_kem768.keygen();\njwt.sign(p, k, { algorithm: 'ES256' });\ncreateHmac('sha256', k);\n",
    );
    assert!(js.iter().any(|f| f.algorithm == "ML-KEM-768"));
    assert!(js
        .iter()
        .any(|f| f.algorithm == "ECDSA" && f.purpose == CryptoPurpose::Signature));
    assert!(js
        .iter()
        .any(|f| f.algorithm == "HMAC-SHA-256" && f.purpose == CryptoPurpose::Mac));

    // Rust ring::agreement + rustls + aws-lc-rs
    let rs = scan_file(
        "tls.rs",
        "fn f() { let _ = (&ring::agreement::X25519, &rustls::version::TLS13, &aws_lc_rs::kem::ML_KEM_1024); }",
    );
    assert!(rs.iter().any(|f| f.algorithm == "X25519"));
    assert!(rs.iter().any(|f| f.algorithm == "TLS 1.3"));
    assert!(rs.iter().any(|f| f.algorithm == "ML-KEM-1024"));
}

#[test]
fn expanded_iac_and_server_configs_detect_full_stack_crypto_without_leaking_secrets() {
    // Terraform: AWS ALB PQ policy, ACM cert, Azure Key Vault with key_opts role inference, Vault transit
    let tf = r#"
resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
}
resource "aws_acm_certificate" "cert" {
  key_algorithm = "EC_secp384r1" # gitleaks:allow public AWS ACM curve identifier
}
resource "azurerm_key_vault_key" "wrap" {
  key_type = "RSA"
  key_opts = ["wrapKey", "unwrapKey"]
}
resource "vault_transit_secret_backend_key" "sign" {
  type = "ed25519"
}
"#;
    let tf_found = scan_file("infra/main.tf", tf);
    assert!(tf_found.iter().any(|f| f.algorithm == "TLS 1.2"));
    assert!(tf_found.iter().any(|f| f.algorithm == "X25519MLKEM768"));
    assert!(tf_found.iter().any(|f| f.algorithm == "EC"));
    assert!(tf_found
        .iter()
        .any(|f| f.algorithm == "RSA" && f.purpose == CryptoPurpose::PublicKeyEncryption));
    assert!(tf_found
        .iter()
        .any(|f| f.algorithm == "Ed25519" && f.purpose == CryptoPurpose::Signature));

    // Traefik TLSOption YAML
    let traefik = "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  minVersion: VersionTLS13\n  curvePreferences:\n    - X25519MLKEM768\n    - CurveP256\n";
    let tr_found = scan_file("k8s/tls.yaml", traefik);
    assert!(tr_found.iter().any(|f| f.algorithm == "TLS 1.3"));
    assert!(tr_found.iter().any(|f| f.algorithm == "X25519MLKEM768"));
    assert!(tr_found.iter().any(|f| f.algorithm == "ECDH"));

    // Nginx, OpenSSH, OpenSSL.cnf, HAProxy, Dockerfile, Bicep, SSH .pub
    let nginx = scan_file(
        "deploy/nginx.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
    );
    assert!(nginx.iter().any(|f| f.algorithm == "TLS 1.2"));
    assert!(nginx.iter().any(|f| f.algorithm == "TLS 1.3"));
    assert!(nginx.iter().any(|f| f.algorithm == "X25519MLKEM768"));
    assert!(nginx.iter().any(|f| f.algorithm == "X25519"));

    let sshd = scan_file(
        "etc/sshd_config",
        "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha256\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\nCiphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com\n",
    );
    assert!(sshd.iter().any(|f| f.algorithm == "mlkem768x25519-sha256"));
    assert!(sshd.iter().any(|f| f.algorithm == "DH"));
    assert!(sshd.iter().any(|f| f.algorithm == "Ed25519"));
    assert!(sshd.iter().any(|f| f.algorithm == "RSA"));
    assert!(sshd.iter().any(|f| f.algorithm == "ChaCha20-Poly1305"));
    assert!(sshd.iter().any(|f| f.algorithm == "AES-256"));

    let docker = scan_file(
        "Dockerfile",
        "FROM alpine\nRUN openssl req -x509 -newkey rsa:4096 -keyout /secret/private.key \\\n  && ssh-keygen -t ed25519 -f /secret/id\n",
    );
    assert!(docker.iter().any(|f| f.algorithm == "RSA"));
    assert!(docker.iter().any(|f| f.algorithm == "Ed25519"));
    assert!(!format!("{docker:?}").contains("secret"));

    let bicep = scan_file(
        "infra/storage.bicep",
        "resource kvKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {\n  properties: {\n    kty: 'RSA'\n    minimumTlsVersion: 'TLS1_2'\n  }\n}\n",
    );
    assert!(bicep.iter().any(|f| f.algorithm == "RSA"));
    assert!(bicep.iter().any(|f| f.algorithm == "TLS 1.2"));

    let pubkey = scan_file(
        "keys/deploy.pub",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFuKD43Z1L1D58kg+3plwbQpjHfJzrW/x5VyRMi+9Dot private-user@example.invalid\n",
    );
    assert_eq!(pubkey.len(), 1);
    assert_eq!(pubkey[0].algorithm, "Ed25519");
    let serialized = serde_json::to_string(&pubkey).unwrap();
    assert!(!serialized.contains("FuKD43Z1L1D58kg"));
    assert!(!serialized.contains("private-user"));
}

#[test]
fn disabled_groups_and_trailing_comments_cannot_establish_pqc_or_legacy_use() {
    let cases = [
        ("etc/sshd_config", "KexAlgorithms -diffie-hellman-group14-sha256,mlkem768x25519-sha256\n", vec![]),
        ("proxy/nginx.conf", "ssl_protocols TLSv1.3; # TLSv1.0\nssl_ecdh_curve X25519; # X25519MLKEM768", vec!["TLS 1.3", "X25519"]),
        ("proxy/haproxy.cfg", "bind 127.0.0.1:443 ssl ssl-min-ver TLSv1.2 # curves X25519MLKEM768\nhttp-request set-header X-Example \"curves X25519\"\n", vec!["TLS 1.2"]),
    ];
    for (p, s, expected) in cases {
        assert_eq!(
            scan_file(p, s)
                .iter()
                .map(|v| v.algorithm)
                .collect::<Vec<_>>(),
            expected,
            "{p}"
        );
    }
}

#[test]
fn infrastructure_policy_names_and_roles_require_literal_evidence() {
    let hcl = r#"resource "aws_lb_listener" "fake" {
    ssl_policy = "ELBSecurityPolicy-TLS13-1-2-FAKE-PQ-example"
}
resource "azurerm_key_vault_key" "signer" {
    key_type = "RSA"
    key_opts = ["sign", /* "decrypt" */ "verify"]
}
resource "azurerm_key_vault_key" "dynamic" {
    key_type = "RSA"
    key_opts = var.flag ? ["sign"] : []
}"#;
    let f = scan_file("infra/main.tf", hcl);
    assert!(f.iter().any(|v| v.line == 2 && v.algorithm == "Unresolved"));
    assert!(f
        .iter()
        .any(|v| v.line == 5 && v.purpose == CryptoPurpose::Signature));
    assert!(f
        .iter()
        .any(|v| v.line == 9 && v.purpose == CryptoPurpose::PublicKey));
    assert!(!f.iter().any(|v| v.algorithm == "X25519MLKEM768"));
}

#[test]
fn public_key_selectors_and_hashes_follow_the_proven_argument() {
    let cases = [
        (
            "app.kt",
            "fun a() { Signature.getInstance(dynamic, \"SHA256withRSA\") }",
            "Unresolved",
        ),
        (
            "app.scala",
            "class A { val s = Signature.getInstance(dynamic, \"SHA256withRSA\") }",
            "Unresolved",
        ),
        (
            "app.rb",
            "OpenSSL::HMAC.hexdigest(dynamic, 'sha256', data)",
            "Unresolved",
        ),
        (
            "app.php",
            "<?php openssl_sign($data, $sig, $ECKey); ?>",
            "Unresolved",
        ),
        (
            "app.js",
            "crypto.diffieHellman({publicKey: pub, privateKey: priv})",
            "Unresolved",
        ),
        (
            "app.js",
            "crypto.subtle.importKey('raw', bytes, {name:'AES-GCM'}, false, [])",
            "AES",
        ),
        (
            "app.ex",
            "defmodule A do\n def h(x), do: :crypto.hash(sha256, x)\nend",
            "Unresolved",
        ),
    ];
    for (path, s, expected) in cases {
        assert_eq!(
            scan_file(path, s)
                .iter()
                .map(|v| v.algorithm)
                .collect::<Vec<_>>(),
            vec![expected],
            "{path}"
        );
    }
}

#[test]
fn jwt_allowlists_include_all_explicit_algorithms_and_dynamic_sites() {
    let js = "import jwt from 'jsonwebtoken'; jwt.verify(payload,key,{algorithms:['EdDSA','RS256',policy]});";
    let py = "jwt.decode(payload, key, algorithms=['EdDSA','RS256',policy])";
    for (path, s) in [("jwt.js", js), ("jwt.py", py)] {
        assert_eq!(
            scan_file(path, s)
                .iter()
                .map(|v| v.algorithm)
                .collect::<Vec<_>>(),
            vec!["EdDSA", "RSA", "Unresolved"]
        );
    }
}

#[test]
fn docker_continuations_and_artifact_heredocs_are_not_standalone_commands() {
    let src = "FROM alpine\nCOPY <<EOF /template\nRUN openssl genrsa 1024\nEOF\nRUN openssl genpkey \\\n    -algorithm RSA\n";
    let f = scan_file("Dockerfile", src);
    assert_eq!(
        f.iter().map(|v| (v.algorithm, v.line)).collect::<Vec<_>>(),
        vec![("RSA", 5)]
    );
    assert!(scan_file_checked("Dockerfile", "FROM foo\nRUN openssl genpkey \\").1);
}

#[test]
fn bicep_skips_commented_examples_and_ends_resource_scopes() {
    let src = "/*\nresource mock 'Microsoft.KeyVault/vaults/keys@2023' = {\n  kty: 'RSA'\n}\n*/\nvar example = '''\n minimumTlsVersion: 'TLS1_0'\n'''\nresource real 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {\n properties: {\n kty: 'RSA'\n }\n}\nvar unrelated = {\n kty: 'EC'\n}\n";
    let f = scan_file("infra/main.bicep", src);
    assert_eq!(
        f.iter().map(|v| (v.algorithm, v.line)).collect::<Vec<_>>(),
        vec![("RSA", 11)]
    );
}

#[test]
fn repository_ssh_config_and_ssh_specific_hybrid_name() {
    let f = scan_file(
        "home/.ssh/config",
        "Host build\n  KexAlgorithms +mlkem768x25519-sha256\n",
    );
    assert_eq!(
        f.iter().map(|v| v.algorithm).collect::<Vec<_>>(),
        vec!["mlkem768x25519-sha256"]
    );
    assert!(!supports_path("other/config"));
}

#[test]
fn preserve_slh_parameter_hash_and_scope_tls_groups() {
    let s = "oqs.Signature('SLH-DSA-SHA2-128s')\noqs.Signature('SLH-DSA-SHAKE-128s')";
    let f = scan_file("pqc.py", s);
    assert_eq!(
        f.iter().map(|v| v.algorithm).collect::<Vec<_>>(),
        vec!["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"]
    );
    let f = scan_file(
        "cfg.c",
        "void f(){ SSL_CTX_set1_groups_list(ctx, \"MD5:RSA:X25519\"); }",
    );
    assert!(!f.iter().any(|v| ["MD5", "RSA"].contains(&v.algorithm)));
}

#[test]
fn ciphers_and_token_signatures_respect_the_api_family() {
    let f = scan_file(
        "A.java",
        "class A { void x(){ Cipher.getInstance(\"MD5\"); Cipher.getInstance(\"RSA\"); } }",
    );
    assert!(f.iter().any(|v| v.algorithm == "Unresolved"));
    assert!(f
        .iter()
        .any(|v| v.algorithm == "RSA" && v.purpose == CryptoPurpose::PublicKeyEncryption));
    let f = scan_file("a.py", "jwt.encode(payload, key, algorithm='RSA-OAEP')");
    assert_eq!(f[0].algorithm, "Unresolved");
}

#[test]
fn noble_pqc_derives_from_an_imported_cryptographic_operation() {
    let f = scan_file("noble.js", "import {ml_kem768} from '@noble/post-quantum/ml-kem.js';\nml_kem768.toString();\ncrypto.ml_kem768();\nml_kem768.keygen();");
    assert_eq!(
        f.iter().map(|v| (v.algorithm, v.line)).collect::<Vec<_>>(),
        vec![("ML-KEM-768", 4)]
    );
}

#[test]
fn exec_form_docker_run_is_a_command_vector_and_not_new_shell_source() {
    let src = r#"FROM alpine
RUN ["openssl", "genpkey", "-algorithm", "RSA"]
RUN ["printf", "openssl genrsa 1024"]
"#;
    let (f, partial) = scan_file_checked("Dockerfile", src);
    assert_eq!(
        f.iter().map(|v| (v.algorithm, v.line)).collect::<Vec<_>>(),
        vec![("RSA", 2)]
    );
    assert!(!partial);
}

#[test]
fn google_kms_slh_key_versions_retain_their_parameter_set_and_signature_mode() {
    let path = "infra/signers.tf";
    let source = r#"resource "google_kms_crypto_key" "pure" {
  version_template { algorithm = "PQ_SIGN_SLH_DSA_SHA2_128S" }
}
resource "google_kms_crypto_key" "prehash" {
  version_template { algorithm = "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256" }
}
resource "google_kms_crypto_key" "unknown" {
  version_template { algorithm = "PQ_SIGN_SLH_DSA_SHAKE_128S" }
}
resource "google_kms_crypto_key" "not_wire_alias" {
  version_template { algorithm = "SLH_DSA_SHA2_128S" }
}"#;
    let (mut findings, partial) = scan_file_checked(path, source);
    assert!(!partial);
    findings.sort_by_key(|f| f.line);
    assert!(findings
        .iter()
        .all(|f| f.path == path && f.evidence == "Google Cloud KMS key algorithm"));
    assert_eq!(
        findings
            .iter()
            .map(|f| (f.line, f.algorithm, f.purpose))
            .collect::<Vec<_>>(),
        [
            (2, "SLH-DSA-SHA2-128s", CryptoPurpose::Signature),
            (
                5,
                "HashSLH-DSA-SHA2-128s-with-SHA256",
                CryptoPurpose::Signature
            ),
            (8, "Unresolved", CryptoPurpose::Unknown),
            (11, "Unresolved", CryptoPurpose::Unknown),
        ]
    );
}
