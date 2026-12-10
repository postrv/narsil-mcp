//! CycloneDX 1.6 cryptographic inventories and post-quantum migration planning.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{json, Value};

use crate::crypto_inventory::certificates::{
    OPENSSH_PUBLIC_KEY_LABEL, SLH_VARIANTS, X509_ISSUER_SIGNATURE, X509_SUBJECT_ALGORITHM_LABEL,
};
use crate::crypto_inventory::{CryptoFinding, CryptoInventory, CryptoLayer, CryptoPurpose};

const SCOPE: &str = "Static source, configuration, public certificate and dependency evidence. Confirm active deployments, negotiated algorithms, key uses, vendor defaults and data retention with system owners.";

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Asset<'a> {
    Algorithm(&'a str),
    Protocol(&'a str),
    Certificate(&'a str, usize),
    UnresolvedFile(&'a str),
}

impl<'a> Asset<'a> {
    fn from_finding(finding: &'a CryptoFinding) -> Self {
        if finding.algorithm == "Unresolved" {
            Self::UnresolvedFile(&finding.path)
        } else if finding.purpose == CryptoPurpose::Certificate {
            Self::Certificate(&finding.path, finding.line)
        } else if finding.purpose == CryptoPurpose::Protocol {
            Self::Protocol(finding.algorithm)
        } else {
            Self::Algorithm(finding.algorithm)
        }
    }

    fn reference(self) -> String {
        match self {
            Self::Certificate(path, line) => format!("crypto:certificate:{line}:{path}"),
            Self::Algorithm(name) => format!("crypto:algorithm:{name}"),
            Self::Protocol(name) => format!("crypto:protocol:{name}"),
            Self::UnresolvedFile(path) => format!("crypto:unresolved-file:{path}"),
        }
    }

    fn component(self, sites: BTreeSet<Evidence<'_>>) -> Value {
        let mut component = match self {
            Self::Algorithm(name) => {
                let prim = primitive(name);
                let mut algorithm = json!({"primitive": prim});
                if let Some(param_set) = parameter_set_identifier(name) {
                    algorithm["parameterSetIdentifier"] = json!(param_set);
                }
                let functions = crypto_functions(prim);
                if !functions.is_empty() {
                    algorithm["cryptoFunctions"] = json!(functions);
                }
                if let Some(level) = nist_quantum_security_level(name) {
                    algorithm["nistQuantumSecurityLevel"] = json!(level);
                }
                let mut crypto_props = json!({
                    "assetType": "algorithm",
                    "algorithmProperties": algorithm
                });
                if let Some(oid) = algorithm_oid(name) {
                    crypto_props["oid"] = json!(oid);
                }
                json!({
                    "type": "cryptographic-asset",
                    "name": name,
                    "cryptoProperties": crypto_props,
                })
            }
            Self::Protocol(name) => {
                let properties = if let Some(version) = name.strip_prefix("TLS ") {
                    json!({"type": "tls", "version": version})
                } else if let Some(version) = name.strip_prefix("SSL ") {
                    json!({"type": "other", "version": format!("SSL {version}")})
                } else {
                    json!({"type": "unknown"})
                };
                json!({
                    "type": "cryptographic-asset",
                    "name": name,
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": properties},
                })
            }
            Self::Certificate(path, line) => json!({
                "type": "cryptographic-asset",
                "name": format!("X.509 certificate in {path} at line {line}"),
                "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"certificateFormat": "PEM"}}
            }),
            Self::UnresolvedFile(path) => json!({
                "type": "file",
                "name": path,
                "description": "A cryptographic setting in this file requires resolution."
            }),
        };
        component["bom-ref"] = json!(self.reference());
        component["evidence"] = json!({
            "occurrences": sites.iter().map(Evidence::occurrence).collect::<Vec<_>>()
        });
        component
    }
}

fn parameter_set_identifier(name: &str) -> Option<&str> {
    if let Some(variant) = SLH_VARIANTS.iter().find(|v| v.name == name) {
        return Some(variant.parameter_set);
    }
    Some(match name {
        "AES-128" => "128",
        "AES-192" => "192",
        "AES-256" => "256",
        "ML-KEM-512" => "512",
        "ML-KEM-768" => "768",
        "ML-KEM-1024" => "1024",
        "ML-DSA-44" => "44",
        "ML-DSA-65" => "65",
        "ML-DSA-87" => "87",
        "SHA-256" | "SHA3-256" | "HMAC-SHA-256" => "256",
        "SHA-384" | "SHA3-384" | "HMAC-SHA-384" => "384",
        "SHA-512" | "SHA3-512" | "HMAC-SHA-512" => "512",
        "HMAC-SHA-224" => "224",
        _ => return None,
    })
}

fn algorithm_oid(name: &str) -> Option<&'static str> {
    Some(match name {
        "X25519" => "1.3.101.110",
        "X448" => "1.3.101.111",
        "Ed25519" => "1.3.101.112",
        "Ed448" => "1.3.101.113",
        "ML-KEM-512" => "2.16.840.1.101.3.4.4.1",
        "ML-KEM-768" => "2.16.840.1.101.3.4.4.2",
        "ML-KEM-1024" => "2.16.840.1.101.3.4.4.3",
        "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
        "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87" => "2.16.840.1.101.3.4.3.19",
        "HSS/LMS" => "1.2.840.113549.1.9.16.3.17",
        "MD5" => "1.2.840.113549.2.5",
        "SHA-1" => "1.3.14.3.2.26",
        "SHA-256" => "2.16.840.1.101.3.4.2.1",
        "SHA-384" => "2.16.840.1.101.3.4.2.2",
        "SHA-512" => "2.16.840.1.101.3.4.2.3",
        "SHA3-256" => "2.16.840.1.101.3.4.2.8",
        "SHA3-384" => "2.16.840.1.101.3.4.2.9",
        "SHA3-512" => "2.16.840.1.101.3.4.2.10",
        "HMAC-SHA-224" => "1.2.840.113549.2.8",
        "HMAC-SHA-256" => "1.2.840.113549.2.9",
        "HMAC-SHA-384" => "1.2.840.113549.2.10",
        "HMAC-SHA-512" => "1.2.840.113549.2.11",
        "PBKDF2" => "1.2.840.113549.1.5.12",
        _ => return SLH_VARIANTS.iter().find(|v| v.name == name).map(|v| v.oid),
    })
}

fn nist_quantum_security_level(name: &str) -> Option<u8> {
    // These are algorithm categories, never assertions about a deployment.
    // ML-DSA-44's category depends on its random-bit generator (NIST IR 8547).
    // A hybrid construction does not inherit its KEM's NIST category.
    Some(match name {
        "RSA" | "EC" | "ECDSA" | "ECDH" | "DH" | "DSA" | "X25519" | "X448" | "EdDSA"
        | "Ed25519" | "Ed448" => 0,
        "ML-KEM-512" => 1,
        "ML-KEM-768" | "ML-DSA-65" => 3,
        "ML-KEM-1024" | "ML-DSA-87" => 5,
        _ => {
            return SLH_VARIANTS
                .iter()
                .find(|v| v.name == name)
                .map(|v| v.category)
        }
    })
}

// Report functions inherent in the recognized primitive. Directional operations
// and key generation cannot be inferred from a public key or a policy setting.
fn crypto_functions(primitive: &str) -> &'static [&'static str] {
    match primitive {
        "hash" => &["digest"],
        "mac" => &["tag"],
        "kdf" => &["keyderive"],
        "kem" => &["encapsulate", "decapsulate"],
        "signature" => &["sign", "verify"],
        _ => &[],
    }
}

fn primitive(algorithm: &str) -> &'static str {
    if SLH_VARIANTS.iter().any(|v| v.name == algorithm) {
        return "signature";
    }
    match algorithm {
        "RSA" | "EC" => "unknown", // A key family alone does not establish its use.
        "ECDH" | "X25519" | "X448" | "DH" => "key-agree",
        "ML-KEM" | "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" | "Kyber" => "kem",
        "X25519MLKEM768"
        | "SecP256r1MLKEM768"
        | "SecP384r1MLKEM1024"
        | "mlkem768x25519-sha256"
        | "sntrup761x25519" => "combiner",
        "ECDSA" | "DSA" | "EdDSA" | "Ed25519" | "Ed448" | "Dilithium" | "Falcon" | "SPHINCS+"
        | "ML-DSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | "SLH-DSA" | "SLH-DSA-128s"
        | "SLH-DSA-128f" | "SLH-DSA-192s" | "SLH-DSA-192f" | "SLH-DSA-256s" | "SLH-DSA-256f"
        | "LMS" | "HSS/LMS" | "XMSS" => "signature",
        "AES" | "AES-128" | "AES-192" | "AES-256" | "DES" | "3DES" | "RC2" | "Blowfish" => {
            "block-cipher"
        }
        "ChaCha20-Poly1305" => "ae",
        "ChaCha20" | "RC4" => "stream-cipher",
        "HMAC" | "HMAC-SHA-1" | "HMAC-SHA-224" | "HMAC-SHA-256" | "HMAC-SHA-384"
        | "HMAC-SHA-512" => "mac",
        "PBKDF2" | "HKDF" | "scrypt" | "Argon2" | "bcrypt" => "kdf",
        "MD5" | "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" | "SHA3-256" | "SHA3-384"
        | "SHA3-512" | "BLAKE2b" | "BLAKE2s" | "BLAKE3" => "hash",
        _ => "unknown",
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Evidence<'a> {
    path: &'a str,
    line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<usize>,
    layer: &'static str,
    purpose: &'static str,
    rule: &'static str,
}

impl Evidence<'_> {
    fn occurrence(&self) -> Value {
        let mut site = json!({
            "location": self.path, "line": self.line,
            "additionalContext": format!("{} / {} / {}", self.layer, self.purpose, self.rule),
        });
        if let Some(offset) = self.offset {
            site["offset"] = json!(offset);
        }
        site
    }
}

impl<'a> From<&'a CryptoFinding> for Evidence<'a> {
    fn from(f: &'a CryptoFinding) -> Self {
        let purpose = match f.purpose {
            CryptoPurpose::KeyAgreement => "key-establishment",
            CryptoPurpose::PublicKeyEncryption => "public-key-encryption",
            CryptoPurpose::Certificate => "certificate",
            CryptoPurpose::Signature => "signature",
            CryptoPurpose::PublicKey => "public-key",
            CryptoPurpose::Mac => "mac",
            CryptoPurpose::Kdf => "kdf",
            CryptoPurpose::Symmetric => "symmetric",
            CryptoPurpose::Hash => "hash",
            CryptoPurpose::Protocol => "protocol",
            CryptoPurpose::Unknown => "unknown",
        };
        let layer = match f.layer {
            CryptoLayer::Infrastructure => "infrastructure",
            CryptoLayer::Configuration => "configuration",
            CryptoLayer::Source => "source",
        };
        Self {
            path: &f.path,
            line: f.line,
            offset: f.offset,
            layer,
            purpose,
            rule: f.evidence,
        }
    }
}

#[derive(Default)]
struct CertificateAlgorithms {
    key: Option<&'static str>,
    signature: Option<&'static str>,
}

fn public_key_component(
    reference: &str,
    label: &str,
    path: &str,
    line: usize,
    algorithm: Option<&str>,
) -> Value {
    let mut props = json!({"type": "public-key"});
    if let Some(name) = algorithm {
        props["algorithmRef"] = json!(Asset::Algorithm(name).reference());
    }
    json!({
        "type":"cryptographic-asset", "bom-ref": reference,
        "name": format!("{label} in {path} at line {line}"),
        "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props},
        "evidence": {"occurrences":[{"location":path, "line":line}]}
    })
}

impl CertificateAlgorithms {
    // A certificate references a public key, and that key in turn references
    // its algorithm. Only the references and their locations are exported.
    fn link_public_key(&self, certificate: &mut Value, path: &str, line: usize) -> Value {
        let reference = format!("crypto:public-key:{line}:{path}");
        let cert_props = &mut certificate["cryptoProperties"]["certificateProperties"];
        cert_props["subjectPublicKeyRef"] = json!(reference);
        if let Some(signature) = self.signature {
            cert_props["signatureAlgorithmRef"] = json!(Asset::Algorithm(signature).reference());
        }
        public_key_component(
            &reference,
            X509_SUBJECT_ALGORITHM_LABEL,
            path,
            line,
            self.key,
        )
    }
}

/// Produces a CycloneDX 1.6 JSON CBOM with distinct, repository-relative occurrences.
///
/// Unresolved settings appear as evidence on file components. Coverage notes and the
/// incomplete composition describe the limits of the inventory.
///
/// # Examples
///
/// ```
/// use narsil_mcp::{crypto_inventory::CryptoInventory, crypto_report::generate_cbom};
/// let bom = generate_cbom("service", &CryptoInventory::default());
/// assert_eq!(bom["specVersion"], "1.6");
/// ```
#[must_use]
pub fn generate_cbom(repo: &str, inventory: &CryptoInventory) -> Value {
    let mut assets: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    let mut certs: BTreeMap<_, CertificateAlgorithms> = BTreeMap::new();
    let mut ssh_keys = BTreeMap::new();
    for finding in &inventory.findings {
        if finding.evidence == OPENSSH_PUBLIC_KEY_LABEL {
            ssh_keys.insert((finding.path.as_str(), finding.line), finding.algorithm);
        }
        if matches!(
            finding.evidence,
            X509_SUBJECT_ALGORITHM_LABEL | X509_ISSUER_SIGNATURE
        ) {
            let cert = certs
                .entry((finding.path.as_str(), finding.line))
                .or_default();
            let algorithm = (finding.algorithm != "Unresolved").then_some(finding.algorithm);
            if finding.evidence == X509_SUBJECT_ALGORITHM_LABEL {
                cert.key = algorithm;
            } else {
                cert.signature = algorithm;
            }
        }
        assets
            .entry(Asset::from_finding(finding))
            .or_default()
            .insert(Evidence::from(finding));
    }
    let mut components = Vec::new();
    for (asset, sites) in assets {
        let mut component = asset.component(sites);
        if let Asset::Certificate(path, line) = asset {
            let algorithms = certs.remove(&(path, line)).unwrap_or_default();
            components.push(algorithms.link_public_key(&mut component, path, line));
        }
        components.push(component);
    }
    components.extend(ssh_keys.into_iter().map(|((path, line), algorithm)| {
        public_key_component(
            &format!("crypto:ssh-public-key:{line}:{path}"),
            OPENSSH_PUBLIC_KEY_LABEL,
            path,
            line,
            Some(algorithm),
        )
    }));
    components.extend(crate::crypto_libraries::components(&inventory.libraries));
    let mut properties = vec![
        json!({"name": "narsil:crypto:scope", "value": SCOPE}),
        json!({"name": "narsil:crypto:files-scanned", "value": inventory.files_scanned.to_string()}),
    ];
    let coverage: BTreeSet<_> = inventory.coverage.iter().collect();
    properties.extend(
        coverage
            .into_iter()
            .map(|note| json!({"name": "narsil:crypto:coverage", "value": note})),
    );
    json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": {"type": "application", "name": repo, "bom-ref": "repository"},
            "tools": {"components": [{"type": "application", "name": "narsil-mcp", "version": env!("CARGO_PKG_VERSION")}]},
            "properties": properties
        },
        "components": components,
        "compositions": [{"aggregate":"incomplete", "assemblies":["repository"]}]
    })
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Task {
    KeyEstablishment,
    PublicKeyEncryption,
    ReviewCertificate,
    FirmwareSigning,
    Signing,
    MapPublicKey,
    PrestandardPqc,
    UpgradeLegacyProtocol,
    VerifyProtocol,
    ResolveConfiguration,
    VerifyPqc,
    VerifyHybridPqc,
    ReviewWeakCipher,
    ReviewLegacyHash,
    ReviewParameters,
}

struct Advice {
    priority: Option<u8>,
    kind: &'static str,
    rationale: &'static str,
    recommendation: &'static str,
}

impl Task {
    fn for_finding(finding: &CryptoFinding) -> Self {
        if SLH_VARIANTS.iter().any(|v| v.name == finding.algorithm) {
            return Self::VerifyPqc;
        }
        match finding.algorithm {
            "Unresolved" => return Self::ResolveConfiguration,
            "ML-KEM" | "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" | "ML-DSA" | "ML-DSA-44"
            | "ML-DSA-65" | "ML-DSA-87" | "SLH-DSA" | "SLH-DSA-128s" | "SLH-DSA-128f"
            | "SLH-DSA-192s" | "SLH-DSA-192f" | "SLH-DSA-256s" | "SLH-DSA-256f" | "LMS"
            | "HSS/LMS" | "XMSS" => return Self::VerifyPqc,
            "X25519MLKEM768"
            | "SecP256r1MLKEM768"
            | "SecP384r1MLKEM1024"
            | "mlkem768x25519-sha256"
            | "sntrup761x25519" => return Self::VerifyHybridPqc,
            "Kyber" | "Dilithium" | "Falcon" | "SPHINCS+" => return Self::PrestandardPqc,
            "SSL 3.0" | "TLS 1.0" | "TLS 1.1" => return Self::UpgradeLegacyProtocol,
            "DES" | "3DES" | "RC4" | "RC2" | "Blowfish" => return Self::ReviewWeakCipher,
            "MD5" | "SHA-1" => return Self::ReviewLegacyHash,
            _ => {}
        }
        match finding.purpose {
            CryptoPurpose::Certificate => Self::ReviewCertificate,
            CryptoPurpose::Protocol => Self::VerifyProtocol,
            CryptoPurpose::Symmetric
            | CryptoPurpose::Mac
            | CryptoPurpose::Hash
            | CryptoPurpose::Kdf => Self::ReviewParameters,
            CryptoPurpose::Unknown => Self::ResolveConfiguration,
            _ if !matches!(
                finding.algorithm,
                "RSA"
                    | "DH"
                    | "ECDH"
                    | "X25519"
                    | "X448"
                    | "DSA"
                    | "ECDSA"
                    | "Ed25519"
                    | "EdDSA"
                    | "Ed448"
                    | "EC"
            ) =>
            {
                Self::ResolveConfiguration
            }
            CryptoPurpose::KeyAgreement => Self::KeyEstablishment,
            CryptoPurpose::PublicKeyEncryption => Self::PublicKeyEncryption,
            CryptoPurpose::PublicKey => Self::MapPublicKey,
            CryptoPurpose::Signature => {
                // The file path can suggest a long-lived trust anchor. The action asks
                // the owner to verify that role before prioritizing a device rollout.
                if finding
                    .path
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|part| {
                        ["firmware", "bootloader", "secureboot", "uefi", "bios"]
                            .iter()
                            .any(|word| part.eq_ignore_ascii_case(word))
                    })
                {
                    Self::FirmwareSigning
                } else {
                    Self::Signing
                }
            }
        }
    }

    fn advice(self) -> Advice {
        let (priority, kind, rationale, recommendation) = match self {
            Self::ReviewCertificate => (
                None,
                "verify-certificate-use",
                "The public certificate identifies a trust artifact. Its deployment and renewal path require owner confirmation.",
                "Locate the issuing authority and consumers. Confirm the trust chain, renewal process and compatibility of verifiers with planned algorithm changes.",
            ),
            Self::PublicKeyEncryption => (
                Some(1),
                "migrate-public-key-encryption",
                "Recorded ciphertext protected with a classical public key may remain sensitive after that key family is vulnerable (harvest-now, decrypt-later).",
                "Trace ciphertext retention and key wrapping. Test a supported envelope-encryption design using ML-KEM (FIPS 203) and authenticated symmetric encryption. Plan key rotation, data access and decryption of existing records.",
            ),
            Self::KeyEstablishment => (
                Some(1),
                "migrate-key-establishment",
                "Collected ciphertext can outlive the security of classical public-key establishment (harvest-now, decrypt-later).",
                "Confirm data lifetime and peers. Pilot a protocol-supported profile using ML-KEM (FIPS 203), such as a mutually supported hybrid group for TLS 1.3, and verify interoperability and fallback policy.",
            ),
            Self::FirmwareSigning => (
                Some(1),
                "verify-firmware-signing",
                "The file path suggests a firmware or boot trust chain. Deployed verifiers can be expensive or impossible to update.",
                "Confirm the signing role and device lifetime. Identify immutable verification keys, coordinate with hardware vendors, and test a supported firmware-signing profile and recovery path before changing trust anchors.",
            ),
            Self::Signing => (
                Some(2),
                "migrate-signatures",
                "The classical signature scheme depends on a quantum-vulnerable public-key problem.",
                "Map signers, verifiers and trust anchors. Test ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) as supported by the applicable profile. Validate signature sizes, certificate chains and rollover.",
            ),
            Self::MapPublicKey => (
                Some(2),
                "map-public-key-use",
                "The key family is quantum-vulnerable. The declaration alone leaves its operational role open.",
                "Trace consumers to distinguish key transport or agreement from signing. Prioritize exposed long-lived ciphertext and firmware roots, then select a supported KEM or signature profile for that role.",
            ),
            Self::PrestandardPqc => (
                Some(2),
                "review-prestandard-pqc",
                "The detected name identifies a pre-standard post-quantum algorithm family. Wire formats and parameter choices can differ from final NIST standards.",
                "Identify the precise implementation and version. Migrate draft Kyber to ML-KEM (FIPS 203), Dilithium to ML-DSA (FIPS 204), SPHINCS+ to SLH-DSA (FIPS 205), and track Falcon for FN-DSA (FIPS 206).",
            ),
            Self::UpgradeLegacyProtocol => (
                Some(2),
                "upgrade-legacy-protocol",
                "Deprecated SSL/TLS protocol versions carry known classical vulnerabilities and cannot negotiate modern TLS 1.3 hybrid post-quantum key exchange.",
                "Disable SSL 3.0, TLS 1.0 and TLS 1.1. Upgrade endpoints to TLS 1.3 (or TLS 1.2 minimum where legacy clients remain) and enable hybrid ML-KEM key exchange (X25519MLKEM768).",
            ),
            Self::VerifyProtocol => (
                Some(3),
                "verify-protocol",
                "A protocol setting alone does not identify negotiated key exchange or authentication.",
                "Check endpoint policy, supported groups (such as X25519MLKEM768), certificate algorithms and a representative handshake. Plan a supported PQC key-establishment profile and authentication migration for confirmed classical uses.",
            ),
            Self::ResolveConfiguration => (
                Some(3),
                "resolve-configuration",
                "A cryptographic use or setting was found, but the available static evidence does not identify its migration needs.",
                "Resolve variables and service defaults, obtain the provider or owner inventory, and record the effective algorithm, parameters and use.",
            ),
            Self::VerifyPqc => (
                None,
                "verify-standardized-pqc",
                "A standardized post-quantum algorithm family appears in the inventory.",
                "Verify parameters, implementation, required validation and production use. For stateful hash-based signing, check signing-state protection and the applicable SP 800-208 profile.",
            ),
            Self::VerifyHybridPqc => (
                None,
                "verify-hybrid-pqc",
                "A hybrid post-quantum key-establishment profile appears in the inventory.",
                "Verify the protocol-specific profile, peer support, negotiated group and fallback policy. Assess signature authentication separately.",
            ),
            Self::ReviewWeakCipher => (
                None,
                "review-weak-cipher",
                "A classically broken or deprecated symmetric cipher appears in the inventory.",
                "Replace DES, 3DES, RC4, RC2 and Blowfish with AES-256-GCM or ChaCha20-Poly1305 and plan re-encryption of protected data.",
            ),
            Self::ReviewLegacyHash => (
                None,
                "review-legacy-hash",
                "Legacy hashes create conventional collision risks independent of public-key migration.",
                "Verify whether collision resistance is required. Migrate affected security uses to SHA-256 or SHA-384/SHA-512 (CNSA 2.0) and check interoperability.",
            ),
            Self::ReviewParameters => (
                None,
                "review-parameters",
                "This observation identifies a symmetric cipher, MAC, KDF or modern hash outside the public-key migration queue.",
                "Verify key or digest size, mode, parameters and purpose against the applicable profile. Assess any public-key wrapping and signing separately.",
            ),
        };
        Advice {
            priority,
            kind,
            rationale,
            recommendation,
        }
    }
}

/// Produces an ordered migration queue grouped by asset and action with linked evidence.
///
/// Priority 1 covers key establishment, public-key encryption and possible firmware trust chains;
/// Priority 2 covers other classical public-key uses, pre-standard PQC and deprecated SSL/TLS protocols;
/// Priority 3 covers settings and cryptographic libraries that require deployment verification.
///
/// # Examples
///
/// ```
/// use narsil_mcp::{crypto_inventory::CryptoInventory, crypto_report::prioritize_pqc_migration};
/// let report = prioritize_pqc_migration("service", &CryptoInventory::default());
/// assert_eq!(report["actions"], serde_json::json!([]));
/// ```
#[must_use]
pub fn prioritize_pqc_migration(repo: &str, inventory: &CryptoInventory) -> Value {
    let mut groups: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for finding in &inventory.findings {
        let task = Task::for_finding(finding);
        let asset = Asset::from_finding(finding);
        groups
            .entry((task.advice().priority, asset, task))
            .or_default()
            .insert(Evidence::from(finding));
    }
    let mut actions = Vec::new();
    let mut inventory_only = Vec::new();
    let mut pqc_observed_assets = 0usize;
    let mut unresolved_items = 0usize;
    for ((priority, asset, task), evidence) in groups {
        let advice = task.advice();
        if matches!(task, Task::VerifyPqc | Task::VerifyHybridPqc) {
            pqc_observed_assets += 1;
        }
        if task == Task::ResolveConfiguration {
            unresolved_items += 1;
        }
        let algorithm = match asset {
            Asset::Algorithm(name) | Asset::Protocol(name) => Some(name),
            Asset::UnresolvedFile(_) | Asset::Certificate(..) => None,
        };
        let mut item = json!({
            "kind": advice.kind, "bom_ref": asset.reference(), "algorithm": algorithm,
            "rationale": advice.rationale, "recommendation": advice.recommendation, "evidence": evidence
        });
        if let Some(priority) = priority {
            item["priority"] = json!(priority);
            actions.push(item);
        } else {
            inventory_only.push(item);
        }
    }
    actions.extend(crate::crypto_libraries::review_actions(
        &inventory.libraries,
    ));
    // Maintain strict priority ordering even when pre-standard PQC libraries carry priority 2.
    actions.sort_by(|a, b| {
        let pa = a["priority"].as_u64().unwrap_or(u64::MAX);
        let pb = b["priority"].as_u64().unwrap_or(u64::MAX);
        pa.cmp(&pb)
    });
    let priority_1 = actions.iter().filter(|a| a["priority"] == 1).count();
    let priority_2 = actions.iter().filter(|a| a["priority"] == 2).count();
    let priority_3 = actions.iter().filter(|a| a["priority"] == 3).count();
    let libraries_to_verify = inventory.libraries.len();
    let coverage: BTreeSet<_> = inventory.coverage.iter().collect();
    json!({
        "repository": repo,
        "scope": SCOPE,
        "files_scanned": inventory.files_scanned,
        "coverage": coverage,
        "summary": {
            "priority_1": priority_1,
            "priority_2": priority_2,
            "priority_3": priority_3,
            "total_actions": actions.len(),
            "inventory_only": inventory_only.len(),
            "libraries_to_verify": libraries_to_verify,
            "pqc_observed_assets": pqc_observed_assets,
            "unresolved_items": unresolved_items
        },
        "actions": actions,
        "inventory_only": inventory_only
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_inventory::{CryptoFinding, CryptoInventory, CryptoLayer, CryptoPurpose};

    fn finding(
        algorithm: &'static str,
        purpose: CryptoPurpose,
        path: &str,
        line: usize,
    ) -> CryptoFinding {
        CryptoFinding {
            algorithm,
            purpose,
            path: path.to_owned(),
            line,
            evidence: "crypto API",
            offset: None,
            layer: CryptoLayer::Source,
        }
    }

    fn inventory(findings: Vec<CryptoFinding>) -> CryptoInventory {
        CryptoInventory {
            findings,
            files_scanned: 8,
            coverage: vec!["large.tf exceeds the file size limit".to_owned()],
            ..CryptoInventory::default()
        }
    }

    #[test]
    fn cbom_coalesces_algorithms_but_retains_distinct_occurrences() {
        let rsa = finding("RSA", CryptoPurpose::Signature, "b/java/Sign.java", 7);
        let data = inventory(vec![
            rsa.clone(),
            finding("RSA", CryptoPurpose::PublicKey, "a/main.tf", 3),
            rsa,
            finding("TLS 1.3", CryptoPurpose::Protocol, "infra/nginx.conf", 2),
            finding("ML-KEM-768", CryptoPurpose::KeyAgreement, "c.c", 10),
        ]);
        let bom = generate_cbom("app", &data);
        assert_eq!(bom["specVersion"], "1.6");
        let components = bom["components"].as_array().unwrap();
        assert_eq!(components.len(), 3);
        let rsa = components.iter().find(|c| c["name"] == "RSA").unwrap();
        let occurrences = rsa["evidence"]["occurrences"].as_array().unwrap();
        assert_eq!(occurrences.len(), 2);
        assert_eq!(occurrences[0]["location"], "a/main.tf");
        assert_eq!(occurrences[0]["line"], 3);
        assert_eq!(rsa["type"], "cryptographic-asset");
        assert_eq!(rsa["cryptoProperties"]["assetType"], "algorithm");
        assert_eq!(
            rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );
        let tls = components.iter().find(|c| c["name"] == "TLS 1.3").unwrap();
        assert_eq!(tls["cryptoProperties"]["protocolProperties"]["type"], "tls");
        assert_eq!(
            tls["cryptoProperties"]["protocolProperties"]["version"],
            "1.3"
        );
        let kem = components
            .iter()
            .find(|c| c["name"] == "ML-KEM-768")
            .unwrap();
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kem"
        );
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
            "768"
        );
        assert_eq!(
            kem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            3
        );
        assert_eq!(kem["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.4.2");
        assert!(bom["metadata"]["properties"]
            .to_string()
            .contains("large.tf"));
        assert_eq!(bom["compositions"][0]["aggregate"], "incomplete");
    }

    #[test]
    fn unresolved_settings_retain_evidence_without_inventing_an_algorithm() {
        let data = inventory(vec![finding(
            "Unresolved",
            CryptoPurpose::Unknown,
            "keys.tf",
            9,
        )]);
        let bom = generate_cbom("repo", &data);
        assert_eq!(bom["components"][0]["type"], "file");
        assert_eq!(bom["components"][0]["name"], "keys.tf");
        assert!(bom["components"][0].get("cryptoProperties").is_none());
        assert_eq!(
            bom["components"][0]["evidence"]["occurrences"][0]["line"],
            9
        );
        let report = prioritize_pqc_migration("repo", &data);
        assert_eq!(report["actions"][0]["kind"], "resolve-configuration");
    }

    #[test]
    fn migration_uses_observed_role_and_separates_inventory_only_algorithms() {
        let data = inventory(vec![
            finding("AES-256", CryptoPurpose::Symmetric, "app.go", 12),
            finding("ML-DSA-65", CryptoPurpose::Signature, "pqc.rs", 3),
            finding("SHA-256", CryptoPurpose::Hash, "app.go", 20),
            finding("Ed25519", CryptoPurpose::Signature, "sign.go", 3),
            finding("RSA", CryptoPurpose::PublicKey, "keys.tf", 9),
            finding("RSA", CryptoPurpose::Signature, "firmware/verify.c", 9),
            finding("X25519", CryptoPurpose::KeyAgreement, "app.go", 4),
            finding("TLS 1.3", CryptoPurpose::Protocol, "server.yaml", 1),
        ]);
        let report = prioritize_pqc_migration("project", &data);
        let actions = report["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 5);
        assert_eq!(
            actions
                .iter()
                .map(|a| a["priority"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [1, 1, 2, 2, 3]
        );
        assert_eq!(report["inventory_only"].as_array().unwrap().len(), 3);
        assert_eq!(report["summary"]["priority_1"], 2);
        assert_eq!(report["summary"]["priority_2"], 2);
        assert_eq!(report["summary"]["priority_3"], 1);
        assert_eq!(report["summary"]["pqc_observed_assets"], 1);
        for (algorithm, kind) in [
            ("X25519", "migrate-key-establishment"),
            ("Ed25519", "migrate-signatures"),
            ("TLS 1.3", "verify-protocol"),
        ] {
            let action = actions
                .iter()
                .find(|a| a["algorithm"] == algorithm)
                .unwrap();
            assert_eq!(action["kind"], kind);
            assert!(!action["recommendation"].as_str().unwrap().is_empty());
            assert!(action["evidence"][0]["line"].is_number());
        }
        let sign = actions
            .iter()
            .find(|a| a["kind"] == "verify-firmware-signing")
            .unwrap();
        assert_eq!(sign["evidence"][0]["path"], "firmware/verify.c");
        assert_eq!(report["files_scanned"], 8);
        assert_eq!(report["coverage"], serde_json::json!(data.coverage));
    }

    #[test]
    fn legacy_protocols_hybrid_pqc_and_weak_ciphers_are_classified_distinctly() {
        let data = inventory(vec![
            finding("TLS 1.0", CryptoPurpose::Protocol, "nginx.conf", 4),
            finding(
                "X25519MLKEM768",
                CryptoPurpose::KeyAgreement,
                "nginx.conf",
                5,
            ),
            finding("3DES", CryptoPurpose::Symmetric, "legacy.java", 10),
            finding("PBKDF2", CryptoPurpose::Kdf, "auth.py", 12),
        ]);
        let cbom = generate_cbom("svc", &data);
        let comps = cbom["components"].as_array().unwrap();
        let hybrid = comps
            .iter()
            .find(|c| c["name"] == "X25519MLKEM768")
            .unwrap();
        assert_eq!(
            hybrid["cryptoProperties"]["algorithmProperties"]["primitive"],
            "combiner"
        );
        assert!(hybrid["cryptoProperties"]["algorithmProperties"]
            .get("nistQuantumSecurityLevel")
            .is_none());
        let kdf = comps.iter().find(|c| c["name"] == "PBKDF2").unwrap();
        assert_eq!(
            kdf["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kdf"
        );
        let report = prioritize_pqc_migration("svc", &data);
        let actions = report["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["kind"], "upgrade-legacy-protocol");
        assert_eq!(actions[0]["priority"], 2);
        let inv = report["inventory_only"].as_array().unwrap();
        assert!(inv.iter().any(|i| i["kind"] == "verify-hybrid-pqc"));
        assert!(inv.iter().any(|i| i["kind"] == "review-weak-cipher"));
        assert!(inv.iter().any(|i| i["kind"] == "review-parameters"));
        assert_eq!(report["summary"]["pqc_observed_assets"], 1);
    }

    #[test]
    fn output_is_stable_and_traceable_across_traversal_orders() {
        let a = finding("ECDSA", CryptoPurpose::Signature, "z.java", 6);
        let b = finding("RSA", CryptoPurpose::Signature, "a.go", 4);
        let c = finding("ECDSA", CryptoPurpose::Signature, "a.tf", 1);
        let one = inventory(vec![a.clone(), b.clone(), c.clone(), a.clone()]);
        let two = inventory(vec![c, a, b]);
        let first = generate_cbom("repo", &one);
        let second = generate_cbom("repo", &two);
        assert_eq!(first["components"], second["components"]);
        let report = prioritize_pqc_migration("repo", &one);
        assert_eq!(report, prioritize_pqc_migration("repo", &two));
        for action in report["actions"].as_array().unwrap() {
            assert!(first["components"]
                .as_array()
                .unwrap()
                .iter()
                .any(|component| component["bom-ref"] == action["bom_ref"]));
        }
    }

    #[test]
    fn prestandard_algorithms_require_interop_review_and_dynamic_settings_keep_their_files() {
        let data = inventory(vec![
            finding("Kyber", CryptoPurpose::KeyAgreement, "tls.c", 6),
            finding("Dilithium", CryptoPurpose::Signature, "boot.c", 4),
            finding("Unresolved", CryptoPurpose::Hash, "a/keys.json", 2),
            finding("Unresolved", CryptoPurpose::Unknown, "b/keys.json", 3),
        ]);
        let report = prioritize_pqc_migration("repo", &data);
        let actions = report["actions"].as_array().unwrap();
        assert_eq!(
            actions
                .iter()
                .filter(|a| a["kind"] == "review-prestandard-pqc")
                .count(),
            2
        );
        let files = generate_cbom("repo", &data)["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["type"] == "file")
            .count();
        assert_eq!(files, 2);
    }

    #[test]
    fn certificate_relationships_resolve_to_the_correct_asset_types_across_a_bundle() {
        let mut findings = Vec::new();
        for (line, issuer, key) in [(1, "RSA", "EC"), (14, "Ed25519", "Unresolved")] {
            findings.push(finding(
                "X.509",
                CryptoPurpose::Certificate,
                "store.pem",
                line,
            ));
            let mut signature = finding(issuer, CryptoPurpose::Signature, "store.pem", line);
            signature.evidence = X509_ISSUER_SIGNATURE;
            let mut subject = finding(key, CryptoPurpose::PublicKey, "store.pem", line);
            subject.evidence = X509_SUBJECT_ALGORITHM_LABEL;
            findings.extend([signature, subject]);
        }
        findings.push(finding(
            "RSA",
            CryptoPurpose::PublicKeyEncryption,
            "kms.tf",
            8,
        ));
        let data = inventory(findings);
        let cbom = generate_cbom("test", &data);
        let components = cbom["components"].as_array().unwrap();
        let resolve = |reference: &Value| {
            components
                .iter()
                .find(|c| c["bom-ref"] == *reference)
                .unwrap()
        };
        let certs: Vec<_> = components
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "certificate")
            .collect();
        assert_eq!(certs.len(), 2);
        for (cert, issuer, key) in [(certs[0], "RSA", Some("EC")), (certs[1], "Ed25519", None)] {
            let props = &cert["cryptoProperties"]["certificateProperties"];
            assert_eq!(resolve(&props["signatureAlgorithmRef"])["name"], issuer);
            let subject_key = resolve(&props["subjectPublicKeyRef"]);
            let material = &subject_key["cryptoProperties"]["relatedCryptoMaterialProperties"];
            assert_eq!(material["type"], "public-key");
            assert!(material.get("value").is_none());
            assert_eq!(
                material
                    .get("algorithmRef")
                    .map(|r| resolve(r)["name"].as_str().unwrap()),
                key
            );
        }
        let plan = prioritize_pqc_migration("test", &data);
        assert_eq!(plan["actions"][0]["kind"], "migrate-public-key-encryption");
        assert_eq!(plan["actions"][0]["priority"], 1);
    }

    #[test]
    fn same_line_sites_remain_distinct_by_byte_offset() {
        let mut left = finding("RSA", CryptoPurpose::Signature, "keys.tf.json", 1);
        left.offset = Some(104);
        let mut right = left.clone();
        right.offset = Some(78);
        let data = inventory(vec![left, right]);
        let bom = generate_cbom("repo", &data);
        let sites = bom["components"][0]["evidence"]["occurrences"]
            .as_array()
            .unwrap();
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0]["offset"], 78);
        assert_eq!(sites[1]["offset"], 104);
        let plan = prioritize_pqc_migration("repo", &data);
        assert_eq!(plan["actions"][0]["evidence"][1]["offset"], 104);
    }

    #[test]
    fn macs_retain_their_primitive_and_do_not_trigger_public_key_upgrades() {
        let data = inventory(vec![finding(
            "HMAC-SHA-256",
            CryptoPurpose::Mac,
            "auth.tf",
            8,
        )]);
        assert_eq!(primitive("HMAC-SHA-1"), "mac");
        let cbom = generate_cbom("repo", &data);
        assert_eq!(
            cbom["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"],
            "mac"
        );
        let report = prioritize_pqc_migration("repo", &data);
        assert_eq!(report["actions"], serde_json::json!([]));
        assert_eq!(report["inventory_only"][0]["evidence"][0]["purpose"], "mac");
    }

    #[test]
    fn each_ssh_public_key_occurrence_has_an_opaque_material_reference() {
        let mut a = finding("RSA", CryptoPurpose::Signature, "keys.pub", 1);
        a.evidence = "OpenSSH public key";
        let mut b = a.clone();
        b.line = 2;
        let data = inventory(vec![a, b]);
        let doc = generate_cbom("test", &data);
        let components = doc["components"].as_array().unwrap();
        assert_eq!(components.len(), 3);
        let keys: Vec<_> = components
            .iter()
            .filter(|c| c["cryptoProperties"]["assetType"] == "related-crypto-material")
            .collect();
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0]["bom-ref"], keys[1]["bom-ref"]);
        for key in keys {
            let material = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
            assert_eq!(material["type"], "public-key");
            assert!(material.get("value").is_none());
            assert!(components
                .iter()
                .any(|c| c["bom-ref"] == material["algorithmRef"] && c["name"] == "RSA"));
        }
    }

    #[test]
    fn signing_directory_without_firmware_evidence_keeps_general_signing_priority() {
        let data = inventory(vec![finding(
            "EdDSA",
            CryptoPurpose::Signature,
            "codesign/jobs.js",
            3,
        )]);
        let report = prioritize_pqc_migration("test", &data);
        assert_eq!(report["actions"][0]["priority"], 2);
        assert_eq!(report["actions"][0]["kind"], "migrate-signatures");
    }

    #[test]
    fn prehash_slh_and_pure_slh_are_distinct_standardized_signature_assets() {
        let pure = "SLH-DSA-SHA2-128s";
        let prehash = "HashSLH-DSA-SHA2-128s-with-SHA256";
        let data = inventory(vec![
            finding(pure, CryptoPurpose::Signature, "keys.tf", 1),
            finding(prehash, CryptoPurpose::Signature, "keys.tf", 2),
        ]);
        let bom = generate_cbom("project", &data);
        let assets = bom["components"].as_array().unwrap();
        assert_eq!(assets.len(), 2);
        for (name, oid) in [
            (pure, "2.16.840.1.101.3.4.3.20"),
            (prehash, "2.16.840.1.101.3.4.3.35"),
        ] {
            let asset = assets.iter().find(|a| a["name"] == name).unwrap();
            let props = &asset["cryptoProperties"];
            assert_eq!(props["oid"], oid);
            assert_eq!(props["algorithmProperties"]["primitive"], "signature");
            assert_eq!(
                props["algorithmProperties"]["parameterSetIdentifier"],
                "SHA2-128s"
            );
            assert_eq!(props["algorithmProperties"]["nistQuantumSecurityLevel"], 1);
        }
        let report = prioritize_pqc_migration("project", &data);
        assert!(report["actions"].as_array().unwrap().is_empty());
        assert_eq!(report["summary"]["pqc_observed_assets"], 2);
        for observation in report["inventory_only"].as_array().unwrap() {
            assert_eq!(observation["kind"], "verify-standardized-pqc");
            assert!(assets
                .iter()
                .any(|a| a["bom-ref"] == observation["bom_ref"]));
        }
    }

    #[test]
    fn optional_metadata_is_limited_to_facts_established_by_the_algorithm_identity() {
        for ambiguous in ["SHA-256", "ML-DSA-44", "X25519MLKEM768", "AES", "Blowfish"] {
            assert_eq!(nist_quantum_security_level(ambiguous), None, "{ambiguous}");
        }
        assert_eq!(algorithm_oid("LMS"), None);
        assert_eq!(
            algorithm_oid("SLH-DSA-SHAKE-128s"),
            Some("2.16.840.1.101.3.4.3.26")
        );
        assert_eq!(
            parameter_set_identifier("SLH-DSA-SHAKE-128s"),
            Some("SHAKE-128s")
        );
        let inventory = inventory(vec![finding("RSA", CryptoPurpose::PublicKey, "pub.pem", 8)]);
        let doc = generate_cbom("project", &inventory);
        assert!(
            doc["components"][0]["cryptoProperties"]["algorithmProperties"]
                .get("cryptoFunctions")
                .is_none()
        );
        let report = prioritize_pqc_migration("project", &inventory);
        assert!(report["summary"].get("pqc_ready_assets").is_none());
        assert_eq!(report["summary"]["pqc_observed_assets"], 0);
    }

    #[test]
    fn empty_inventory_discloses_scope_and_classical_weakness_is_distinct() {
        let empty = inventory(vec![]);
        assert_eq!(
            generate_cbom("repo", &empty)["components"],
            serde_json::json!([])
        );
        let report = prioritize_pqc_migration("repo", &empty);
        assert_eq!(report["actions"], serde_json::json!([]));
        assert!(!report["scope"].as_str().unwrap().is_empty());
        let hashes = inventory(vec![finding("SHA-1", CryptoPurpose::Hash, "app.js", 21)]);
        let report = prioritize_pqc_migration("repo", &hashes);
        assert_eq!(report["actions"], serde_json::json!([]));
        assert_eq!(report["inventory_only"][0]["kind"], "review-legacy-hash");
    }
}
