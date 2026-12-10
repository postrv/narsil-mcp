//! Bounded inventory of public PEM X.509 certificates.

use super::{CryptoFinding, CryptoLayer, CryptoPurpose};
use x509_parser::der_parser::oid::Oid;
use x509_parser::nom::Parser;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::X509CertificateParser;

pub(crate) const X509_SUBJECT_ALGORITHM_LABEL: &str = "X.509 subject public key";
pub(crate) const OPENSSH_PUBLIC_KEY_LABEL: &str = "OpenSSH public key";
pub(crate) const X509_ISSUER_SIGNATURE: &str = "X.509 issuer signature";
const MAX_PEM_BYTES: usize = 256 * 1024;
const MAX_CERTIFICATES: usize = 256;

type Algorithm = (&'static str, CryptoPurpose);

/// NIST CSOR assignments for the supported pure and pre-hash FIPS 205 variants.
pub(crate) struct SlhVariant {
    pub name: &'static str,
    pub parameter_set: &'static str,
    pub oid: &'static str,
    pub category: u8,
}

pub(crate) const SLH_VARIANTS: &[SlhVariant] = &[
    SlhVariant {
        name: "SLH-DSA-SHA2-128s",
        parameter_set: "SHA2-128s",
        oid: "2.16.840.1.101.3.4.3.20",
        category: 1,
    },
    SlhVariant {
        name: "SLH-DSA-SHA2-128f",
        parameter_set: "SHA2-128f",
        oid: "2.16.840.1.101.3.4.3.21",
        category: 1,
    },
    SlhVariant {
        name: "SLH-DSA-SHA2-192s",
        parameter_set: "SHA2-192s",
        oid: "2.16.840.1.101.3.4.3.22",
        category: 3,
    },
    SlhVariant {
        name: "SLH-DSA-SHA2-192f",
        parameter_set: "SHA2-192f",
        oid: "2.16.840.1.101.3.4.3.23",
        category: 3,
    },
    SlhVariant {
        name: "SLH-DSA-SHA2-256s",
        parameter_set: "SHA2-256s",
        oid: "2.16.840.1.101.3.4.3.24",
        category: 5,
    },
    SlhVariant {
        name: "SLH-DSA-SHA2-256f",
        parameter_set: "SHA2-256f",
        oid: "2.16.840.1.101.3.4.3.25",
        category: 5,
    },
    SlhVariant {
        name: "SLH-DSA-SHAKE-128s",
        parameter_set: "SHAKE-128s",
        oid: "2.16.840.1.101.3.4.3.26",
        category: 1,
    },
    SlhVariant {
        name: "SLH-DSA-SHAKE-128f",
        parameter_set: "SHAKE-128f",
        oid: "2.16.840.1.101.3.4.3.27",
        category: 1,
    },
    SlhVariant {
        name: "SLH-DSA-SHAKE-192s",
        parameter_set: "SHAKE-192s",
        oid: "2.16.840.1.101.3.4.3.28",
        category: 3,
    },
    SlhVariant {
        name: "SLH-DSA-SHAKE-192f",
        parameter_set: "SHAKE-192f",
        oid: "2.16.840.1.101.3.4.3.29",
        category: 3,
    },
    SlhVariant {
        name: "SLH-DSA-SHAKE-256s",
        parameter_set: "SHAKE-256s",
        oid: "2.16.840.1.101.3.4.3.30",
        category: 5,
    },
    SlhVariant {
        name: "SLH-DSA-SHAKE-256f",
        parameter_set: "SHAKE-256f",
        oid: "2.16.840.1.101.3.4.3.31",
        category: 5,
    },
    SlhVariant {
        name: "HashSLH-DSA-SHA2-128s-with-SHA256",
        parameter_set: "SHA2-128s",
        oid: "2.16.840.1.101.3.4.3.35",
        category: 1,
    },
];

// Only exact registered algorithm OIDs are recognized. A certificate can have
// different issuer and subject algorithms, so their namespaces are kept separate.
fn pq_signature(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "1.2.840.113549.1.9.16.3.17" => "HSS/LMS", // RFC 8708
        _ => return SLH_VARIANTS.iter().find(|v| v.oid == oid).map(|v| v.name),
    })
}

fn key_algorithm(oid: &str) -> Algorithm {
    use CryptoPurpose::{KeyAgreement, PublicKey, PublicKeyEncryption, Signature};
    match oid {
        "1.2.840.113549.1.1.1" => ("RSA", PublicKey),
        "1.2.840.113549.1.1.7" => ("RSA", PublicKeyEncryption),
        "1.2.840.113549.1.1.10" => ("RSA", Signature),
        "1.2.840.10045.2.1" => ("EC", PublicKey),
        "1.2.840.10040.4.1" => ("DSA", Signature),
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => ("DH", KeyAgreement),
        "1.3.101.110" => ("X25519", KeyAgreement),
        "1.3.101.111" => ("X448", KeyAgreement),
        "1.3.101.112" => ("Ed25519", Signature),
        "1.3.101.113" => ("Ed448", Signature),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512", KeyAgreement),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768", KeyAgreement),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024", KeyAgreement),
        _ => pq_signature(oid).map_or(("Unresolved", PublicKey), |name| (name, Signature)),
    }
}

fn signature_algorithm(oid: &str) -> Algorithm {
    let name = match oid {
        "1.2.840.113549.1.1.2"
        | "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.10"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13"
        | "1.2.840.113549.1.1.14"
        | "2.16.840.1.101.3.4.3.13"
        | "2.16.840.1.101.3.4.3.14"
        | "2.16.840.1.101.3.4.3.15"
        | "2.16.840.1.101.3.4.3.16" => "RSA",
        "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4"
        | "2.16.840.1.101.3.4.3.9"
        | "2.16.840.1.101.3.4.3.10"
        | "2.16.840.1.101.3.4.3.11"
        | "2.16.840.1.101.3.4.3.12" => "ECDSA",
        "1.2.840.10040.4.3" | "2.16.840.1.101.3.4.3.1" | "2.16.840.1.101.3.4.3.2" => "DSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        _ => pq_signature(oid).unwrap_or("Unresolved"),
    };
    (name, CryptoPurpose::Signature)
}

fn known_oid(oid: &Oid<'_>, classify: fn(&str) -> Algorithm) -> Algorithm {
    // Bound conversion of arbitrarily large ASN.1 OID subidentifiers to text.
    if oid.as_bytes().len() > 64 {
        return classify("");
    }
    classify(&oid.to_id_string())
}

fn read_certificate(block: &str, path: &str, line: usize) -> Option<[CryptoFinding; 3]> {
    let (_, pem) = parse_x509_pem(block.as_bytes()).ok()?;
    let (rest, cert) = X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(&pem.contents)
        .ok()?;
    if !rest.is_empty() || cert.signature_algorithm != cert.tbs_certificate.signature {
        return None;
    }
    let key = known_oid(&cert.public_key().algorithm.algorithm, key_algorithm);
    let signature = known_oid(&cert.signature_algorithm.algorithm, signature_algorithm);
    Some(
        [
            (("X.509", CryptoPurpose::Certificate), "X.509 certificate"),
            (key, X509_SUBJECT_ALGORITHM_LABEL),
            (signature, X509_ISSUER_SIGNATURE),
        ]
        .map(|((algorithm, purpose), evidence)| CryptoFinding {
            algorithm,
            purpose,
            path: path.to_owned(),
            line,
            evidence,
            layer: CryptoLayer::Configuration,
            offset: None,
        }),
    )
}

/// Inspect public certificate blocks only. Return partial coverage for malformed
/// certificates or a bundle that exceeds the explicit parser work limits.
#[must_use]
pub(super) fn scan_pem(path: &str, contents: &str) -> (Vec<CryptoFinding>, bool) {
    let mut findings = Vec::new();
    let mut partial = false;
    let mut begin = None;
    let mut skip_label = None;
    let mut offset = 0;
    let mut blocks = 0;
    let mut any_label = false;
    for (index, line) in contents.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += line.len();
        let marker = line.trim_end();
        if let Some(skipped) = skip_label {
            if marker
                .strip_prefix("-----END ")
                .and_then(|s| s.strip_suffix("-----"))
                == Some(skipped)
            {
                skip_label = None;
            }
            continue;
        }
        if let Some(label) = marker
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            any_label = true;
            partial |= begin.take().is_some();
            if label == "CERTIFICATE" {
                blocks += 1;
                if blocks > MAX_CERTIFICATES {
                    return (findings, true);
                }
                begin = Some((index + 1, start));
            } else {
                // Never decode or search inside private-key or other PEM blocks.
                skip_label = Some(label);
            }
        } else if marker.starts_with("-----END ") {
            if let Some((number, start)) = begin.take() {
                if marker == "-----END CERTIFICATE-----" && offset - start <= MAX_PEM_BYTES {
                    if let Some(observations) =
                        read_certificate(&contents[start..offset], path, number)
                    {
                        findings.extend(observations);
                        continue;
                    }
                }
                partial = true;
            } else if marker == "-----END CERTIFICATE-----" {
                partial = true;
            }
        }
    }
    (
        findings,
        partial || begin.is_some() || skip_label.is_some() || !any_label,
    )
}

fn ssh_family(line: &str) -> Option<&'static str> {
    use ssh_key::encoding::{Decode, Decoder};
    use ssh_key::{public::KeyData, Algorithm};

    let mut fields = line.split_ascii_whitespace();
    let kind = fields.next()?;
    let encoded = fields.next()?;
    if kind.len() > 128 || encoded.len() > 64 * 1024 {
        return None;
    }
    let mut reader = Decoder::from_base64(encoded).ok()?;
    let algorithm = Algorithm::decode(&mut reader).ok()?;
    if algorithm.as_str() != kind {
        return None;
    }
    let family = match algorithm {
        Algorithm::Rsa { hash: None } => "RSA",
        Algorithm::Ed25519 | Algorithm::SkEd25519 => "Ed25519",
        Algorithm::Ecdsa { .. } | Algorithm::SkEcdsaSha2NistP256 => "ECDSA",
        Algorithm::Dsa => "DSA",
        _ => return None,
    };
    // Decode only supported public key types. Unknown algorithms, certificates
    // and other wire formats are never dispatched to a recursive decoder.
    KeyData::decode_as(&mut reader, algorithm).ok()?;
    reader.finish(family).ok()
}

/// Inspect OpenSSH public key records. Require matching text and wire algorithm
/// identifiers and a decodable public key. Discard comments before parsing.
#[must_use]
pub(super) fn scan_ssh_pub(path: &str, contents: &str) -> (Vec<CryptoFinding>, bool) {
    const MAX_KEY_RECORDS: usize = 1024;
    let mut in_pem = false;

    let mut findings = Vec::new();
    let mut partial = false;
    let records = contents.lines().enumerate().filter_map(|(index, raw)| {
        let line = raw.trim();
        (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
    });
    for (count, (line_no, line)) in records.enumerate() {
        if count == MAX_KEY_RECORDS {
            return (findings, true);
        }
        if line.starts_with("-----BEGIN ") {
            partial = true;
            in_pem = true;
        }
        if in_pem {
            if line.starts_with("-----END ") {
                in_pem = false;
            }
            continue;
        }
        let Some(algorithm) = ssh_family(line) else {
            partial = true;
            continue;
        };
        findings.push(CryptoFinding {
            algorithm,
            purpose: CryptoPurpose::Signature,
            path: path.to_owned(),
            line: line_no,
            offset: None,
            evidence: OPENSSH_PUBLIC_KEY_LABEL,
            layer: CryptoLayer::Configuration,
        });
    }
    (findings, partial)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Locally generated public certificate with a fictional CN and SAN.
    const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBlzCCAUmgAwIBAgIUTkXlDdQzo7ajrYydP85B8Vt12mswBQYDK2VwMCwxKjAo
BgNVBAMMIWludmVudG9yeS1wcml2YXRlLXN1YmplY3QuaW52YWxpZDAeFw0yNjEy
MTAxMzQ0NDRaFw0yNjEyMTExMzQ0NDRaMCwxKjAoBgNVBAMMIWludmVudG9yeS1w
cml2YXRlLXN1YmplY3QuaW52YWxpZDAqMAUGAytlcAMhAFuKD43Z1L1D58kg+3pl
wbQpjHfJzrW/x5VyRMi+9Doto30wezAdBgNVHQ4EFgQUryYS4i7cfQkMA4zikuB8
1uLYx8UwHwYDVR0jBBgwFoAUryYS4i7cfQkMA4zikuB81uLYx8UwDwYDVR0TAQH/
BAUwAwEB/zAoBgNVHREEITAfgh1pbnZlbnRvcnktcHJpdmF0ZS1zYW4uaW52YWxp
ZDAFBgMrZXADQQCC5gJgp5ohaNPVKsv8Y5NEOCYF4s/B8dSjnIboWBdp6o1C3j7I
aL57+TSp8CTgljH7R2Jx9lyx5hpMl9WV8DYI
-----END CERTIFICATE-----
";
    fn pem_fixture(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn bundle_skips_key_material_and_retains_certificate_locations() {
        let private = pem_fixture("PRIVATE KEY", "PRIVATE-SENTINEL");
        let bundle = format!("{private}{CERT}{CERT}");
        let (seen, partial) = scan_pem("bundle.pem", &bundle);
        assert!(!partial);
        assert_eq!(seen.len(), 6);
        let lines: Vec<_> = seen
            .iter()
            .filter(|f| f.purpose == CryptoPurpose::Certificate)
            .map(|f| f.line)
            .collect();
        assert_eq!(lines, vec![4, 4 + CERT.lines().count()]);
        assert!(seen
            .iter()
            .any(|f| f.algorithm == "Ed25519" && f.evidence == X509_SUBJECT_ALGORITHM_LABEL));
        assert!(seen
            .iter()
            .any(|f| f.algorithm == "Ed25519" && f.evidence == X509_ISSUER_SIGNATURE));
        let json = serde_json::to_string(&seen).unwrap();
        for secret in ["PRIVATE-SENTINEL", "inventory-private", "MIIBlz", "CN="] {
            assert!(!json.contains(secret));
        }
        assert_eq!(scan_pem("private.pem", &private), (vec![], false));
        let nested = pem_fixture("PRIVATE KEY", CERT.trim_end());
        assert_eq!(scan_pem("nested.pem", &nested), (vec![], false));
    }

    #[test]
    fn malformed_blocks_preserve_later_evidence_and_respect_limits() {
        let invalid = "-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n";
        let (seen, partial) = scan_pem("certs.crt", &format!("{invalid}{CERT}"));
        assert!(partial);
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0].line, 4);
        assert!(scan_pem("truncated.cer", "-----BEGIN CERTIFICATE-----\nABC").1);
        assert!(scan_pem("bad.crt", "unparseable").1);
        let overlarge = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            "A".repeat(MAX_PEM_BYTES)
        );
        assert_eq!(scan_pem("large.pem", &overlarge), (vec![], true));
    }

    #[test]
    fn limits_the_number_of_certificates_in_a_bundle() {
        let (seen, partial) = scan_pem("store.pem", &CERT.repeat(MAX_CERTIFICATES + 1));
        assert!(partial);
        assert_eq!(seen.len(), 3 * MAX_CERTIFICATES);
    }

    #[test]
    fn ssh_keys_require_valid_typed_blobs_and_do_not_export_key_data_or_comments() {
        let blob = "AAAAC3NzaC1lZDI1NTE5AAAAIFuKD43Z1L1D58kg+3plwbQpjHfJzrW/x5VyRMi+9Dot";
        let bundle = format!("# generated\nssh-ed25519 {blob} personal@example.invalid\nssh-ed25519 broken!\nssh-rsa {blob}\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5\n");
        let (observations, partial) = scan_ssh_pub("deploy.pub", &bundle);
        assert!(partial);
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].algorithm, "Ed25519");
        assert_eq!(observations[0].line, 2);
        assert!(!format!("{observations:?}").contains(blob));
        assert!(!format!("{observations:?}").contains("personal@"));
        let private = pem_fixture("PRIVATE KEY", &format!("ssh-ed25519 {blob}"));
        assert_eq!(
            scan_ssh_pub("wrong-extension.pub", &private),
            (vec![], true)
        );
    }

    #[test]
    fn certificate_oids_keep_the_exact_slh_parameter_set_and_hss_identity() {
        assert_eq!(
            signature_algorithm("2.16.840.1.101.3.4.3.20").0,
            "SLH-DSA-SHA2-128s"
        );
        assert_eq!(
            key_algorithm("2.16.840.1.101.3.4.3.26").0,
            "SLH-DSA-SHAKE-128s"
        );
        assert_eq!(key_algorithm("1.2.840.113549.1.9.16.3.17").0, "HSS/LMS");
    }

    #[test]
    fn unknown_oids_do_not_acquire_known_classical_or_pqc_roles() {
        // Change only the SubjectPublicKeyInfo OID in the public fixture
        // from 1.3.101.112 to an unrecognized identifier of the same length.
        let unknown_key = CERT.replace("MAUGAytlcAMh", "MAUGAytldwMh");
        let (seen, partial) = scan_pem("unknown.crt", &unknown_key);
        assert!(!partial);
        assert!(seen
            .iter()
            .any(|f| f.evidence == X509_SUBJECT_ALGORITHM_LABEL && f.algorithm == "Unresolved"));
        assert!(seen
            .iter()
            .any(|f| f.evidence == X509_ISSUER_SIGNATURE && f.algorithm == "Ed25519"));
        assert_eq!(key_algorithm("1.2.3.4").0, "Unresolved");
        assert_eq!(signature_algorithm("1.2.3.4").0, "Unresolved");
        assert_eq!(
            key_algorithm("1.2.840.10045.2.1").1,
            CryptoPurpose::PublicKey
        );
        assert_eq!(key_algorithm("2.16.840.1.101.3.4.4.2").0, "ML-KEM-768");
        assert_eq!(
            signature_algorithm("2.16.840.1.101.3.4.3.18").0,
            "ML-DSA-65"
        );
        assert_eq!(
            signature_algorithm("2.16.840.1.101.3.4.4.2").0,
            "Unresolved"
        );
        assert_eq!(key_algorithm("1.2.840.113549.1.1.11").0, "Unresolved");
    }
}
