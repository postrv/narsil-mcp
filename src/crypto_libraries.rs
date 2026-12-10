//! Known cryptographic library coordinates found by the software inventory.

#[cfg(feature = "native")]
use crate::supply_chain::Ecosystem;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Classification of a manifest-level cryptographic library coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CryptoLibraryKind {
    /// General cryptography, TLS, JOSE/JWT, or PKI library requiring deployment verification.
    Standard,
    /// Pre-standard post-quantum library (e.g. draft Kyber/Dilithium) requiring migration to FIPS 203/204/205.
    PrestandardPqc,
}

/// Manifest evidence for a cryptography library. The package name alone cannot determine
/// which algorithms consumers use or whether a library is loaded in production.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CryptoLibrary {
    /// Package URL, including a version only where supported by lockfile evidence.
    pub purl: String,
    /// Name from the package coordinate.
    pub name: String,
    /// Resolved package version, when available.
    pub version: Option<String>,
    /// Repository-relative paths of the supporting declarations or locks.
    pub manifests: BTreeSet<String>,
    /// Whether this package is a general crypto library or a pre-standard PQC package.
    pub kind: CryptoLibraryKind,
}

#[cfg(feature = "native")]
fn go_module(name: &str, module: &str) -> bool {
    name == module
        || name
            .strip_prefix(module)
            .and_then(|s| s.strip_prefix("/v"))
            .is_some_and(|v| {
                !v.starts_with('0')
                    && v.bytes().all(|b| b.is_ascii_digit())
                    && v.parse::<u32>().is_ok_and(|major| major >= 2)
            })
}

#[cfg(feature = "native")]
fn classify_library(ecosystem: Ecosystem, name: &str) -> Option<CryptoLibraryKind> {
    use CryptoLibraryKind::{PrestandardPqc, Standard};
    let lower = name.to_ascii_lowercase();
    match ecosystem {
        Ecosystem::Cargo => match name {
            "pqcrypto-kyber" | "pqcrypto-dilithium" | "pqc_kyber" | "pqc_dilithium" => {
                Some(PrestandardPqc)
            }
            "ring"
            | "rustls"
            | "tokio-rustls"
            | "rustls-webpki"
            | "webpki"
            | "native-tls"
            | "openssl"
            | "openssl-sys"
            | "aws-lc-rs"
            | "aws-lc-sys"
            | "boring"
            | "boring-sys"
            | "botan"
            | "rsa"
            | "ed25519-dalek"
            | "x25519-dalek"
            | "curve25519-dalek"
            | "p256"
            | "p384"
            | "p521"
            | "k256"
            | "ecdsa"
            | "dsa"
            | "aes"
            | "aes-gcm"
            | "aes-gcm-siv"
            | "chacha20poly1305"
            | "sha2"
            | "sha3"
            | "sha-1"
            | "sha1"
            | "md-5"
            | "md5"
            | "hmac"
            | "hkdf"
            | "pbkdf2"
            | "argon2"
            | "bcrypt"
            | "scrypt"
            | "blake2"
            | "blake3"
            | "sodiumoxide"
            | "dryoc"
            | "jsonwebtoken"
            | "rcgen"
            | "x509-parser"
            | "ssh-key"
            | "ssh-cipher"
            | "ml-kem"
            | "ml-dsa"
            | "slh-dsa"
            | "fips203"
            | "fips204"
            | "fips205"
            | "pqcrypto-mlkem"
            | "pqcrypto-mldsa"
            | "pqcrypto-sphincsplus"
            | "pqcrypto-falcon"
            | "libcrux-ml-kem"
            | "libcrux-ml-dsa"
            | "oqs"
            | "oqs-sys" => Some(Standard),
            _ => None,
        },
        Ecosystem::Npm => match name {
            "crystals-kyber" | "crystals-dilithium" | "pqc-kyber" => Some(PrestandardPqc),
            "crystals-kyber-js"
            | "node-forge"
            | "tweetnacl"
            | "crypto-js"
            | "libsodium"
            | "libsodium-wrappers"
            | "sodium-native"
            | "@noble/curves"
            | "@noble/hashes"
            | "@noble/ciphers"
            | "@noble/post-quantum"
            | "jose"
            | "jsonwebtoken"
            | "elliptic"
            | "secp256k1"
            | "ed25519"
            | "jsrsasign"
            | "node-rsa"
            | "openpgp"
            | "bcrypt"
            | "bcryptjs"
            | "argon2"
            | "mlkem"
            | "@peculiar/webcrypto" => Some(Standard),
            _ => None,
        },
        Ecosystem::PyPI => {
            // PEP 503 treats runs of '-', '_' and '.' as the same separator.
            let canonical = lower
                .split(['-', '_', '.'])
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("-");
            matches!(
                canonical.as_str(),
                "kyber-py"
                    | "dilithium-py"
                    | "pqcrypto"
                    | "cryptography"
                    | "pycryptodome"
                    | "pycryptodomex"
                    | "pynacl"
                    | "pyopenssl"
                    | "pyjwt"
                    | "python-jose"
                    | "authlib"
                    | "jwcrypto"
                    | "ecdsa"
                    | "rsa"
                    | "bcrypt"
                    | "argon2-cffi"
                    | "passlib"
                    | "liboqs-python"
                    | "m2crypto"
                    | "paramiko"
            )
            .then_some(Standard)
        }
        Ecosystem::Go => [
            "golang.org/x/crypto",
            "github.com/cloudflare/circl",
            "filippo.io/edwards25519",
            "filippo.io/mlkem768",
            "github.com/open-quantum-safe/liboqs-go",
            "github.com/golang-jwt/jwt",
            "github.com/go-jose/go-jose",
            "github.com/tink-crypto/tink-go",
        ]
        .iter()
        .any(|module| go_module(name, module))
        .then_some(Standard),
        Ecosystem::Maven => {
            let bouncy_castle = name
                .strip_prefix("org.bouncycastle:")
                .and_then(|a| a.split_once('-'))
                .is_some_and(|(artifact, runtime)| {
                    matches!(artifact, "bcprov" | "bcpkix" | "bctls" | "bcutil")
                        && matches!(runtime, "jdk18on" | "jdk15to18" | "jdk15on" | "jdk14")
                });
            (bouncy_castle
                || matches!(
                    name,
                    "org.conscrypt:conscrypt-android"
                        | "org.conscrypt:conscrypt-openjdk"
                        | "org.conscrypt:conscrypt-openjdk-uber"
                        | "io.jsonwebtoken:jjwt-api"
                        | "io.jsonwebtoken:jjwt-impl"
                        | "io.jsonwebtoken:jjwt-jackson"
                        | "io.netty:netty-tcnative"
                        | "io.netty:netty-tcnative-boringssl-static"
                        | "com.google.crypto.tink:tink"
                        | "com.google.crypto.tink:tink-android"
                        | "com.nimbusds:nimbus-jose-jwt"
                        | "com.auth0:java-jwt"
                        | "org.apache.santuario:xmlsec"
                ))
            .then_some(Standard)
        }
        Ecosystem::NuGet => [
            "BouncyCastle.Cryptography",
            "Portable.BouncyCastle",
            "Org.BouncyCastle",
            "NSec.Cryptography",
            "Sodium.Core",
            "Microsoft.IdentityModel.Tokens",
            "System.IdentityModel.Tokens.Jwt",
            "Konscious.Security.Cryptography.Argon2",
            "NBitcoin.Secp256k1",
        ]
        .iter()
        .any(|id| name.eq_ignore_ascii_case(id))
        .then_some(Standard),
        Ecosystem::Composer => matches!(
            lower.as_str(),
            "phpseclib/phpseclib"
                | "paragonie/sodium_compat"
                | "paragonie/halite"
                | "defuse/php-encryption"
                | "lcobucci/jwt"
                | "firebase/php-jwt"
                | "web-token/jwt-framework"
        )
        .then_some(Standard),
        Ecosystem::RubyGems => matches!(
            lower.as_str(),
            "openssl" | "rbnacl" | "jwt" | "bcrypt" | "ed25519" | "gpgme" | "net-ssh" | "sshkey"
        )
        .then_some(Standard),
        Ecosystem::Swift => matches!(
            lower.as_str(),
            "github.com/apple/swift-crypto"
                | "github.com/apple/swift-certificates"
                | "github.com/apple/swift-nio-ssl"
                | "github.com/krzyzanowskim/cryptoswift"
                | "swift-crypto"
                | "swift-certificates"
                | "swift-nio-ssl"
                | "cryptoswift"
        )
        .then_some(Standard),
        Ecosystem::Pub => matches!(
            lower.as_str(),
            "cryptography" | "cryptography_flutter" | "pointycastle" | "encrypt" | "crypto"
        )
        .then_some(Standard),
        Ecosystem::Hex => matches!(
            lower.as_str(),
            "jose" | "x509" | "bcrypt_elixir" | "argon2_elixir" | "comeonin" | "plug_crypto"
        )
        .then_some(Standard),
        Ecosystem::CocoaPods => matches!(
            lower.as_str(),
            "cryptoswift" | "openssl-universal" | "boringssl-grpc" | "libsodium"
        )
        .then_some(Standard),
        Ecosystem::Conan | Ecosystem::Vcpkg => matches!(
            lower.as_str(),
            "openssl"
                | "boringssl"
                | "libressl"
                | "mbedtls"
                | "wolfssl"
                | "libsodium"
                | "botan"
                | "cryptopp"
                | "liboqs"
                | "aws-lc"
                | "gnutls"
                | "nss"
        )
        .then_some(Standard),
        Ecosystem::Unknown => None,
    }
}

#[cfg(feature = "native")]
pub(crate) fn from_packages(
    packages: Vec<crate::supply_chain::sbom_inventory::Package>,
) -> Vec<CryptoLibrary> {
    let mut libraries = std::collections::BTreeMap::new();
    for package in packages {
        let dep = package.dep;
        let Some(kind) = classify_library(dep.ecosystem, &dep.name) else {
            continue;
        };
        // A source reference can carry credentials. Only report simple locked versions.
        let resolved = package.locked
            && !dep.version.is_empty()
            && dep
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b));
        // v1 of this package implements submission Kyber, whereas v2 ships ML-KEM.
        let kind = if dep.ecosystem == Ecosystem::Npm
            && dep.name == "crystals-kyber-js"
            && resolved
            && semver::Version::parse(&dep.version).is_ok_and(|v| v.major == 1)
        {
            CryptoLibraryKind::PrestandardPqc
        } else {
            kind
        };
        let purl = if resolved {
            dep.purl()
        } else {
            dep.package_url_base()
        };
        libraries
            .entry(purl.clone())
            .or_insert_with(|| CryptoLibrary {
                purl,
                name: dep.name,
                version: resolved.then_some(dep.version),
                manifests: BTreeSet::new(),
                kind,
            })
            .manifests
            .extend(package.manifests);
    }
    libraries.into_values().collect()
}

pub(crate) fn components(libraries: &[CryptoLibrary]) -> impl Iterator<Item = Value> + '_ {
    libraries.iter().map(|lib| {
        let mut component = json!({
            "type":"library", "bom-ref":lib.purl, "purl":lib.purl, "name":lib.name,
            "evidence":{"occurrences":lib.manifests.iter().map(|path| json!({"location":path})).collect::<Vec<_>>()},
        });
        if let Some(version) = &lib.version {
            component["version"] = json!(version);
        }
        component
    })
}

pub(crate) fn review_actions(libraries: &[CryptoLibrary]) -> impl Iterator<Item = Value> + '_ {
    libraries.iter().map(|lib| match lib.kind {
        CryptoLibraryKind::PrestandardPqc => json!({
            "kind":"review-prestandard-pqc", "priority":2, "bom_ref":lib.purl, "algorithm":Value::Null,
            "rationale":"A dependency matches a pre-standard post-quantum cryptography package (e.g. draft Kyber or Dilithium). Wire formats and parameter sets can diverge from FIPS 203/204/205.",
            "recommendation":"Confirm the installed version and its callers. Where draft encodings are active, test the corresponding standardized algorithm and plan key and format rollover.",
            "evidence":lib.manifests.iter().map(|path| json!({"path":path,"layer":"dependency","rule":"pre-standard PQC package coordinate"})).collect::<Vec<_>>()
        }),
        CryptoLibraryKind::Standard => json!({
            "kind":"verify-library-use", "priority":3, "bom_ref":lib.purl, "algorithm":Value::Null,
            "rationale":"A dependency matches a known cryptography package. Its manifest leaves active algorithms and deployment settings open.",
            "recommendation":"Identify callers, linked providers and the deployed version. Confirm the supported PQC profiles and which algorithms are enabled.",
            "evidence":lib.manifests.iter().map(|path| json!({"path":path,"layer":"dependency","rule":"known package coordinate"})).collect::<Vec<_>>()
        }),
    })
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::*;
    use crate::supply_chain::{sbom_inventory::Package, Dependency};

    fn package(
        ecosystem: Ecosystem,
        name: &str,
        version: &str,
        locked: bool,
        path: &str,
    ) -> Package {
        Package {
            dep: Dependency::new(name, version, ecosystem),
            locked,
            manifests: BTreeSet::from([path.to_owned()]),
        }
    }

    #[test]
    fn classification_uses_package_identities_and_preserves_mixed_algorithm_providers() {
        use CryptoLibraryKind::Standard;
        for (eco, name) in [
            (Ecosystem::Go, "github.com/golang-jwt/jwt-backup"),
            (Ecosystem::Go, "github.com/golang-jwt/jwt/unknown"),
            (Ecosystem::Maven, "org.bouncycastle:bcprov-random"),
            (Ecosystem::Swift, "github.com/example/fake-swift-crypto"),
            (Ecosystem::Swift, "github.com/example/swift-crypto"),
        ] {
            assert_eq!(classify_library(eco, name), None, "{name}");
        }
        for (eco, name) in [
            (Ecosystem::Go, "github.com/golang-jwt/jwt/v5"),
            (Ecosystem::Maven, "org.bouncycastle:bcprov-jdk18on"),
            (Ecosystem::Swift, "github.com/apple/swift-crypto"),
            (Ecosystem::Cargo, "ssh-key"),
            (Ecosystem::Cargo, "ssh-cipher"),
            (Ecosystem::PyPI, "pqcrypto"),
            (Ecosystem::PyPI, "kyber_py"),
            (Ecosystem::PyPI, "Dilithium.Py"),
        ] {
            assert_eq!(classify_library(eco, name), Some(Standard), "{name}");
        }
    }

    #[test]
    fn kyber_named_npm_package_depends_on_the_locked_major_version() {
        let libs = from_packages(vec![
            package(
                Ecosystem::Npm,
                "crystals-kyber-js",
                "1.1.1",
                true,
                "old/package-lock.json",
            ),
            package(
                Ecosystem::Npm,
                "crystals-kyber-js",
                "2.1.0",
                true,
                "new/package-lock.json",
            ),
            package(
                Ecosystem::Npm,
                "crystals-kyber-js",
                "^1.0.0",
                false,
                "unlocked/package.json",
            ),
        ]);
        for lib in libs {
            assert_eq!(
                lib.kind == CryptoLibraryKind::PrestandardPqc,
                lib.version.as_deref() == Some("1.1.1")
            );
        }
    }

    #[test]
    fn package_coordinates_and_lock_evidence_define_library_identity() {
        let packages = vec![
            package(
                Ecosystem::Npm,
                "@noble/curves",
                "^1.2",
                false,
                "ui/package.json",
            ),
            package(
                Ecosystem::Npm,
                "@noble/curves",
                "workspace:*",
                false,
                "api/package.json",
            ),
            package(
                Ecosystem::Npm,
                "@noble/curves",
                "1.2.3",
                true,
                "external/package-lock.json",
            ),
            package(
                Ecosystem::Cargo,
                "openssl",
                "git+https://private.example/pkg",
                false,
                "Cargo.toml",
            ),
            package(
                Ecosystem::Npm,
                "openssl",
                "1",
                true,
                "web/package-lock.json",
            ),
        ];
        let libs = from_packages(packages);
        assert_eq!(libs.len(), 3);
        let scoped = libs
            .iter()
            .find(|p| p.purl == "pkg:npm/%40noble/curves")
            .unwrap();
        assert!(scoped.version.is_none());
        assert_eq!(scoped.manifests.len(), 2);
        assert!(libs
            .iter()
            .any(|p| p.purl == "pkg:npm/%40noble/curves@1.2.3"));
        let bom = components(&libs).collect::<Vec<_>>();
        assert!(!json!(bom).to_string().contains("private.example"));
        for action in review_actions(&libs) {
            assert_eq!(action["priority"], 3);
            assert!(bom.iter().any(|c| c["bom-ref"] == action["bom_ref"]));
        }
        let prestd = from_packages(vec![package(
            Ecosystem::Cargo,
            "pqcrypto-kyber",
            "0.8.1",
            true,
            "Cargo.lock",
        )]);
        assert_eq!(prestd.len(), 1);
        let prestd_actions: Vec<_> = review_actions(&prestd).collect();
        assert_eq!(prestd_actions[0]["priority"], 2);
        assert_eq!(prestd_actions[0]["kind"], "review-prestandard-pqc");
    }
}
