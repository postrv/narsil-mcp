//! Shared exact-value vocabulary for literal arguments and structured configuration.
use super::{Asset, CryptoPurpose, CryptoPurpose::*};

pub(super) fn literal(value: &str) -> Option<Asset> {
    // Restrict work on untrusted text (a value may contain an embedded certificate).
    if value.len() > 80 {
        return None;
    }
    Some(match value.to_ascii_uppercase().as_str() {
        "RSA" | "RSA_2048" | "RSA_3072" | "RSA_4096" | "RSA-2048" | "RSA-3072" | "RSA-4096"
        | "RSA-HSM" => Asset("RSA", PublicKey),
        "RSAES-PKCS1-V1_5" | "RSA-OAEP" | "RSA-OAEP-256" => Asset("RSA", PublicKeyEncryption),
        "RSA-PSS"
        | "RSASSA-PSS"
        | "RSASSA-PKCS1-V1_5"
        | "RSA-PSS-SHA256"
        | "SHA1WITHRSA"
        | "SHA256WITHRSA"
        | "SHA384WITHRSA"
        | "SHA512WITHRSA"
        | "SHA256WITHRSAANDMGF1"
        | "SHA384WITHRSAANDMGF1"
        | "SHA512WITHRSAANDMGF1"
        | "SHA3-256WITHRSA"
        | "SHA3-384WITHRSA"
        | "SHA3-512WITHRSA"
        | "MD5WITHRSA"
        | "RSA-SHA2-256"
        | "RSA-SHA2-512"
        | "SSH-RSA" => Asset("RSA", Signature),
        "ECC_NIST_P256" | "ECC_NIST_P384" | "ECC_NIST_P521" | "ECC_SECG_P256K1"
        | "EC_PRIME256V1" | "EC_SECP384R1" | "EC_SECP521R1" | "EC" | "EC-HSM" => {
            Asset("EC", PublicKey)
        }
        "ECDSA"
        | "ECDSA-P256"
        | "ECDSA-P384"
        | "ECDSA-P521"
        | "SHA256WITHECDSA"
        | "SHA384WITHECDSA"
        | "SHA512WITHECDSA"
        | "SHA3-256WITHECDSA"
        | "SHA3-384WITHECDSA"
        | "SHA3-512WITHECDSA"
        | "EC_SIGN_P256_SHA256"
        | "EC_SIGN_P384_SHA384"
        | "EC_SIGN_SECP256K1_SHA256"
        | "ECDSA-SHA2-NISTP256"
        | "ECDSA-SHA2-NISTP384"
        | "ECDSA-SHA2-NISTP521" => Asset("ECDSA", Signature),
        "ED25519" | "ECC_NIST_EDWARDS25519" | "EC_SIGN_ED25519" | "SSH-ED25519" => {
            Asset("Ed25519", Signature)
        }
        "EDDSA" => Asset("EdDSA", Signature),
        "ED448" => Asset("Ed448", Signature),
        "ECDH" | "PRIME256V1" | "SECP256R1" | "SECP384R1" | "SECP521R1" | "P-256" | "P-384"
        | "P-521" | "CURVEP256" | "CURVEP384" | "CURVEP521" => Asset("ECDH", KeyAgreement),
        "X25519" | "CURVE25519" | "CURVE25519-SHA256" | "CURVE25519-SHA256@LIBSSH.ORG" => {
            Asset("X25519", KeyAgreement)
        }
        "X448" => Asset("X448", KeyAgreement),
        "DH"
        | "DIFFIEHELLMAN"
        | "DIFFIE-HELLMAN-GROUP14-SHA256"
        | "DIFFIE-HELLMAN-GROUP16-SHA512"
        | "DIFFIE-HELLMAN-GROUP18-SHA512"
        | "DIFFIE-HELLMAN-GROUP-EXCHANGE-SHA256"
        | "DIFFIE-HELLMAN-GROUP14-SHA1"
        | "DIFFIE-HELLMAN-GROUP1-SHA1" => Asset("DH", KeyAgreement),
        "DSA" | "SSH-DSS" | "SHA1WITHDSA" | "SHA256WITHDSA" => Asset("DSA", Signature),
        // Standardized NIST Post-Quantum Cryptography (FIPS 203, 204, 205 & SP 800-208)
        "ML-KEM" | "MLKEM" => Asset("ML-KEM", KeyAgreement),
        "ML-KEM-512" | "MLKEM512" | "ML_KEM_512" => Asset("ML-KEM-512", KeyAgreement),
        "ML-KEM-768" | "MLKEM768" | "ML_KEM_768" => Asset("ML-KEM-768", KeyAgreement),
        "ML-KEM-1024" | "MLKEM1024" | "ML_KEM_1024" => Asset("ML-KEM-1024", KeyAgreement),
        "ML-DSA" | "MLDSA" => Asset("ML-DSA", Signature),
        "ML-DSA-44" | "ML_DSA_44" | "MLDSA44" => Asset("ML-DSA-44", Signature),
        "ML-DSA-65" | "ML_DSA_65" | "MLDSA65" => Asset("ML-DSA-65", Signature),
        "ML-DSA-87" | "ML_DSA_87" | "MLDSA87" => Asset("ML-DSA-87", Signature),
        "SLH-DSA" | "SLHDSA" => Asset("SLH-DSA", Signature),
        "SLH-DSA-SHA2-128S" => Asset("SLH-DSA-SHA2-128s", Signature),
        "SLH-DSA-SHA2-128F" => Asset("SLH-DSA-SHA2-128f", Signature),
        "SLH-DSA-SHA2-192S" => Asset("SLH-DSA-SHA2-192s", Signature),
        "SLH-DSA-SHA2-192F" => Asset("SLH-DSA-SHA2-192f", Signature),
        "SLH-DSA-SHA2-256S" => Asset("SLH-DSA-SHA2-256s", Signature),
        "SLH-DSA-SHA2-256F" => Asset("SLH-DSA-SHA2-256f", Signature),
        "SLH-DSA-SHAKE-128S" => Asset("SLH-DSA-SHAKE-128s", Signature),
        "SLH-DSA-SHAKE-128F" => Asset("SLH-DSA-SHAKE-128f", Signature),
        "SLH-DSA-SHAKE-192S" => Asset("SLH-DSA-SHAKE-192s", Signature),
        "SLH-DSA-SHAKE-192F" => Asset("SLH-DSA-SHAKE-192f", Signature),
        "SLH-DSA-SHAKE-256S" => Asset("SLH-DSA-SHAKE-256s", Signature),
        "SLH-DSA-SHAKE-256F" => Asset("SLH-DSA-SHAKE-256f", Signature),
        "SLH-DSA-128S" => Asset("SLH-DSA-128s", Signature),
        "SLH-DSA-128F" => Asset("SLH-DSA-128f", Signature),
        "SLH-DSA-192S" => Asset("SLH-DSA-192s", Signature),
        "SLH-DSA-192F" => Asset("SLH-DSA-192f", Signature),
        "SLH-DSA-256S" => Asset("SLH-DSA-256s", Signature),
        "SLH-DSA-256F" => Asset("SLH-DSA-256f", Signature),
        "LMS" | "HSS" | "LMS-SHA256" => Asset("LMS", Signature),
        "XMSS" | "XMSSMT" => Asset("XMSS", Signature),
        // Hybrid Post-Quantum Key Establishment (TLS 1.3 & OpenSSH)
        "X25519MLKEM768" | "X25519_MLKEM768" => Asset("X25519MLKEM768", KeyAgreement),
        "MLKEM768X25519-SHA256" => Asset("mlkem768x25519-sha256", KeyAgreement),
        "SECP256R1MLKEM768" | "P256_MLKEM768" => Asset("SecP256r1MLKEM768", KeyAgreement),
        "SECP384R1MLKEM1024" | "P384_MLKEM1024" => Asset("SecP384r1MLKEM1024", KeyAgreement),
        "SNTRUP761X25519-SHA512" | "SNTRUP761X25519-SHA512@OPENSSH.COM" => {
            Asset("sntrup761x25519", KeyAgreement)
        }
        // Pre-standard Post-Quantum variants
        "KYBER512"
        | "KYBER768"
        | "KYBER1024"
        | "KYBER-512"
        | "KYBER-768"
        | "KYBER-1024"
        | "X25519KYBER768"
        | "X25519KYBER768DRAFT00" => Asset("Kyber", KeyAgreement),
        "DILITHIUM2" | "DILITHIUM3" | "DILITHIUM5" | "DILITHIUM-2" | "DILITHIUM-3"
        | "DILITHIUM-5" => Asset("Dilithium", Signature),
        "FALCON-512" | "FALCON-1024" | "FALCON512" | "FALCON1024" => Asset("Falcon", Signature),
        "SPHINCS+"
        | "SPHINCS-SHA2-128S-SIMPLE"
        | "SPHINCS-SHA2-128F-SIMPLE"
        | "SPHINCS-SHA2-256S-SIMPLE"
        | "SPHINCS-SHA2-256F-SIMPLE" => Asset("SPHINCS+", Signature),
        // Symmetric ciphers (modern & legacy)
        "AES"
        | "AES-GCM"
        | "AES-CBC"
        | "AES-CTR"
        | "AES-KW"
        | "AES-ECB"
        | "AES/GCM/NOPADDING"
        | "AES/CBC/PKCS5PADDING"
        | "AES/CBC/NOPADDING"
        | "AES/ECB/PKCS5PADDING" => Asset("AES", Symmetric),
        "AES128"
        | "AES-128"
        | "AES-128-GCM"
        | "AES-128-CBC"
        | "AES-128-CTR"
        | "AES-128-ECB"
        | "AES128-GCM@OPENSSH.COM"
        | "AES128-CTR"
        | "AES128-CBC"
        | "AES128-GCM96" => Asset("AES-128", Symmetric),
        "AES192" | "AES-192" | "AES-192-GCM" | "AES-192-CBC" | "AES-192-CTR" | "AES192-CTR" => {
            Asset("AES-192", Symmetric)
        }
        "AES256"
        | "AES-256"
        | "AES-256-GCM"
        | "AES-256-CBC"
        | "AES-256-CTR"
        | "AES-256-ECB"
        | "AES256-GCM@OPENSSH.COM"
        | "AES256-CTR"
        | "AES256-CBC"
        | "AES256-GCM96"
        | "GOOGLE_SYMMETRIC_ENCRYPTION" => Asset("AES-256", Symmetric),
        "CHACHA20" => Asset("ChaCha20", Symmetric),
        "CHACHA20-POLY1305" | "CHACHA20-POLY1305@OPENSSH.COM" => {
            Asset("ChaCha20-Poly1305", Symmetric)
        }
        "DES" | "DES-CBC" | "DES-ECB" => Asset("DES", Symmetric),
        "3DES" | "DES3" | "DES-EDE3" | "DES-EDE3-CBC" | "3DES-CBC" | "DESEDE" | "TRIPLEDES" => {
            Asset("3DES", Symmetric)
        }
        "RC4" | "ARCFOUR" | "ARCFOUR128" | "ARCFOUR256" => Asset("RC4", Symmetric),
        "RC2" | "RC2-CBC" => Asset("RC2", Symmetric),
        "BLOWFISH" | "BF-CBC" => Asset("Blowfish", Symmetric),
        // Hashes
        "MD5" => Asset("MD5", Hash),
        "SHA1" | "SHA-1" => Asset("SHA-1", Hash),
        "SHA256" | "SHA-256" => Asset("SHA-256", Hash),
        "SHA384" | "SHA-384" => Asset("SHA-384", Hash),
        "SHA512" | "SHA-512" => Asset("SHA-512", Hash),
        "SHA3-256" | "SHA3_256" => Asset("SHA3-256", Hash),
        "SHA3-384" | "SHA3_384" => Asset("SHA3-384", Hash),
        "SHA3-512" | "SHA3_512" => Asset("SHA3-512", Hash),
        "BLAKE2B" => Asset("BLAKE2b", Hash),
        "BLAKE2S" => Asset("BLAKE2s", Hash),
        "BLAKE3" => Asset("BLAKE3", Hash),
        // MACs
        "HMAC" => Asset("HMAC", Mac),
        "HMACSHA1" | "HMAC-SHA1" | "HMAC-SHA-1" => Asset("HMAC-SHA-1", Mac),
        "HMACSHA224" | "HMAC-SHA224" | "HMAC-SHA-224" => Asset("HMAC-SHA-224", Mac),
        "HMACSHA256"
        | "HMAC-SHA256"
        | "HMAC-SHA-256"
        | "HMAC-SHA2-256"
        | "HMAC-SHA2-256-ETM@OPENSSH.COM" => Asset("HMAC-SHA-256", Mac),
        "HMACSHA384" | "HMAC-SHA384" | "HMAC-SHA-384" => Asset("HMAC-SHA-384", Mac),
        "HMACSHA512"
        | "HMAC-SHA512"
        | "HMAC-SHA-512"
        | "HMAC-SHA2-512"
        | "HMAC-SHA2-512-ETM@OPENSSH.COM" => Asset("HMAC-SHA-512", Mac),
        // KDFs
        "PBKDF2" | "PBKDF2WITHHMACSHA1" | "PBKDF2WITHHMACSHA256" | "PBKDF2WITHHMACSHA512" => {
            Asset("PBKDF2", Kdf)
        }
        "HKDF" | "HKDF-SHA256" | "HKDF-SHA384" | "HKDF-SHA512" => Asset("HKDF", Kdf),
        "SCRYPT" => Asset("scrypt", Kdf),
        "ARGON2" | "ARGON2ID" | "ARGON2I" | "ARGON2D" => Asset("Argon2", Kdf),
        "BCRYPT" => Asset("bcrypt", Kdf),
        // Protocols
        "SSLV3" | "SSL3" | "SSL3.0" | "SSL_3_0" => Asset("SSL 3.0", Protocol),
        "TLS1" | "TLSV1" | "TLS1_0" | "TLS_1_0" | "TLS1.0" | "TLSV1.0" | "TLSV1_0"
        | "TLS1_0_2016" | "TLSV1_2016" | "VERSIONTLS10" | "TLS10" => Asset("TLS 1.0", Protocol),
        "TLS1_1" | "TLS_1_1" | "TLS1.1" | "TLSV1.1" | "TLSV1_1" | "TLSV1.1_2016"
        | "VERSIONTLS11" | "TLS11" => Asset("TLS 1.1", Protocol),
        "TLS1_2" | "TLS_1_2" | "TLS1.2" | "TLSV1.2" | "TLSV1_2" | "TLSV1.2_2018"
        | "TLSV1.2_2019" | "TLSV1.2_2021" | "TLSV1.2_2025" | "VERSIONTLS12" | "TLS12" => {
            Asset("TLS 1.2", Protocol)
        }
        "TLS1_3" | "TLS_1_3" | "TLS1.3" | "TLSV1.3" | "TLSV1_3" | "TLSV1.3_2025"
        | "VERSIONTLS13" | "TLS13" => Asset("TLS 1.3", Protocol),
        _ => return None,
    })
}

/// Parse Java/Kotlin/Scala JCA Cipher transformation strings (`ALG/MODE/PADDING`).
pub(super) fn jca_transformation(value: &str) -> Option<Asset> {
    if let Some(asset) = literal(value).filter(|a| matches!(a.1, Symmetric | PublicKeyEncryption)) {
        return Some(asset);
    }
    if value.len() > 160 {
        return None;
    }
    let alg = value.split('/').next()?.trim();
    match alg.to_ascii_uppercase().as_str() {
        "RSA" => Some(Asset("RSA", PublicKeyEncryption)),
        "AES" | "AESWRAP" => Some(Asset("AES", Symmetric)),
        "DESEDE" | "DESEDEWRAP" => Some(Asset("3DES", Symmetric)),
        "DES" => Some(Asset("DES", Symmetric)),
        "RC4" | "ARCFOUR" => Some(Asset("RC4", Symmetric)),
        "RC2" => Some(Asset("RC2", Symmetric)),
        "BLOWFISH" => Some(Asset("Blowfish", Symmetric)),
        "CHACHA20" => Some(Asset("ChaCha20", Symmetric)),
        "CHACHA20-POLY1305" => Some(Asset("ChaCha20-Poly1305", Symmetric)),
        "ECIES" => Some(Asset("ECDH", KeyAgreement)),
        _ => None,
    }
}

/// JWS signing and verification algorithms accepted by the JWT APIs we inspect.
pub(super) fn jwt_algorithm(value: &str) -> Option<Asset> {
    Some(match value {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => Asset("RSA", Signature),
        "ES256" | "ES384" | "ES512" | "ES256K" => Asset("ECDSA", Signature),
        "EdDSA" => Asset("EdDSA", Signature),
        "HS256" => Asset("HMAC-SHA-256", Mac),
        "HS384" => Asset("HMAC-SHA-384", Mac),
        "HS512" => Asset("HMAC-SHA-512", Mac),
        _ => return None,
    })
}

/// Decode known AWS ELB/ALB security policy names to minimum TLS version and PQ support.
pub(super) fn aws_elb_policy(policy: &str) -> Vec<Asset> {
    // Versioned selections from AWS's ALB protocol and key-exchange group
    // tables. An unknown or future policy needs provider-side verification.
    // https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
    let Some(policy) = policy.strip_prefix("ELBSecurityPolicy-") else {
        return vec![unresolved(Protocol)];
    };
    let (minimum, hybrid) = match policy {
        "TLS13-1-3-2021-06" => ("TLS 1.3", false),
        "TLS13-1-3-PQ-2025-09" => ("TLS 1.3", true),
        "TLS13-1-2-2021-06"
        | "TLS13-1-2-Res-2021-06"
        | "TLS13-1-2-Ext1-2021-06"
        | "TLS13-1-2-Ext2-2021-06"
        | "TLS-1-2-Ext-2018-06"
        | "TLS-1-2-2017-01"
        | "TLS13-1-2-FIPS-2023-04" => ("TLS 1.2", false),
        "TLS13-1-2-PQ-2025-09"
        | "TLS13-1-2-Res-PQ-2025-09"
        | "TLS13-1-2-Ext1-PQ-2025-09"
        | "TLS13-1-2-Ext2-PQ-2025-09"
        | "TLS13-1-2-FIPS-PQ-2025-09" => ("TLS 1.2", true),
        "TLS13-1-1-2021-06" | "TLS-1-1-2017-01" => ("TLS 1.1", false),
        "TLS13-1-0-2021-06" | "2016-08" => ("TLS 1.0", false),
        "TLS13-1-0-PQ-2025-09" => ("TLS 1.0", true),
        _ => return vec![unresolved(Protocol)],
    };
    let mut assets = vec![Asset(minimum, Protocol)];
    if hybrid {
        assets.extend([
            Asset("X25519MLKEM768", KeyAgreement),
            Asset("SecP256r1MLKEM768", KeyAgreement),
            Asset("SecP384r1MLKEM1024", KeyAgreement),
        ]);
    }
    assets
}

// Only accept key specifications from the provider's own namespace.
// SYMMETRIC_DEFAULT is region-dependent.
pub(super) fn aws_kms(spec: &str, usage: Option<&str>) -> Asset {
    match spec {
        "RSA_2048" | "RSA_3072" | "RSA_4096" => Asset(
            "RSA",
            match usage {
                Some("SIGN_VERIFY") => Signature,
                Some("ENCRYPT_DECRYPT") => PublicKeyEncryption,
                _ => PublicKey,
            },
        ),
        "ECC_NIST_P256" | "ECC_NIST_P384" | "ECC_NIST_P521" | "ECC_SECG_P256K1" => match usage {
            Some("SIGN_VERIFY") => Asset("ECDSA", Signature),
            Some("KEY_AGREEMENT") => Asset("ECDH", KeyAgreement),
            _ => Asset("EC", PublicKey),
        },
        "ECC_NIST_EDWARDS25519"
        | "ML_DSA_44"
        | "ML_DSA_65"
        | "ML_DSA_87"
        | "ML_KEM_512"
        | "ML_KEM_768"
        | "ML_KEM_1024" => literal(spec).unwrap_or_else(|| unresolved(Unknown)),
        "HMAC_224" => Asset("HMAC-SHA-224", Mac),
        "HMAC_256" => Asset("HMAC-SHA-256", Mac),
        "HMAC_384" => Asset("HMAC-SHA-384", Mac),
        "HMAC_512" => Asset("HMAC-SHA-512", Mac),
        "SYMMETRIC_DEFAULT" => unresolved(Symmetric),
        _ => unresolved(Unknown),
    }
}

pub(super) fn google_kms(spec: &str) -> Asset {
    match spec {
        "RSA_DECRYPT_OAEP_2048_SHA256"
        | "RSA_DECRYPT_OAEP_3072_SHA256"
        | "RSA_DECRYPT_OAEP_4096_SHA256"
        | "RSA_DECRYPT_OAEP_4096_SHA512"
        | "RSA_DECRYPT_OAEP_2048_SHA1"
        | "RSA_DECRYPT_OAEP_3072_SHA1"
        | "RSA_DECRYPT_OAEP_4096_SHA1" => Asset("RSA", PublicKeyEncryption),
        "RSA_SIGN_PSS_2048_SHA256"
        | "RSA_SIGN_PSS_3072_SHA256"
        | "RSA_SIGN_PSS_4096_SHA256"
        | "RSA_SIGN_PSS_4096_SHA512"
        | "RSA_SIGN_PKCS1_2048_SHA256"
        | "RSA_SIGN_PKCS1_3072_SHA256"
        | "RSA_SIGN_PKCS1_4096_SHA256"
        | "RSA_SIGN_PKCS1_4096_SHA512"
        | "RSA_SIGN_RAW_PKCS1_2048"
        | "RSA_SIGN_RAW_PKCS1_3072"
        | "RSA_SIGN_RAW_PKCS1_4096" => Asset("RSA", Signature),
        "EC_SIGN_P256_SHA256" | "EC_SIGN_P384_SHA384" | "EC_SIGN_SECP256K1_SHA256" => {
            Asset("ECDSA", Signature)
        }
        "EC_SIGN_ED25519" => Asset("Ed25519", Signature),
        "KEM_ECDH_P256" | "KEM_ECDH_P384" => Asset("ECDH", KeyAgreement),
        "ML_KEM_768" => Asset("ML-KEM-768", KeyAgreement),
        "ML_KEM_1024" => Asset("ML-KEM-1024", KeyAgreement),
        "PQ_SIGN_ML_DSA_44" | "PQ_SIGN_ML_DSA_44_EXTERNAL_MU" => Asset("ML-DSA-44", Signature),
        "PQ_SIGN_ML_DSA_65" | "PQ_SIGN_ML_DSA_65_EXTERNAL_MU" => Asset("ML-DSA-65", Signature),
        "PQ_SIGN_ML_DSA_87" | "PQ_SIGN_ML_DSA_87_EXTERNAL_MU" => Asset("ML-DSA-87", Signature),
        // The Cloud KMS pre-hash mode has its own NIST signature OID.
        "PQ_SIGN_SLH_DSA_SHA2_128S" => Asset("SLH-DSA-SHA2-128s", Signature),
        "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256" => {
            Asset("HashSLH-DSA-SHA2-128s-with-SHA256", Signature)
        }
        "AES_128_GCM" | "AES_128_CBC" | "AES_128_CTR" => Asset("AES-128", Symmetric),
        "AES_256_GCM"
        | "AES_256_CBC"
        | "AES_256_CTR"
        | "AES_256_KWP"
        | "GOOGLE_SYMMETRIC_ENCRYPTION" => Asset("AES-256", Symmetric),
        "HMAC_SHA224" => Asset("HMAC-SHA-224", Mac),
        "HMAC_SHA256" => Asset("HMAC-SHA-256", Mac),
        "HMAC_SHA384" => Asset("HMAC-SHA-384", Mac),
        "HMAC_SHA512" => Asset("HMAC-SHA-512", Mac),
        "EXTERNAL_SYMMETRIC_ENCRYPTION" => unresolved(Symmetric),
        _ => unresolved(Unknown),
    }
}

pub(super) fn unresolved(purpose: CryptoPurpose) -> Asset {
    Asset("Unresolved", purpose)
}
