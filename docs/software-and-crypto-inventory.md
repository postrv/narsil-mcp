# Inventorying software and cryptography

Start the native server with a repository and the `security-focused` or `full` preset. The three inventory tools read local files on each call. They work offline and do not run project builds or package managers.

```sh
narsil-mcp --repos /work/shop --preset security-focused
```

Use the name returned by `list_repos` for `repo`. These are MCP `tools/call` parameters for a repository named `shop`.

```json
{"name":"generate_sbom","arguments":{"repo":"shop","format":"cyclonedx"}}
```

```json
{"name":"generate_cbom","arguments":{"repo":"shop","compact":true}}
```

```json
{"name":"prioritize_pqc_migration","arguments":{"repo":"shop"}}
```

The SBOM tool keeps its 1.8.0 response envelope. The JSON document is inside the Markdown code fence in `result.content[0].text`. For either cryptography tool, parse that text directly as JSON. All three support `compact: true`. On the two cryptography tools, `exclude_tests` defaults to `true`. Set it to `false` to include recognized test paths and inline Rust test modules.

## Software inventory

`generate_sbom` recursively discovers manifests and lockfiles across 14 package ecosystems.

| Ecosystem | Inputs | Evidence |
| --- | --- | --- |
| Rust (Cargo) | `Cargo.toml`, `Cargo.lock` | Package declarations, resolved packages, SHA-256 checksums and Cargo workspace membership |
| JavaScript / TypeScript (npm) | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, v6/v9 `pnpm-lock.yaml`, Classic and Berry `yarn.lock`, `bun.lock` | Declarations, locked packages, supported artifact checksums, npm workspace links and pnpm importers |
| Python (PyPI) | `requirements.txt`, `pyproject.toml` (PEP 621, PEP 735 `[dependency-groups]`, Poetry), `uv.lock`, `poetry.lock`, `Pipfile`, `Pipfile.lock` | Listed requirements, static declarations or locked packages. Hashes for alternative wheels and source archives are omitted when the chosen artifact is unknown. |
| Go | `go.mod` | Listed module requirements, including indirect declarations |
| Java / Kotlin / Groovy / Scala (Maven & Gradle) | `pom.xml`, `gradle.lockfile`, `libs.versions.toml`, `build.gradle`, `build.gradle.kts` | Direct Maven dependencies (with local property and `dependencyManagement` version resolution), Gradle lockfiles, version catalogs and static script coordinates |
| .NET (NuGet) | `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`, `packages.lock.json` | NuGet references and locked versions by target framework |
| PHP (Composer) | `composer.json`, `composer.lock` | Composer package requirements and locked packages |
| Ruby (RubyGems) | `Gemfile`, `Gemfile.lock` | Bundler declarations and locked specifications |
| Swift (SwiftPM) | `Package.resolved` (v1/v2/v3), `Package.swift` | Pinned Swift package versions/revisions and literal package declarations |
| Dart / Flutter (Pub) | `pubspec.lock`, `pubspec.yaml` | Resolved hosted Pub packages and declared dependencies |
| Elixir / Erlang (Hex) | `mix.lock` | Resolved Hex packages and whole-archive SHA-256 digests where supplied |
| iOS / macOS (CocoaPods) | `Podfile.lock` | Resolved pod specifications |
| C / C++ (Conan) | `conan.lock` (v1 & v2) | Resolved Conan package references, including recorded user, channel and revision |
| C / C++ (vcpkg) | `vcpkg.json` | Declared vcpkg dependencies |

Nested applications can resolve different versions of the same package. Each component retains its supporting manifest paths. Lockfile evidence applies within its resolver and workspace. Unmatched declarations stay visible when a lockfile is stale. Non-registry or unsupported records can produce coverage gaps. A version constraint from a declaration can describe several possible installations, so its package URL omits the version. A parsed manifest with zero dependencies is recorded as inspected. Static discovery cannot resolve Maven parent POMs, MSBuild imports, Go `replace` directives, Gradle plugins/BOMs, or deployment-specific environments. Use a package manager's resolved build graph when you need dependency edges or an inventory of shipped binaries.

| Format | Where to find coverage and provenance |
| --- | --- |
| `cyclonedx` (1.5, default) | `metadata.properties` lists parsed manifests and gaps. Component properties record `narsil:manifest` and any `narsil:declared-version`. |
| `spdx` (2.3 JSON) | The document comment contains the inventory coverage. Package comments carry the supporting paths and declaration details. Checksums map `SHA-256`, `SHA-384`, and `SHA-512` to SPDX algorithm names. |
| `json` | `coverage.manifests`, `coverage.gaps`, and each component's `manifests` and `locked` fields. |

## Cryptography inventory

`generate_cbom` returns a CycloneDX 1.6 JSON bill of materials. Use `components[].bom-ref` to join it to `actions[].bom_ref` in the migration report for the same checkout. Algorithm components record the supported primitive, parameter set and functions. A registered OID or NIST quantum security level appears only when the evidence supports that attribution. Hybrid groups carry no inferred NIST category. Algorithms and protocols carry occurrence locations, one-based line numbers and detector labels. A file component identifies a setting whose algorithm could not be established. The incomplete composition records the scope of static discovery. [CycloneDX 1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json)

| Layer | What the tools inspect |
| --- | --- |
| Application source and shell | Selected API calls in **C, C++, C#, Dart, Elixir, Go, Java, JavaScript, TypeScript, Kotlin, PHP, Python, Ruby, Rust, Scala, Swift, Zig**, plus **Bash/Zsh** scripts. Covers classical asymmetric, symmetric (including weak DES/3DES/RC4/RC2/Blowfish), hashes, HMAC, KDFs (PBKDF2, HKDF, scrypt, Argon2, bcrypt), TLS settings, JWT/JOSE selectors, standardized NIST PQC (ML-KEM, ML-DSA, SLH-DSA), hybrid PQ (X25519MLKEM768), and pre-standard PQC (Kyber, Dilithium, Falcon, SPHINCS+). |
| Infrastructure as Code | Selected Terraform HCL and JSON resources for AWS KMS, ACM, ACM PCA, load balancers and API Gateway, Google Cloud KMS and Private CA, Azure Key Vault, Vault and the TLS provider. Selected CloudFormation KMS, ACM, listener and API Gateway properties. Azure Bicep key types and TLS settings. Kubernetes cert-manager and Traefik resources, Ingress NGINX annotations, TLS version fields and Envoy curve preferences. Dockerfile shell-form `RUN` commands. |
| Server, proxy & transport configs | **Nginx** (`ssl_protocols`, `ssl_ecdh_curve`), **Apache** (`SSLProtocol`), **HAProxy** (`ssl-min-ver`, `ssl-default-bind-curves`), **OpenSSH** (`sshd_config`, `ssh_config`: `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `Ciphers`, `MACs`), **OpenSSL** (`openssl.cnf`: `MinProtocol`, `Groups`, `Curves`), **Caddy** (`Caddyfile` `protocols`). |
| Dependencies | Known cryptographic package coordinates across all 14 supported package ecosystems (e.g. `ring`, `rustls`, `aws-lc-rs`, `openssl`, `BouncyCastle`, `tink`, `cryptography`, `jose`, `@noble/post-quantum`, `swift-crypto`, `libsodium`, `mbedtls`, `wolfssl`, `liboqs`). Known draft-only packages such as `pqcrypto-kyber` and `pqcrypto-dilithium` receive Priority 2. Libraries offering multiple algorithm generations require version and use-site verification. |
| Certificates & public keys | Checked-in PEM-encoded public X.509 certificates (`.pem`, `.crt`, `.cer`) with distinct subject public-key and issuer signature OIDs (including RSA, ECDSA, Ed25519/Ed448, SHA-3, ML-KEM, ML-DSA, SLH-DSA, and LMS/HSS), plus OpenSSH public keys (`.pub`). Reads up to 256 certificate blocks per file, each up to 256 KiB, or 1,024 OpenSSH records with a 64 KiB limit per encoded key. A decoded SSH public key links to its algorithm. Private key bytes, public key blobs, subjects, comments, and SANs are never exported. |

For example, a Terraform `aws_kms_key` declaring `RSA_3072` with `key_usage = "SIGN_VERIFY"` supplies evidence for an RSA signing migration. An Azure Key Vault RSA key with `key_opts = ["wrapKey", "unwrapKey"]` identifies Priority 1 public-key encryption. An AWS ALB `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"` or Nginx `ssl_ecdh_curve X25519MLKEM768` identifies a configured hybrid group. Deployment evidence is needed to establish what clients negotiate. A library in a lockfile supplies evidence for asking its owner where that version is deployed.

Google Cloud KMS exposes both pure SLH-DSA and a SHA-256 pre-hash signing mode for the same `SHA2-128s` parameter set. If Terraform declares both, the CBOM reports two algorithms with distinct OIDs. Each has its own evidence link in the migration report. [Cloud KMS algorithms](https://docs.cloud.google.com/kms/docs/algorithms) · [NIST algorithm register](https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration)

The scan recognizes selected APIs and configuration shapes. Wrappers, aliases, runtime negotiation, provider-managed defaults, external certificates and uninspected binaries can require further evidence. Check `metadata.properties` entries named `narsil:crypto:files-scanned` and `narsil:crypto:coverage`, or the migration report's `files_scanned`, `summary` and `coverage`, before interpreting an empty result. Reports contain paths and labels, so treat them as repository metadata when sharing.

## Working the migration queue

`prioritize_pqc_migration` returns a `summary` block (`priority_1`, `priority_2`, `priority_3`, `total_actions`, `inventory_only`, `libraries_to_verify`, `pqc_observed_assets`, `unresolved_items`), ordered `actions`, and `inventory_only` items. The PQC count describes distinct standardized or hybrid algorithm assets observed in the scan.

| Priority | Evidence | First decision |
| --- | --- | --- |
| 1 | Classical key establishment or public-key encryption (harvest-now, decrypt-later exposure), and signatures at possible firmware, boot or hardware trust anchors | Confirm data retention, exposure and verifier lifetime. Identify peers and hardware that must move together. For key establishment, test a compatible ML-KEM profile. For firmware, verify that the signing and update path supports the applicable signature profile. |
| 2 | Other classical signatures, public keys with an unresolved operational role, pre-standard PQC algorithms or libraries (Kyber, Dilithium, Falcon, SPHINCS+), and deprecated protocols (`SSL 3.0`, `TLS 1.0`, `TLS 1.1`) | Trace signers, verifiers and endpoints. Upgrade legacy SSL/TLS to TLS 1.3 (required for hybrid ML-KEM), replace pre-standard drafts with FIPS 203/204/205, and validate certificate chains and rollover. |
| 3 | Unresolved settings, TLS 1.2/1.3 transport policies and general cryptographic libraries | Ask the owner or provider for effective settings, deployed versions, negotiated groups (`X25519MLKEM768`), and a representative handshake or deployment inventory. |

Each action carries its rationale, recommendation and evidence. `inventory_only` preserves symmetric ciphers (including classical weak ciphers like DES/3DES/RC4/RC2/Blowfish flagged as `review-weak-cipher`), legacy hashes (`MD5`/`SHA-1` flagged as `review-legacy-hash`), modern hashes, MACs, KDFs, X.509 certificates, and observed standardized or hybrid PQ algorithms (`verify-standardized-pqc`, `verify-hybrid-pqc`) for parameter or implementation review (for example verifying AES-256 and SHA-384/SHA-512 for CNSA 2.0). Matching a PQ algorithm name cannot establish the security of a complete service. Reorder actions using business impact, information lifetime and the difficulty of updating deployed clients.

NIST distinguishes ML-KEM (FIPS 203) for key establishment from ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures, alongside SP 800-208 stateful hash-based signatures (LMS/XMSS) for firmware. Its December 2026 statement calls for accelerating high-risk migrations while it reassesses timelines. NSA's December advisory addresses National Security Systems and specifically calls out firmware and hardware trust anchors. These inputs inform triage. The generated priorities are engineering defaults, and applicable deadlines depend on the system and governing profile. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [NIST December statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) · [NSA advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

## Discovery limits

The inventories honor ignore files, including `.gitignore` and `.narsilignore`, and skip symlinks, vendor trees, generated bundles and hidden directories except `.github`, `.gitlab`, `.circleci` and repository-local `.ssh`. Only `config` and public `*.pub` files directly inside `.ssh` are eligible. Terraform module caches and state files are outside the scan. The default per-file size limit is 1 MiB. `NARSIL_MAX_FILE_SIZE` changes it. `NARSIL_MAX_INDEX_FILES` bounds walk entries and occurrences (default 50,000). The repository pass also limits package-manifest parsing to 64 MiB (Cargo workspace membership inspection has a separate 16 MiB budget) and cryptographic source/configuration input to 256 MiB. Coverage notes identify read failures, truncation, and recognized manifests the parser could not interpret. Use these notes to decide which inputs to inventory separately.
