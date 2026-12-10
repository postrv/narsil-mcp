//! Static cryptographic inventory of source calls, certificates, and infrastructure settings.
//!
//! Evidence identifies the API or setting. Values from application code, key
//! material, resource identifiers, and source snippets are never copied into it.

mod algorithms;
pub(crate) mod certificates;
mod configuration;
mod js_imports;
mod server_config;
mod shell;
mod source;

use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;
use tree_sitter::{Language, Node, Parser};

/// The operation identified at a particular use site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoPurpose {
    /// Key agreement or encapsulation.
    KeyAgreement,
    /// Signature creation, verification or a signing key.
    Signature,
    /// Asymmetric encryption or decryption is explicitly selected.
    PublicKeyEncryption,
    /// A parsed public X.509 certificate.
    Certificate,
    /// Asymmetric key without a more specific observed purpose.
    PublicKey,
    /// Symmetric encryption.
    Symmetric,
    /// Message digest.
    Hash,
    /// Keyed message authentication code.
    Mac,
    /// Key derivation or password hashing function.
    Kdf,
    /// Transport protocol setting.
    Protocol,
    /// A crypto setting whose function is unresolved.
    Unknown,
}

/// Location of a cryptographic observation in the application stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoLayer {
    /// A call in application source.
    Source,
    /// A deployment resource declaration.
    Infrastructure,
    /// A transport or service configuration setting.
    Configuration,
}

/// A static, reviewable observation. Multiple uses on different lines remain distinct.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CryptoFinding {
    /// Canonical algorithm family, parameter set or protocol; `Unresolved` for dynamic selectors.
    pub algorithm: &'static str,
    /// Observed operation, independent of deployment assumptions.
    pub purpose: CryptoPurpose,
    /// Repository-relative source location as supplied by the caller.
    pub path: String,
    /// One-based start line of the API call or configuration key.
    pub line: usize,
    /// Zero-based byte offset of the syntax node from the start of the file, when known.
    pub offset: Option<usize>,
    /// Static detector label suitable for reporting without exposing source text.
    pub evidence: &'static str,
    /// Source, infrastructure, or configuration.
    pub layer: CryptoLayer,
}

/// Repository inventory plus scope information supplied by the index.
#[derive(Debug, Default)]
pub struct CryptoInventory {
    /// Observed assets and use sites.
    pub findings: Vec<CryptoFinding>,
    /// Recognized cryptographic libraries declared in dependency manifests.
    pub libraries: Vec<crate::crypto_libraries::CryptoLibrary>,
    /// Number of supported files inspected.
    pub files_scanned: usize,
    /// Incomplete scope or collection details.
    pub coverage: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Bash,
    Rust,
    Python,
    Go,
    Js,
    Ts,
    Tsx,
    Java,
    Kotlin,
    Scala,
    CSharp,
    C,
    Cpp,
    Php,
    Ruby,
    Swift,
    Elixir,
    Dart,
    Zig,
    Hcl,
    TfJson,
    Json,
    Yaml,
}

impl Syntax {
    fn from_path(path: &str) -> Option<Self> {
        if path.ends_with(".tf.json") {
            return Some(Self::TfJson);
        }
        Some(match Path::new(path).extension()?.to_str()? {
            "sh" | "bash" | "zsh" => Self::Bash,
            "rs" => Self::Rust,
            "py" | "pyi" => Self::Python,
            "go" => Self::Go,
            "js" | "mjs" | "cjs" | "jsx" => Self::Js,
            "ts" | "mts" | "cts" => Self::Ts,
            "tsx" => Self::Tsx,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "scala" | "sc" => Self::Scala,
            "cs" => Self::CSharp,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => Self::Cpp,
            "php" | "phtml" => Self::Php,
            "rb" | "rake" | "gemspec" => Self::Ruby,
            "swift" => Self::Swift,
            "ex" | "exs" => Self::Elixir,
            "dart" => Self::Dart,
            "zig" => Self::Zig,
            "tf" | "hcl" => Self::Hcl,
            "json" => Self::Json,
            "yaml" | "yml" => Self::Yaml,
            _ => return None,
        })
    }

    fn language(self) -> Language {
        match self {
            Self::Bash => tree_sitter_bash::LANGUAGE.into(),
            Self::Rust => tree_sitter_rust::LANGUAGE.into(),
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::Js => tree_sitter_javascript::LANGUAGE.into(),
            Self::Ts => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Self::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::Kotlin => tree_sitter_kotlin_sg::LANGUAGE.into(),
            Self::Scala => tree_sitter_scala::LANGUAGE.into(),
            Self::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Self::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            Self::Ruby => tree_sitter_ruby::LANGUAGE.into(),
            Self::Swift => tree_sitter_swift::LANGUAGE.into(),
            Self::Elixir => tree_sitter_elixir::LANGUAGE.into(),
            Self::Dart => tree_sitter_dart_orchard::LANGUAGE.into(),
            Self::Zig => tree_sitter_zig::LANGUAGE.into(),
            Self::Hcl => tree_sitter_hcl::LANGUAGE.into(),
            Self::TfJson | Self::Json => tree_sitter_json::LANGUAGE.into(),
            Self::Yaml => tree_sitter_yaml::LANGUAGE.into(),
        }
    }
}

#[derive(Clone, Copy)]
struct Asset(&'static str, CryptoPurpose);

struct Detection {
    asset: Asset,
    evidence: &'static str,
    layer: CryptoLayer,
}

fn text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.byte_range()).unwrap_or("")
}

// Quoted literals only. Interpolation, expressions, and unknown spellings
// subsequently fail the exact-value lookup.
fn unquote(s: &str) -> Option<&str> {
    for quote in ['"', '\''] {
        if let Some(value) = s.strip_prefix(quote).and_then(|v| v.strip_suffix(quote)) {
            return Some(value);
        }
    }
    None
}

/// Whether the inventory has a grammar and detection rules for this file.
///
/// # Examples
///
/// ```
/// assert!(narsil_mcp::crypto_inventory::supports_path("infra/main.tf"));
/// ```
#[must_use]
pub fn supports_path(path: &str) -> bool {
    is_pem_path(path)
        || is_ssh_pub_path(path)
        || server_config::supports_path(path)
        || Syntax::from_path(path).is_some()
}

fn is_pem_path(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|ext| ext.to_str()),
        Some("pem" | "crt" | "cer")
    )
}

fn is_ssh_pub_path(path: &str) -> bool {
    Path::new(path).extension().and_then(|ext| ext.to_str()) == Some("pub")
}

/// Scan one file, retaining valid syntax surrounding parse errors.
///
/// # Examples
///
/// ```
/// use narsil_mcp::crypto_inventory::scan_file;
/// assert_eq!(scan_file("hash.py", "hashlib.sha256(data)")[0].algorithm, "SHA-256");
/// ```
#[must_use]
pub fn scan_file(path: &str, contents: &str) -> Vec<CryptoFinding> {
    scan_file_checked(path, contents).0
}

/// Scan one file and indicate whether a supported grammar could only parse it partially.
///
/// # Examples
///
/// ```
/// use narsil_mcp::crypto_inventory::scan_file_checked;
/// let (uses, partial) = scan_file_checked("empty.tf", "");
/// assert!(uses.is_empty() && !partial);
/// ```
#[must_use]
pub fn scan_file_checked(path: &str, contents: &str) -> (Vec<CryptoFinding>, bool) {
    if is_pem_path(path) {
        return certificates::scan_pem(path, contents);
    }
    if is_ssh_pub_path(path) {
        return certificates::scan_ssh_pub(path, contents);
    }
    if server_config::supports_path(path) {
        return server_config::scan(path, contents);
    }
    let Some(syntax) = Syntax::from_path(path) else {
        return (Vec::new(), false);
    };
    let mut parser = Parser::new();
    if parser.set_language(&syntax.language()).is_err() {
        return (Vec::new(), true);
    }
    let Some(tree) = parser.parse(contents, None) else {
        return (Vec::new(), true);
    };
    let config = configuration::Context::new(syntax, &tree, contents);
    let js_imports = js_imports::Imports::new(syntax, &tree, contents);
    let mut ring_imports = source::RingImports::default();
    let mut findings = BTreeSet::new();
    let mut detections = Vec::new();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        detections.clear();
        match syntax {
            Syntax::Hcl | Syntax::TfJson | Syntax::Yaml | Syntax::Json => {
                config.detect(syntax, node, contents, &mut detections);
            }
            Syntax::Bash => shell::detect(node, contents, &mut detections),
            _ => source::detect(
                syntax,
                node,
                contents,
                &js_imports,
                &mut ring_imports,
                &mut detections,
            ),
        }
        for d in detections.drain(..) {
            findings.insert(CryptoFinding {
                algorithm: d.asset.0,
                purpose: d.asset.1,
                layer: d.layer,
                evidence: d.evidence,
                path: path.to_owned(),
                line: node.start_position().row + 1,
                offset: Some(node.start_byte()),
            });
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return (findings.into_iter().collect(), tree.root_node().has_error());
            }
        }
    }
}

#[cfg(test)]
mod tests;
