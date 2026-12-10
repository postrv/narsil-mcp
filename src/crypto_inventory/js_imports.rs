//! Resolve conventional Web Crypto globals and common top-level Node.js / PQC imports.
//! Names from unrelated imports are excluded even when they shadow `crypto`.
use super::{algorithms::literal, text, unquote, Asset, CryptoPurpose::*, Syntax};
use std::collections::HashMap;
use tree_sitter::{Node, Tree};

#[derive(Clone, Copy)]
enum Binding<'a> {
    NodeCrypto(&'a str),
    NoblePqc(&'a str),
    Jwt(&'a str),
    Shadowed,
}

#[derive(Default)]
pub(super) struct Imports<'a> {
    bindings: HashMap<&'a str, Binding<'a>>,
}

impl<'a> Imports<'a> {
    pub(super) fn new(syntax: Syntax, tree: &Tree, source: &'a str) -> Self {
        let mut result = Self::default();
        if !matches!(syntax, Syntax::Js | Syntax::Ts | Syntax::Tsx) {
            return result;
        }
        let mut cursor = tree.walk();
        for item in tree.root_node().named_children(&mut cursor) {
            match item.kind() {
                "import_statement" => result.esm(item, source),
                "lexical_declaration" | "variable_declaration" => {
                    for binding in item.named_children(&mut item.walk()) {
                        result.commonjs(binding, source);
                    }
                }
                _ => {}
            }
        }
        result
    }

    fn classify_module(module: &str) -> Option<fn(&'a str) -> Binding<'a>> {
        if matches!(module, "node:crypto" | "crypto") {
            Some(Binding::NodeCrypto)
        } else if module == "@noble/post-quantum" || module.starts_with("@noble/post-quantum/") {
            Some(Binding::NoblePqc)
        } else if module == "jsonwebtoken" {
            Some(Binding::Jwt)
        } else {
            None
        }
    }

    fn esm(&mut self, item: Node<'_>, source: &'a str) {
        let Some(module) = item
            .child_by_field_name("source")
            .and_then(|n| unquote(text(n, source)))
        else {
            return;
        };
        let ctor = Self::classify_module(module);
        let Some(clause) = item.named_child(0).filter(|n| n.kind() == "import_clause") else {
            return;
        };
        for spec in clause.named_children(&mut clause.walk()) {
            match spec.kind() {
                "identifier" => {
                    self.bindings.insert(
                        text(spec, source),
                        ctor.map_or(Binding::Shadowed, |c| c("")),
                    );
                }
                "namespace_import" => {
                    if let Some(id) = spec.named_child(0) {
                        self.bindings
                            .insert(text(id, source), ctor.map_or(Binding::Shadowed, |c| c("")));
                    }
                }
                "named_imports" => {
                    for named in spec.named_children(&mut spec.walk()) {
                        if let Some(name) = named.child_by_field_name("name") {
                            let alias = named.child_by_field_name("alias").unwrap_or(name);
                            self.bindings.insert(
                                text(alias, source),
                                ctor.map_or(Binding::Shadowed, |c| c(text(name, source))),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn commonjs(&mut self, binding: Node<'_>, source: &'a str) {
        let Some(name) = binding.child_by_field_name("name") else {
            return;
        };
        let Some(call) = binding.child_by_field_name("value") else {
            return;
        };
        let module = call
            .child_by_field_name("arguments")
            .and_then(|n| n.named_child(0))
            .and_then(|n| unquote(text(n, source)));
        let ctor = if call
            .child_by_field_name("function")
            .is_some_and(|n| text(n, source) == "require")
        {
            module.and_then(Self::classify_module)
        } else {
            None
        };
        if name.kind() == "identifier" {
            self.bindings.insert(
                text(name, source),
                ctor.map_or(Binding::Shadowed, |c| c("")),
            );
        } else if name.kind() == "object_pattern" {
            for field in name.named_children(&mut name.walk()) {
                let names = match field.kind() {
                    "pair_pattern" => field
                        .child_by_field_name("key")
                        .zip(field.child_by_field_name("value")),
                    "shorthand_property_identifier_pattern" => Some((field, field)),
                    _ => None,
                };
                if let Some((key, alias)) = names {
                    self.bindings.insert(
                        text(alias, source),
                        ctor.map_or(Binding::Shadowed, |c| c(text(key, source))),
                    );
                }
            }
        }
    }

    pub(super) fn noble_algorithm(&self, callee: &str) -> Option<Asset> {
        let (binding, method) = callee.split_once('.')?;
        let (symbol, operation) = match self.bindings.get(binding)? {
            Binding::NoblePqc("") => method.split_once('.')?,
            Binding::NoblePqc(sym) => (*sym, method),
            _ => return None,
        };
        if symbol.len() > 40 {
            return None;
        }
        let name = symbol.to_ascii_uppercase().replace('_', "-");
        let (asset, valid) = if let Some(set) = name.strip_prefix("ML-KEM") {
            (
                literal(&format!("ML-KEM-{set}"))?,
                matches!(operation, "keygen" | "encapsulate" | "decapsulate"),
            )
        } else if let Some(set) = name.strip_prefix("ML-DSA") {
            (
                literal(&format!("ML-DSA-{set}"))?,
                matches!(operation, "keygen" | "sign" | "verify" | "getPublicKey"),
            )
        } else {
            (
                literal(&name).filter(|a| name.starts_with("SLH-DSA-") && a.1 == Signature)?,
                matches!(operation, "keygen" | "sign" | "verify" | "getPublicKey"),
            )
        };
        valid.then_some(asset)
    }

    pub(super) fn resolve<'b>(&'b self, callee: &'b str) -> Option<&'b str> {
        if let Some((name, method)) = callee.split_once('.') {
            return match self.bindings.get(name) {
                Some(Binding::NodeCrypto("")) => {
                    Some(method.strip_prefix("webcrypto.").unwrap_or(method))
                }
                Some(Binding::NodeCrypto("webcrypto")) => Some(method),
                Some(Binding::NodeCrypto("subtle")) => Some(callee),
                Some(Binding::Jwt("")) if matches!(method, "sign" | "verify") => {
                    Some(if method == "sign" {
                        "jwt.sign"
                    } else {
                        "jwt.verify"
                    })
                }
                None if name == "crypto" => Some(method),
                None if matches!(name, "window" | "globalThis") => method.strip_prefix("crypto."),
                _ => None,
            };
        }
        match self.bindings.get(callee).copied() {
            Some(Binding::NodeCrypto(s)) if !s.is_empty() => Some(s),
            Some(Binding::Jwt("sign")) => Some("jwt.sign"),
            Some(Binding::Jwt("verify")) => Some("jwt.verify"),
            _ => None,
        }
    }
}
