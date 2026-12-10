//! Resource- and field-scoped crypto observations in Terraform, CloudFormation,
//! Kubernetes (cert-manager, Istio, Traefik, Ingress NGINX), Envoy, Vault, and
//! transport configurations. Sibling facts are indexed once so discovery remains
//! linear for large maps, including minified Terraform JSON.
use super::{
    algorithms::{aws_elb_policy, aws_kms, google_kms, literal, unresolved},
    text, unquote, Asset, CryptoLayer,
    CryptoPurpose::*,
    Detection, Syntax,
};
use std::collections::HashMap;
use tree_sitter::{Node, Tree};

#[derive(Default)]
struct Facts<'a> {
    usage: Option<&'a str>,
    has_key_spec: bool,
    cfn_type: Option<&'a str>,
    cert_manager: bool,
    certificate: bool,
    traefik: bool,
    tls_option: bool,
    azure_opts_sign: bool,
    azure_opts_encrypt: bool,
}

#[derive(Default)]
pub(super) struct Context<'a> {
    // keyed by the mapping (or HCL body) containing the property
    facts: HashMap<usize, Facts<'a>>,
}

impl<'a> Context<'a> {
    pub(super) fn new(syntax: Syntax, tree: &Tree, source: &'a str) -> Self {
        let mut ctx = Self::default();
        if !matches!(
            syntax,
            Syntax::Hcl | Syntax::TfJson | Syntax::Yaml | Syntax::Json
        ) {
            return ctx;
        }
        let mut cursor = tree.walk();
        loop {
            let n = cursor.node();
            if let Some((key, value)) = pair(n, source) {
                if let Some(parent) = n.parent() {
                    let id = parent.id();
                    match key {
                        "customer_master_key_spec" | "key_spec" => {
                            ctx.facts.entry(id).or_default().has_key_spec = true;
                        }
                        "KeySpec" | "CustomerMasterKeySpec" => {
                            if let Some(properties) = enclosing_pair(n)
                                .filter(|p| key_name(*p, source) == Some("Properties"))
                            {
                                if let Some(resource) = properties.parent() {
                                    ctx.facts.entry(resource.id()).or_default().has_key_spec = true;
                                }
                            }
                        }
                        "key_usage" | "KeyUsage" => {
                            ctx.facts.entry(id).or_default().usage = Some(value);
                        }
                        "key_opts" => {
                            if let Some(list) = pair_value_node(n) {
                                let (mut encrypt, mut sign) = (false, false);
                                let all_literal = list_scalars(list, source, |value| match value {
                                    Some("sign" | "verify") => sign = true,
                                    Some("encrypt" | "decrypt" | "wrapKey" | "unwrapKey") => {
                                        encrypt = true
                                    }
                                    _ => {}
                                });
                                if all_literal {
                                    let entry = ctx.facts.entry(id).or_default();
                                    entry.azure_opts_encrypt = encrypt;
                                    entry.azure_opts_sign = sign;
                                }
                            }
                        }
                        "Type"
                            if matches!(
                                value,
                                "AWS::KMS::Key"
                                    | "AWS::ACM::Certificate"
                                    | "AWS::ACMPCA::CertificateAuthority"
                                    | "AWS::ElasticLoadBalancingV2::Listener"
                                    | "AWS::ApiGateway::DomainName"
                                    | "AWS::ApiGatewayV2::DomainName"
                            ) =>
                        {
                            ctx.facts.entry(id).or_default().cfn_type = Some(value);
                        }
                        "kind" if value == "Certificate" => {
                            ctx.facts.entry(id).or_default().certificate = true;
                        }
                        "kind" if value == "TLSOption" => {
                            ctx.facts.entry(id).or_default().tls_option = true;
                        }
                        "apiVersion" if value.starts_with("cert-manager.io/") => {
                            ctx.facts.entry(id).or_default().cert_manager = true;
                        }
                        "apiVersion"
                            if value.starts_with("traefik.io/")
                                || value.starts_with("traefik.containo.us/") =>
                        {
                            ctx.facts.entry(id).or_default().traefik = true;
                        }
                        _ => {}
                    }
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return ctx;
                }
            }
        }
    }

    pub(super) fn detect(
        &self,
        syntax: Syntax,
        node: Node<'_>,
        source: &str,
        out: &mut Vec<Detection>,
    ) {
        if self.implicit_kms(syntax, node, source) {
            out.push(Detection {
                asset: unresolved(Unknown),
                evidence: "AWS KMS key with implicit key specification",
                layer: CryptoLayer::Infrastructure,
            });
            return;
        }
        let Some((key, value)) = pair(node, source) else {
            return;
        };

        // Multi-value AWS ELB/ALB ssl_policy (Terraform & CloudFormation)
        if (key == "ssl_policy"
            && (in_tf_resource(syntax, node, source, "aws_lb_listener", &[])
                || in_tf_resource(syntax, node, source, "aws_alb_listener", &[])))
            || (key == "SslPolicy"
                && self.in_cfn_properties(node, source, "AWS::ElasticLoadBalancingV2::Listener"))
        {
            let assets = if value.is_empty() {
                vec![unresolved(Protocol)]
            } else {
                aws_elb_policy(value)
            };
            for asset in assets {
                let evidence = if asset.1 == KeyAgreement {
                    "AWS load balancer policy permits hybrid key exchange"
                } else {
                    "AWS load balancer policy minimum TLS version"
                };
                out.push(Detection {
                    asset,
                    evidence,
                    layer: CryptoLayer::Infrastructure,
                });
            }
            return;
        }

        // Multi-value Kubernetes Ingress NGINX annotations
        if key == "nginx.ingress.kubernetes.io/ssl-protocols" {
            let mut any = false;
            for tok in value.split_whitespace() {
                if let Some(asset) = literal(tok).filter(|a| a.1 == Protocol) {
                    out.push(Detection {
                        asset,
                        evidence: "Ingress NGINX ssl-protocols",
                        layer: CryptoLayer::Configuration,
                    });
                    any = true;
                }
            }
            if !any {
                out.push(Detection {
                    asset: unresolved(Protocol),
                    evidence: "Ingress NGINX ssl-protocols",
                    layer: CryptoLayer::Configuration,
                });
            }
            return;
        }
        if key == "nginx.ingress.kubernetes.io/ssl-ecdh-curve" {
            let mut any = false;
            for tok in value.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(asset) = literal(tok).filter(|a| a.1 == KeyAgreement) {
                    out.push(Detection {
                        asset,
                        evidence: "Ingress NGINX ssl-ecdh-curve",
                        layer: CryptoLayer::Configuration,
                    });
                    any = true;
                }
            }
            if !any {
                out.push(Detection {
                    asset: unresolved(KeyAgreement),
                    evidence: "Ingress NGINX ssl-ecdh-curve",
                    layer: CryptoLayer::Configuration,
                });
            }
            return;
        }

        // Multi-value Envoy `ecdh_curves` or Traefik `curvePreferences` list
        if key == "ecdh_curves"
            || (key == "curvePreferences" && self.is_traefik_tls_option(node, source))
        {
            if let Some(val_node) = pair_value_node(node) {
                let mut found = false;
                let all_literal = list_scalars(val_node, source, |scalar| {
                    if let Some(asset) = scalar.and_then(literal).filter(|a| a.1 == KeyAgreement) {
                        out.push(Detection {
                            asset,
                            evidence: "TLS key exchange curve preference",
                            layer: CryptoLayer::Configuration,
                        });
                        found = true;
                    }
                });
                if !found || !all_literal {
                    out.push(Detection {
                        asset: unresolved(KeyAgreement),
                        evidence: "TLS key exchange curve preference",
                        layer: CryptoLayer::Configuration,
                    });
                }
            }
            return;
        }

        let detected = match key {
            "minimum_protocol_version"
            | "min_tls_version"
            | "tls_min_version"
            | "tlsMinimumProtocolVersion"
            | "tls_minimum_protocol_version"
            | "MinimumProtocolVersion"
            | "minimumTlsVersion"
            | "minProtocolVersion" => Some((
                parse_tls_version(value),
                "minimum TLS protocol version",
                CryptoLayer::Configuration,
            )),
            "minVersion" if self.is_traefik_tls_option(node, source) => Some((
                parse_tls_version(value),
                "Traefik TLSOption minVersion",
                CryptoLayer::Configuration,
            )),
            "security_policy"
                if in_tf_resource(
                    syntax,
                    node,
                    source,
                    "aws_apigatewayv2_domain_name",
                    &["domain_name_configuration"],
                ) || in_tf_resource(
                    syntax,
                    node,
                    source,
                    "aws_api_gateway_domain_name",
                    &[],
                ) =>
            {
                Some((
                    parse_tls_version(value),
                    "AWS API Gateway TLS security policy",
                    CryptoLayer::Infrastructure,
                ))
            }
            "SecurityPolicy"
                if self.in_cfn_properties(node, source, "AWS::ApiGateway::DomainName")
                    || self.in_cfn_properties(node, source, "AWS::ApiGatewayV2::DomainName") =>
            {
                Some((
                    parse_tls_version(value),
                    "CloudFormation API Gateway TLS policy",
                    CryptoLayer::Infrastructure,
                ))
            }
            "customer_master_key_spec" | "key_spec"
                if in_tf_resource(syntax, node, source, "aws_kms_key", &[]) =>
            {
                let usage = node
                    .parent()
                    .and_then(|p| self.facts.get(&p.id()))
                    .and_then(|f| f.usage);
                Some((
                    aws_kms(value, usage),
                    "AWS KMS key specification",
                    CryptoLayer::Infrastructure,
                ))
            }
            "KeySpec" | "CustomerMasterKeySpec"
                if self.in_cfn_properties(node, source, "AWS::KMS::Key") =>
            {
                let usage = node
                    .parent()
                    .and_then(|p| self.facts.get(&p.id()))
                    .and_then(|f| f.usage);
                Some((
                    aws_kms(value, usage),
                    "CloudFormation KMS key specification",
                    CryptoLayer::Infrastructure,
                ))
            }
            "key_algorithm"
                if in_tf_resource(syntax, node, source, "aws_acm_certificate", &[])
                    || in_tf_resource(
                        syntax,
                        node,
                        source,
                        "aws_acmpca_certificate_authority",
                        &["certificate_authority_configuration"],
                    ) =>
            {
                Some((
                    literal(value)
                        .filter(|a| matches!(a.1, PublicKey | Signature))
                        .unwrap_or_else(|| unresolved(PublicKey)),
                    "AWS ACM/PCA certificate key algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "signing_algorithm"
                if in_tf_resource(
                    syntax,
                    node,
                    source,
                    "aws_acmpca_certificate_authority",
                    &["certificate_authority_configuration"],
                ) =>
            {
                Some((
                    literal(value)
                        .filter(|a| a.1 == Signature)
                        .unwrap_or_else(|| unresolved(Signature)),
                    "AWS ACM PCA signing algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "KeyAlgorithm"
                if self.in_cfn_properties(node, source, "AWS::ACM::Certificate")
                    || self.in_cfn_properties(
                        node,
                        source,
                        "AWS::ACMPCA::CertificateAuthority",
                    ) =>
            {
                Some((
                    literal(value)
                        .filter(|a| matches!(a.1, PublicKey | Signature))
                        .unwrap_or_else(|| unresolved(PublicKey)),
                    "CloudFormation ACM/PCA key algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "SigningAlgorithm"
                if self.in_cfn_properties(node, source, "AWS::ACMPCA::CertificateAuthority") =>
            {
                Some((
                    literal(value)
                        .filter(|a| a.1 == Signature)
                        .unwrap_or_else(|| unresolved(Signature)),
                    "CloudFormation ACM PCA signing algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "algorithm" if in_tf_resource(syntax, node, source, "tls_private_key", &[]) => {
                let asset = literal(value)
                    .filter(|a| matches!(a.0, "RSA" | "ECDSA" | "Ed25519"))
                    .unwrap_or_else(|| unresolved(PublicKey));
                Some((
                    asset,
                    "tls_private_key.algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "algorithm"
                if in_tf_resource(
                    syntax,
                    node,
                    source,
                    "google_kms_crypto_key",
                    &["version_template"],
                ) =>
            {
                Some((
                    google_kms(value),
                    "Google Cloud KMS key algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "algorithm"
                if in_tf_resource(
                    syntax,
                    node,
                    source,
                    "google_privateca_certificate_authority",
                    &["key_spec"],
                ) =>
            {
                Some((
                    google_kms(value),
                    "Google Cloud Private CA key algorithm",
                    CryptoLayer::Infrastructure,
                ))
            }
            "key_type" if in_tf_resource(syntax, node, source, "azurerm_key_vault_key", &[]) => {
                let facts = node.parent().and_then(|p| self.facts.get(&p.id()));
                let base = literal(value)
                    .filter(|a| matches!(a.0, "RSA" | "EC"))
                    .unwrap_or_else(|| unresolved(PublicKey));
                let asset = match (
                    base.0,
                    facts.is_some_and(|f| f.azure_opts_encrypt),
                    facts.is_some_and(|f| f.azure_opts_sign),
                ) {
                    ("RSA", true, true) => {
                        out.push(Detection {
                            asset: Asset("RSA", Signature),
                            evidence: "Azure Key Vault signing key operation",
                            layer: CryptoLayer::Infrastructure,
                        });
                        Asset("RSA", PublicKeyEncryption)
                    }
                    ("RSA", true, false) => Asset("RSA", PublicKeyEncryption),
                    ("RSA", false, true) => Asset("RSA", Signature),
                    ("EC", false, true) => Asset("ECDSA", Signature),
                    _ => base,
                };
                Some((
                    asset,
                    "Azure Key Vault key type",
                    CryptoLayer::Infrastructure,
                ))
            }
            "key_type"
                if in_tf_resource(
                    syntax,
                    node,
                    source,
                    "azurerm_key_vault_certificate",
                    &["certificate_policy", "key_properties"],
                ) =>
            {
                Some((
                    literal(value)
                        .filter(|a| matches!(a.0, "RSA" | "EC"))
                        .unwrap_or_else(|| unresolved(PublicKey)),
                    "Azure Key Vault certificate key type",
                    CryptoLayer::Infrastructure,
                ))
            }
            "type"
                if in_tf_resource(
                    syntax,
                    node,
                    source,
                    "vault_transit_secret_backend_key",
                    &[],
                ) =>
            {
                Some((
                    literal(value).unwrap_or_else(|| unresolved(Unknown)),
                    "HashiCorp Vault transit key type",
                    CryptoLayer::Infrastructure,
                ))
            }
            "key_type"
                if in_tf_resource(syntax, node, source, "vault_pki_secret_backend_role", &[]) =>
            {
                Some((
                    literal(value)
                        .filter(|a| matches!(a.0, "RSA" | "EC" | "Ed25519"))
                        .unwrap_or_else(|| unresolved(PublicKey)),
                    "HashiCorp Vault PKI key type",
                    CryptoLayer::Infrastructure,
                ))
            }
            "algorithm" if self.is_cert_private_key(node, source) => Some((
                literal(value)
                    .filter(|a| matches!(a.0, "RSA" | "ECDSA" | "Ed25519"))
                    .unwrap_or_else(|| unresolved(PublicKey)),
                "cert-manager privateKey.algorithm",
                CryptoLayer::Infrastructure,
            )),
            "sse_algorithm" | "SSEAlgorithm" => Some((
                literal(value)
                    .filter(|a| a.1 == Symmetric)
                    .unwrap_or_else(|| unresolved(Symmetric)),
                "server-side encryption algorithm",
                CryptoLayer::Infrastructure,
            )),
            _ => None,
        };
        if let Some((asset, evidence, layer)) = detected {
            out.push(Detection {
                asset,
                evidence,
                layer,
            });
        }
    }

    fn in_cfn_properties(&self, node: Node<'_>, source: &str, expected_type: &str) -> bool {
        let Some(properties) = enclosing_pair(node) else {
            return false;
        };
        let Some(resource) = properties.parent() else {
            return false;
        };
        key_name(properties, source) == Some("Properties")
            && self
                .facts
                .get(&resource.id())
                .is_some_and(|f| f.cfn_type == Some(expected_type))
    }

    fn implicit_kms(&self, syntax: Syntax, node: Node<'_>, source: &str) -> bool {
        let properties = match syntax {
            Syntax::Hcl if node.kind() == "block" => {
                if node.named_child(0).map(|v| text(v, source)) != Some("resource")
                    || node.named_child(1).and_then(|v| unquote(text(v, source)))
                        != Some("aws_kms_key")
                {
                    return false;
                }
                let mut cursor = node.walk();
                let body = node
                    .named_children(&mut cursor)
                    .find(|n| n.kind() == "body");
                body
            }
            Syntax::TfJson if node.kind() == "pair" => {
                let Some(ty) = enclosing_pair(node) else {
                    return false;
                };
                if key_name(ty, source) != Some("aws_kms_key")
                    || !enclosing_pair(ty).is_some_and(|n| {
                        key_name(n, source) == Some("resource") && enclosing_pair(n).is_none()
                    })
                {
                    return false;
                }
                node.child_by_field_name("value")
            }
            Syntax::Yaml | Syntax::Json
                if is_pair(node) && key_name(node, source) == Some("Type") =>
            {
                let Some((_, "AWS::KMS::Key")) = pair(node, source) else {
                    return false;
                };
                node.parent()
            }
            _ => return false,
        };
        !properties
            .and_then(|p| self.facts.get(&p.id()))
            .is_some_and(|f| f.has_key_spec)
    }

    fn is_cert_private_key(&self, node: Node<'_>, source: &str) -> bool {
        let Some(private_key) = enclosing_pair(node) else {
            return false;
        };
        let Some(spec) = enclosing_pair(private_key) else {
            return false;
        };
        key_name(private_key, source) == Some("privateKey")
            && key_name(spec, source) == Some("spec")
            && spec
                .parent()
                .and_then(|p| self.facts.get(&p.id()))
                .is_some_and(|f| f.cert_manager && f.certificate)
    }

    fn is_traefik_tls_option(&self, node: Node<'_>, source: &str) -> bool {
        let Some(spec) = enclosing_pair(node) else {
            return false;
        };
        key_name(spec, source) == Some("spec")
            && spec
                .parent()
                .and_then(|p| self.facts.get(&p.id()))
                .is_some_and(|f| f.traefik && f.tls_option)
    }
}

fn parse_tls_version(value: &str) -> Asset {
    let normalized = match value {
        "1.0" => "TLS1.0",
        "1.1" => "TLS1.1",
        "1.2" => "TLS1.2",
        "1.3" => "TLS1.3",
        other => other,
    };
    literal(normalized)
        .filter(|a| a.1 == Protocol)
        .unwrap_or_else(|| unresolved(Protocol))
}

fn is_pair(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "attribute" | "pair" | "flow_pair" | "block_mapping_pair"
    )
}

// Bounded walks accept the syntax wrappers used by JSON and YAML scalars, maps
// and arrays. Never associate a property with an arbitrarily distant ancestor.
fn enclosing_pair(mut node: Node<'_>) -> Option<Node<'_>> {
    for _ in 0..12 {
        node = node.parent()?;
        if is_pair(node) {
            return Some(node);
        }
    }
    None
}

fn key_name<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let key = if node.kind() == "attribute" {
        node.named_child(0)?
    } else {
        node.child_by_field_name("key")?
    };
    let value = text(key, source);
    Some(unquote(value).unwrap_or(value))
}

fn pair_value_node(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() == "attribute" {
        let mut cursor = node.walk();
        let result = node
            .named_children(&mut cursor)
            .find(|n| n.kind() == "expression");
        result
    } else {
        node.child_by_field_name("value")
    }
}

fn pair<'a>(node: Node<'_>, source: &'a str) -> Option<(&'a str, &'a str)> {
    if !is_pair(node) {
        return None;
    }
    let key = key_name(node, source)?;
    let value = pair_value_node(node)?;
    let value = text(value, source);
    // An unquoted Terraform identifier is a reference, including spellings
    // which happen to be identical to an algorithm name.
    let scalar = if node.kind() == "attribute" {
        unquote(value).unwrap_or("")
    } else {
        unquote(value).unwrap_or(value)
    };
    Some((key, scalar))
}

// Accept literal list members only. Traversing expression subtrees would
// mistake conditional alternatives, comments and map keys for active settings.
fn list_scalars<'a>(
    mut node: Node<'_>,
    source: &'a str,
    mut visit: impl FnMut(Option<&'a str>),
) -> bool {
    while matches!(
        node.kind(),
        "expression" | "collection_value" | "block_node" | "flow_node"
    ) {
        if node.named_child_count() != 1 {
            return false;
        }
        let Some(inner) = node.named_child(0) else {
            return false;
        };
        node = inner;
    }
    if !matches!(
        node.kind(),
        "array" | "tuple" | "block_sequence" | "flow_sequence"
    ) {
        return false;
    }
    let mut all_literal = true;
    for mut child in node.named_children(&mut node.walk()) {
        if child.is_extra() || matches!(child.kind(), "tuple_start" | "tuple_end") {
            continue;
        }
        while matches!(
            child.kind(),
            "expression" | "literal_value" | "block_sequence_item" | "block_node" | "flow_node"
        ) && child.named_child_count() == 1
        {
            let Some(inner) = child.named_child(0) else {
                break;
            };
            child = inner;
        }
        let raw = text(child, source);
        let value = match child.kind() {
            "string" | "string_lit" | "double_quote_scalar" | "single_quote_scalar" => unquote(raw),
            "plain_scalar" => Some(raw),
            _ => None,
        };
        all_literal &= value.is_some();
        visit(value);
    }
    all_literal
}

// HCL resource blocks and Terraform JSON resource objects express the same
// path with different syntax. Match the entire suffix including resource name.
fn in_tf_resource(
    syntax: Syntax,
    node: Node<'_>,
    source: &str,
    resource: &str,
    nested: &[&str],
) -> bool {
    match syntax {
        Syntax::Hcl => {
            let mut block = node.parent().and_then(|n| n.parent());
            for name in nested.iter().rev() {
                let Some(b) = block else { return false };
                if b.kind() != "block" || b.named_child(0).map(|n| text(n, source)) != Some(*name) {
                    return false;
                }
                block = b.parent().and_then(|p| p.parent());
            }
            block.is_some_and(|b| {
                b.kind() == "block"
                    && b.named_child(0).map(|n| text(n, source)) == Some("resource")
                    && b.named_child(1).map(|n| text(n, source)).and_then(unquote) == Some(resource)
            })
        }
        Syntax::TfJson => {
            let mut field = node;
            for name in nested.iter().rev() {
                let Some(outer) = enclosing_pair(field) else {
                    return false;
                };
                if key_name(outer, source) != Some(*name) {
                    return false;
                }
                field = outer;
            }
            let resource_type = enclosing_pair(field).and_then(enclosing_pair);
            resource_type.is_some_and(|ty| {
                key_name(ty, source) == Some(resource)
                    && enclosing_pair(ty).is_some_and(|r| {
                        key_name(r, source) == Some("resource") && enclosing_pair(r).is_none()
                    })
            })
        }
        _ => false,
    }
}
