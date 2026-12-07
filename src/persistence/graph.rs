//! Knowledge graph implementation using Oxigraph.
//!
//! Provides persistent RDF triple storage with SPARQL query support.

use anyhow::{anyhow, Result};
use oxigraph::io::{RdfFormat, RdfParser, RdfSerializer};
use oxigraph::model::{vocab, GraphName, Literal, NamedNode, NamedOrBlankNode, Quad, Term};
use oxigraph::sparql::{
    DefaultServiceHandler, QueryResults, QuerySolution, QuerySolutionIter, SparqlEvaluator,
};
use oxigraph::store::Store;
use std::collections::BTreeMap;
use std::io::{BufReader, Cursor};
use std::path::{Path, PathBuf};

mod projects;

use crate::persistence::ontology::NARSIL_ONTOLOGY;

/// Base IRI for the narsil ontology.
pub const NARSIL_BASE_IRI: &str = "https://narsilmcp.com/ontology/v1#";

/// Base IRI for code entities.
pub const CODE_BASE_IRI: &str = "https://narsilmcp.com/code/";

/// Keep graph queries local even if a downstream crate enables Oxigraph HTTP.
struct LocalOnlyServiceHandler;

impl DefaultServiceHandler for LocalOnlyServiceHandler {
    type Error = std::io::Error;

    fn handle(
        &self,
        _service_name: &NamedNode,
        _pattern: &spargebra::algebra::GraphPattern,
        _base_iri: Option<&oxiri::Iri<String>>,
    ) -> std::result::Result<QuerySolutionIter<'static>, Self::Error> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "External SPARQL services are disabled",
        ))
    }
}

/// Knowledge graph backed by Oxigraph for storing code intelligence data.
///
/// The `KnowledgeGraph` provides a high-level API for:
/// - Adding and querying RDF triples
/// - Named graph support per repository
/// - SPARQL 1.1 query execution
/// - Import/export in various RDF formats
///
/// # Storage
///
/// Data is stored using RocksDB for persistence. Pass a path to `open()` to
/// specify the storage location. Use `in_memory()` for ephemeral storage.
///
/// # Named Graphs
///
/// Each repository is stored in its own named graph, enabling:
/// - Isolation between repositories
/// - Per-repository queries
/// - Efficient repository-level operations
///
/// # Example
///
/// ```ignore
/// use narsil_mcp::persistence::KnowledgeGraph;
/// use std::path::Path;
///
/// let graph = KnowledgeGraph::open(Path::new("/tmp/graph")).unwrap();
/// graph.add_triple(
///     "https://narsilmcp.com/code/repo/func",
///     "https://narsilmcp.com/ontology/v1#calls",
///     "https://narsilmcp.com/code/repo/other",
/// ).unwrap();
///
/// let results = graph.query("SELECT ?o WHERE { ?s <https://narsilmcp.com/ontology/v1#calls> ?o }").unwrap();
/// ```
pub struct KnowledgeGraph {
    store: Store,
    projects: BTreeMap<PathBuf, Store>,
    combined: parking_lot::Mutex<Option<Store>>,
}

impl std::fmt::Debug for KnowledgeGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnowledgeGraph")
            .field("len", &self.len())
            .finish()
    }
}

impl KnowledgeGraph {
    /// Opens or creates a persistent knowledge graph at the given path.
    ///
    /// # Arguments
    ///
    /// * `path` - Directory path for RocksDB storage
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be opened (e.g., permission denied,
    /// corrupted database).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let graph = KnowledgeGraph::open(Path::new("/tmp/narsil-graph")).unwrap();
    /// ```
    pub fn open(path: &Path) -> Result<Self> {
        let store = Store::open(path).map_err(|e| anyhow!("Failed to open store: {e}"))?;
        Ok(Self::from_store(store))
    }

    /// Creates an in-memory knowledge graph (non-persistent).
    ///
    /// Useful for testing or temporary analysis sessions.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let graph = KnowledgeGraph::in_memory().unwrap();
    /// // Data will be lost when graph is dropped
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the store cannot be created.
    pub fn in_memory() -> Result<Self> {
        let store = Store::new().map_err(|e| anyhow!("Failed to create in-memory store: {e}"))?;
        Ok(Self::from_store(store))
    }

    /// Loads the narsil ontology into the graph.
    ///
    /// This adds the core vocabulary definitions (classes, properties) for
    /// code intelligence entities. Should be called once when setting up a
    /// new graph.
    ///
    /// # Errors
    ///
    /// Returns an error if the ontology cannot be parsed or loaded.
    pub fn load_ontology(&self) -> Result<()> {
        let parser = RdfParser::from_format(RdfFormat::Turtle)
            .with_base_iri(NARSIL_BASE_IRI)
            .map_err(|e| anyhow!("Invalid base IRI: {e}"))?;

        let reader = BufReader::new(Cursor::new(NARSIL_ONTOLOGY));
        let quads = parser.for_reader(reader);

        let mut tx = self.store.start_transaction()?;
        for quad_result in quads {
            let quad = quad_result.map_err(|e| anyhow!("Failed to parse ontology: {e}"))?;
            tx.insert(&quad);
        }

        tx.commit()?;
        self.invalidate_read_store();
        Ok(())
    }

    /// Creates a named node for a narsil ontology term.
    ///
    /// # Arguments
    ///
    /// * `local_name` - The local part of the IRI (e.g., "Function", "calls")
    ///
    /// # Panics
    ///
    /// Panics if the resulting IRI is invalid (should never happen with valid input).
    #[must_use]
    pub fn narsil_node(local_name: &str) -> NamedNode {
        NamedNode::new(format!("{NARSIL_BASE_IRI}{local_name}"))
            .expect("narsil IRI should be valid")
    }

    /// Creates a named node for a code entity.
    ///
    /// Sanitizes inputs using percent-encoding for safe IRI construction.
    ///
    /// # Arguments
    ///
    /// * `repo` - Repository name
    /// * `path` - Path to the symbol (e.g., "src/main.rs::main")
    ///
    /// # Panics
    ///
    /// Panics if the resulting IRI is invalid (should not happen with sanitized input).
    #[must_use]
    pub fn code_node(repo: &str, path: &str) -> NamedNode {
        let sanitized_repo = crate::validation::sanitize_iri_component(repo);
        let sanitized_path = crate::validation::sanitize_iri_component(path);
        NamedNode::new(format!("{CODE_BASE_IRI}{sanitized_repo}/{sanitized_path}"))
            .expect("code IRI should be valid after sanitization")
    }

    /// Creates a named node for a code entity, returning `Result` instead of panicking.
    ///
    /// # Arguments
    ///
    /// * `repo` - Repository name
    /// * `path` - Path to the symbol
    ///
    /// # Errors
    ///
    /// Returns an error if the IRI is invalid even after sanitization.
    pub fn try_code_node(repo: &str, path: &str) -> Result<NamedNode> {
        let sanitized_repo = crate::validation::sanitize_iri_component(repo);
        let sanitized_path = crate::validation::sanitize_iri_component(path);
        NamedNode::new(format!("{CODE_BASE_IRI}{sanitized_repo}/{sanitized_path}"))
            .map_err(|e| anyhow!("Invalid code IRI for repo={}, path={}: {}", repo, path, e))
    }

    /// Creates a graph name for a repository.
    ///
    /// Each repository gets its own named graph for isolation.
    /// Sanitizes the repo name for safe IRI construction.
    ///
    /// # Arguments
    ///
    /// * `repo_name` - Name of the repository
    ///
    /// # Panics
    ///
    /// Panics if the resulting IRI is invalid (should not happen with sanitized input).
    #[must_use]
    pub fn repo_graph(repo_name: &str) -> GraphName {
        let sanitized = crate::validation::sanitize_iri_component(repo_name);
        GraphName::NamedNode(
            NamedNode::new(format!("{CODE_BASE_IRI}{sanitized}"))
                .expect("repo graph IRI should be valid after sanitization"),
        )
    }

    /// Creates a graph name for a repository, returning `Result` instead of panicking.
    ///
    /// # Errors
    ///
    /// Returns an error if the IRI is invalid even after sanitization.
    pub fn try_repo_graph(repo_name: &str) -> Result<GraphName> {
        let sanitized = crate::validation::sanitize_iri_component(repo_name);
        Ok(GraphName::NamedNode(
            NamedNode::new(format!("{CODE_BASE_IRI}{sanitized}"))
                .map_err(|e| anyhow!("Invalid repo graph IRI for {}: {}", repo_name, e))?,
        ))
    }

    /// Adds a triple to the default graph.
    ///
    /// # Arguments
    ///
    /// * `subject` - Subject IRI as string
    /// * `predicate` - Predicate IRI as string
    /// * `object` - Object IRI as string
    ///
    /// # Errors
    ///
    /// Returns an error if any IRI is invalid or insertion fails.
    ///
    /// # Example
    ///
    /// ```ignore
    /// graph.add_triple(
    ///     "https://narsilmcp.com/code/repo/main",
    ///     "https://narsilmcp.com/ontology/v1#calls",
    ///     "https://narsilmcp.com/code/repo/helper",
    /// ).unwrap();
    /// ```
    pub fn add_triple(&self, subject: &str, predicate: &str, object: &str) -> Result<()> {
        let subject =
            NamedNode::new(subject).map_err(|e| anyhow!("Invalid subject IRI '{subject}': {e}"))?;
        let predicate = NamedNode::new(predicate)
            .map_err(|e| anyhow!("Invalid predicate IRI '{predicate}': {e}"))?;
        let object =
            NamedNode::new(object).map_err(|e| anyhow!("Invalid object IRI '{object}': {e}"))?;

        let quad = Quad::new(subject, predicate, object, GraphName::DefaultGraph);
        self.store
            .insert(&quad)
            .map_err(|e| anyhow!("Failed to insert quad: {e}"))?;
        self.invalidate_read_store();

        Ok(())
    }

    /// Adds a triple with a literal object value to the default graph.
    ///
    /// # Arguments
    ///
    /// * `subject` - Subject IRI as string
    /// * `predicate` - Predicate IRI as string
    /// * `value` - Literal value as string
    ///
    /// # Errors
    ///
    /// Returns an error if any IRI is invalid or insertion fails.
    pub fn add_triple_literal(&self, subject: &str, predicate: &str, value: &str) -> Result<()> {
        let subject =
            NamedNode::new(subject).map_err(|e| anyhow!("Invalid subject IRI '{subject}': {e}"))?;
        let predicate = NamedNode::new(predicate)
            .map_err(|e| anyhow!("Invalid predicate IRI '{predicate}': {e}"))?;
        let literal = Literal::new_simple_literal(value);

        let quad = Quad::new(subject, predicate, literal, GraphName::DefaultGraph);
        self.store
            .insert(&quad)
            .map_err(|e| anyhow!("Failed to insert quad: {e}"))?;
        self.invalidate_read_store();

        Ok(())
    }

    /// Adds a triple with an integer literal object value.
    ///
    /// # Arguments
    ///
    /// * `subject` - Subject IRI as string
    /// * `predicate` - Predicate IRI as string
    /// * `value` - Integer value
    ///
    /// # Errors
    ///
    /// Returns an error if any IRI is invalid or insertion fails.
    pub fn add_triple_int(&self, subject: &str, predicate: &str, value: i64) -> Result<()> {
        let subject =
            NamedNode::new(subject).map_err(|e| anyhow!("Invalid subject IRI '{subject}': {e}"))?;
        let predicate = NamedNode::new(predicate)
            .map_err(|e| anyhow!("Invalid predicate IRI '{predicate}': {e}"))?;
        let literal = Literal::new_typed_literal(value.to_string(), vocab::xsd::INTEGER);

        let quad = Quad::new(subject, predicate, literal, GraphName::DefaultGraph);
        self.store
            .insert(&quad)
            .map_err(|e| anyhow!("Failed to insert quad: {e}"))?;
        self.invalidate_read_store();

        Ok(())
    }

    /// Adds a quad (triple in a named graph).
    ///
    /// # Arguments
    ///
    /// * `subject` - Subject node
    /// * `predicate` - Predicate node
    /// * `object` - Object term (node or literal)
    /// * `graph` - Named graph
    ///
    /// # Errors
    ///
    /// Returns an error if insertion fails.
    pub fn add_quad(
        &self,
        subject: impl Into<NamedOrBlankNode>,
        predicate: NamedNode,
        object: impl Into<Term>,
        graph: GraphName,
    ) -> Result<()> {
        let quad = Quad::new(subject, predicate, object, graph);
        self.store
            .insert(&quad)
            .map_err(|e| anyhow!("Failed to insert quad: {e}"))?;
        self.invalidate_read_store();
        Ok(())
    }

    /// Executes a SPARQL SELECT query and returns the results.
    ///
    /// # Arguments
    ///
    /// * `sparql` - SPARQL query string
    ///
    /// # Errors
    ///
    /// Returns an error if the query is invalid or execution fails.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let results = graph.query(
    ///     "SELECT ?s ?o WHERE { ?s <https://narsilmcp.com/ontology/v1#calls> ?o }"
    /// ).unwrap();
    /// for row in results {
    ///     println!("Subject: {:?}, Object: {:?}", row.get("s"), row.get("o"));
    /// }
    /// ```
    pub fn query(&self, sparql: &str) -> Result<Vec<QuerySolution>> {
        let results = SparqlEvaluator::new()
            .with_default_service_handler(LocalOnlyServiceHandler)
            .parse_query(sparql)
            .map_err(|e| anyhow!("Failed to parse query: {e}"))?
            .on_store(&self.read_store()?)
            .execute()
            .map_err(|e| anyhow!("Query execution failed: {e}"))?;

        match results {
            QueryResults::Solutions(solutions) => {
                let mut result_vec = Vec::new();
                for solution in solutions {
                    result_vec.push(solution.map_err(|e| anyhow!("Solution error: {e}"))?);
                }
                Ok(result_vec)
            }
            QueryResults::Boolean(_) => Err(anyhow!("Expected SELECT query, got ASK query")),
            QueryResults::Graph(_) => Err(anyhow!("Expected SELECT query, got CONSTRUCT query")),
        }
    }

    /// Executes a SPARQL ASK query and returns a boolean.
    ///
    /// # Arguments
    ///
    /// * `sparql` - SPARQL ASK query string
    ///
    /// # Errors
    ///
    /// Returns an error if the query is invalid or not an ASK query.
    pub fn ask(&self, sparql: &str) -> Result<bool> {
        let results = SparqlEvaluator::new()
            .with_default_service_handler(LocalOnlyServiceHandler)
            .parse_query(sparql)
            .map_err(|e| anyhow!("Failed to parse query: {e}"))?
            .on_store(&self.read_store()?)
            .execute()
            .map_err(|e| anyhow!("Query execution failed: {e}"))?;

        match results {
            QueryResults::Boolean(result) => Ok(result),
            _ => Err(anyhow!("Expected ASK query")),
        }
    }

    /// Replace the symbol and file triples generated for a single checkout.
    /// Readers see either the previous index or the complete replacement.
    ///
    /// # Errors
    /// Returns an error if transformation, storage reads, or the transaction fails.
    pub fn replace_project_index<'a>(
        &self,
        repo: &str,
        generation: &str,
        symbols: &[crate::symbols::Symbol],
        files: impl Iterator<Item = &'a str>,
    ) -> Result<bool> {
        self.publish_index(repo, generation, symbols, files, false)
    }

    fn publish_index<'a>(
        &self,
        repo: &str,
        generation: &str,
        symbols: &[crate::symbols::Symbol],
        files: impl Iterator<Item = &'a str>,
        single_project: bool,
    ) -> Result<bool> {
        use crate::persistence::{RepositoryTransformer, SymbolTransformer};
        let repo = crate::validation::sanitize_iri_component(repo);
        let root = NamedNode::new(format!("{CODE_BASE_IRI}{repo}"))?;
        let predicate = Self::narsil_node("indexGeneration");
        let state_graph = Self::narsil_node("indexMetadata");
        let marker = Quad::new(
            root.clone(),
            predicate.clone(),
            Literal::new_simple_literal(generation),
            state_graph.clone(),
        );
        let mut tx = self.store.start_transaction()?;
        if tx.contains(&marker)? {
            return Ok(false);
        }
        let staged = Self::in_memory()?;
        SymbolTransformer::transform_many(&staged, &repo, symbols.iter())?;
        RepositoryTransformer::transform(&staged, &repo, files)?;
        // A project's display name can change when another root has the same
        // basename. Its dedicated store must retire the former alias as well.
        let mut aliases = std::collections::HashSet::from([root]);
        if single_project {
            for old in tx.quads_for_pattern(
                None,
                Some(predicate.as_ref()),
                None,
                Some(state_graph.as_ref().into()),
            ) {
                if let NamedOrBlankNode::NamedNode(alias) = old?.subject {
                    aliases.insert(alias);
                }
            }
        }
        for alias in aliases {
            for old in
                Self::generated_facts(|s, p, o, g| tx.quads_for_pattern(s, p, o, g), Some(&alias))?
            {
                tx.remove(&old);
            }
        }
        for quad in staged.store.iter() {
            tx.insert(&quad?);
        }
        tx.insert(&marker);
        tx.commit()?;
        self.invalidate_read_store();
        Ok(true)
    }

    fn is_generated_symbol_fact(triple: &Quad) -> bool {
        if triple.predicate.as_ref() == vocab::rdf::TYPE {
            return matches!(&triple.object, Term::NamedNode(class)
                if matches!(class.as_str().strip_prefix(NARSIL_BASE_IRI), Some("Function" | "Method" | "Class" | "Struct" | "Enum" | "Trait" | "Module" | "Constant" | "Variable" | "Symbol")));
        }
        matches!(
            triple.predicate.as_str().strip_prefix(NARSIL_BASE_IRI),
            Some(
                "name"
                    | "filePath"
                    | "startLine"
                    | "endLine"
                    | "symbolKind"
                    | "signature"
                    | "docComment"
                    | "qualifiedName"
            )
        )
    }

    /// Clears all triples in a named graph.
    ///
    /// # Arguments
    ///
    /// * `graph` - Named graph to clear
    ///
    /// # Errors
    ///
    /// Returns an error if clearing fails.
    pub fn clear_graph(&self, graph: &GraphName) -> Result<()> {
        if self.projects.len() > 1 {
            for store in self.projects.values() {
                store.clear_graph(graph)?;
                self.invalidate_read_store();
            }
        } else {
            self.store.clear_graph(graph)?;
        }
        Ok(())
    }

    /// Counts the number of triples in the store.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let count = graph.len();
    /// println!("Graph contains {} triples", count);
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.read_store()
            .and_then(|store| Ok(store.len()?))
            .unwrap_or(0)
    }

    /// Returns true if the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Exports the graph to Turtle format.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails.
    pub fn export_turtle(&self) -> Result<String> {
        let mut buffer = Vec::new();
        {
            let mut serializer =
                RdfSerializer::from_format(RdfFormat::Turtle).for_writer(&mut buffer);

            for quad_result in self.read_store()?.iter() {
                let quad = quad_result.map_err(|e| anyhow!("Failed to read quad: {e}"))?;
                serializer
                    .serialize_quad(&quad)
                    .map_err(|e| anyhow!("Failed to serialize quad: {e}"))?;
            }

            serializer
                .finish()
                .map_err(|e| anyhow!("Failed to finish serialization: {e}"))?;
        }

        String::from_utf8(buffer).map_err(|e| anyhow!("Invalid UTF-8 in output: {e}"))
    }

    /// Exports the graph to N-Quads format.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails.
    pub fn export_nquads(&self) -> Result<String> {
        let mut buffer = Vec::new();
        {
            let mut serializer =
                RdfSerializer::from_format(RdfFormat::NQuads).for_writer(&mut buffer);

            for quad_result in self.read_store()?.iter() {
                let quad = quad_result.map_err(|e| anyhow!("Failed to read quad: {e}"))?;
                serializer
                    .serialize_quad(&quad)
                    .map_err(|e| anyhow!("Failed to serialize quad: {e}"))?;
            }

            serializer
                .finish()
                .map_err(|e| anyhow!("Failed to finish serialization: {e}"))?;
        }

        String::from_utf8(buffer).map_err(|e| anyhow!("Invalid UTF-8 in output: {e}"))
    }

    /// Imports RDF data from Turtle format.
    ///
    /// # Arguments
    ///
    /// * `turtle` - Turtle-formatted RDF data
    ///
    /// # Errors
    ///
    /// Returns an error if parsing or insertion fails.
    pub fn import_turtle(&self, turtle: &str) -> Result<()> {
        let parser = RdfParser::from_format(RdfFormat::Turtle)
            .rename_blank_nodes()
            .with_base_iri(NARSIL_BASE_IRI)
            .map_err(|e| anyhow!("Invalid base IRI: {e}"))?;

        let reader = BufReader::new(Cursor::new(turtle));
        let quads = parser.for_reader(reader);

        let mut tx = self.store.start_transaction()?;
        for quad_result in quads {
            let quad = quad_result.map_err(|e| anyhow!("Failed to parse RDF: {e}"))?;
            tx.insert(&quad);
        }

        tx.commit()?;
        self.invalidate_read_store();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_fact_selection_uses_the_publish_transaction() -> Result<()> {
        let graph = KnowledgeGraph::in_memory()?;
        let root = NamedNode::new(format!("{CODE_BASE_IRI}project"))?;
        let marker = Quad::new(
            root.clone(),
            KnowledgeGraph::narsil_node("indexGeneration"),
            Literal::new_simple_literal("staged"),
            KnowledgeGraph::narsil_node("indexMetadata"),
        );
        let mut tx = graph.store.start_transaction()?;
        tx.insert(&marker);
        let generated = KnowledgeGraph::generated_facts(
            |s, p, o, g| tx.quads_for_pattern(s, p, o, g),
            Some(&root),
        )?;
        assert!(generated.contains(&marker));
        assert!(!graph.store.contains(&marker)?);
        Ok(())
    }

    #[test]
    fn replacing_a_project_removes_old_files_and_preserves_siblings() -> Result<()> {
        let graph = KnowledgeGraph::in_memory()?;
        graph.replace_project_index("first", "1", &[], ["old.rs"].into_iter())?;
        graph.replace_project_index("other", "1", &[], ["keep.rs"].into_iter())?;
        graph.replace_project_index("first", "2", &[], ["new.rs"].into_iter())?;
        let files = graph.query(&format!(
            "SELECT ?p WHERE {{ ?f <{NARSIL_BASE_IRI}filePath> ?p }}"
        ))?;
        let paths: Vec<_> = files
            .iter()
            .filter_map(|s| s.get("p"))
            .map(ToString::to_string)
            .collect();
        assert!(paths.contains(&"\"keep.rs\"".to_string()));
        assert!(paths.contains(&"\"new.rs\"".to_string()));
        assert!(!paths.contains(&"\"old.rs\"".to_string()));
        Ok(())
    }

    #[test]
    fn identical_index_generation_skips_graph_writes() -> Result<()> {
        let graph = KnowledgeGraph::in_memory()?;
        assert!(graph.replace_project_index("repo", "first", &[], ["lib.rs"].into_iter())?);
        assert!(!graph.replace_project_index("repo", "first", &[], ["lib.rs"].into_iter())?);
        assert!(graph.replace_project_index("repo", "second", &[], ["other.rs"].into_iter())?);
        Ok(())
    }

    #[test]
    fn test_in_memory_graph_creation() {
        let graph = KnowledgeGraph::in_memory().unwrap();
        assert!(graph.is_empty());
    }

    #[test]
    fn test_external_service_query_is_rejected() {
        let graph = KnowledgeGraph::in_memory().unwrap();
        let error = graph
            .query("SELECT * WHERE { SERVICE <urn:narsil:test-service> { ?s ?p ?o } }")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("External SPARQL services are disabled"),
            "{error}"
        );
    }

    #[test]
    fn test_external_service_ask_is_rejected() {
        let graph = KnowledgeGraph::in_memory().unwrap();
        let error = graph
            .ask("ASK { SERVICE <urn:narsil:test-service> { ?s ?p ?o } }")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("External SPARQL services are disabled"),
            "{error}"
        );
    }

    #[test]
    fn test_add_and_query_triple() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph
            .add_triple(
                "https://narsilmcp.com/code/repo/main",
                "https://narsilmcp.com/ontology/v1#calls",
                "https://narsilmcp.com/code/repo/helper",
            )
            .unwrap();

        assert_eq!(graph.len(), 1);

        let results = graph
            .query("SELECT ?o WHERE { <https://narsilmcp.com/code/repo/main> <https://narsilmcp.com/ontology/v1#calls> ?o }")
            .unwrap();

        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_add_triple_with_literal() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph
            .add_triple_literal(
                "https://narsilmcp.com/code/repo/func",
                "https://narsilmcp.com/ontology/v1#signature",
                "fn main() -> Result<()>",
            )
            .unwrap();

        assert_eq!(graph.len(), 1);

        let results = graph
            .query("SELECT ?sig WHERE { <https://narsilmcp.com/code/repo/func> <https://narsilmcp.com/ontology/v1#signature> ?sig }")
            .unwrap();

        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_add_triple_with_integer() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph
            .add_triple_int(
                "https://narsilmcp.com/code/repo/func",
                "https://narsilmcp.com/ontology/v1#complexity",
                15,
            )
            .unwrap();

        assert_eq!(graph.len(), 1);

        // Query for complexity > 10
        let results = graph
            .query("SELECT ?s ?c WHERE { ?s <https://narsilmcp.com/ontology/v1#complexity> ?c . FILTER(?c > 10) }")
            .unwrap();

        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_ask_query() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph
            .add_triple(
                "https://narsilmcp.com/code/repo/a",
                "https://narsilmcp.com/ontology/v1#calls",
                "https://narsilmcp.com/code/repo/b",
            )
            .unwrap();

        let exists = graph
            .ask("ASK { <https://narsilmcp.com/code/repo/a> <https://narsilmcp.com/ontology/v1#calls> ?x }")
            .unwrap();

        assert!(exists);

        let not_exists = graph
            .ask("ASK { <https://narsilmcp.com/code/repo/b> <https://narsilmcp.com/ontology/v1#calls> ?x }")
            .unwrap();

        assert!(!not_exists);
    }

    #[test]
    fn test_named_graphs() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        let repo1_graph = KnowledgeGraph::repo_graph("repo1");
        let repo2_graph = KnowledgeGraph::repo_graph("repo2");

        // Add to repo1 graph
        graph
            .add_quad(
                KnowledgeGraph::code_node("repo1", "main"),
                KnowledgeGraph::narsil_node("calls"),
                KnowledgeGraph::code_node("repo1", "helper"),
                repo1_graph.clone(),
            )
            .unwrap();

        // Add to repo2 graph
        graph
            .add_quad(
                KnowledgeGraph::code_node("repo2", "entry"),
                KnowledgeGraph::narsil_node("calls"),
                KnowledgeGraph::code_node("repo2", "process"),
                repo2_graph.clone(),
            )
            .unwrap();

        assert_eq!(graph.len(), 2);

        // Query only repo1 graph
        let results = graph
            .query(&format!(
                "SELECT ?s ?o FROM <{}> WHERE {{ ?s <{}calls> ?o }}",
                "https://narsilmcp.com/code/repo1", NARSIL_BASE_IRI
            ))
            .unwrap();

        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_clear_graph() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        let repo_graph = KnowledgeGraph::repo_graph("test-repo");

        graph
            .add_quad(
                KnowledgeGraph::code_node("test-repo", "main"),
                KnowledgeGraph::narsil_node("calls"),
                KnowledgeGraph::code_node("test-repo", "helper"),
                repo_graph.clone(),
            )
            .unwrap();

        assert_eq!(graph.len(), 1);

        graph.clear_graph(&repo_graph).unwrap();

        assert!(graph.is_empty());
    }

    #[test]
    fn test_export_turtle() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph
            .add_triple(
                "https://narsilmcp.com/code/repo/main",
                "https://narsilmcp.com/ontology/v1#calls",
                "https://narsilmcp.com/code/repo/helper",
            )
            .unwrap();

        let turtle = graph.export_turtle().unwrap();

        // Turtle output should contain the triple
        assert!(turtle.contains("narsilmcp.com/code/repo/main"));
        assert!(turtle.contains("narsilmcp.com/ontology/v1#calls"));
        assert!(turtle.contains("narsilmcp.com/code/repo/helper"));
    }

    #[test]
    fn test_export_nquads() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph
            .add_triple(
                "https://narsilmcp.com/code/repo/main",
                "https://narsilmcp.com/ontology/v1#calls",
                "https://narsilmcp.com/code/repo/helper",
            )
            .unwrap();

        let nquads = graph.export_nquads().unwrap();

        // N-Quads output should contain the triple
        assert!(nquads.contains("<https://narsilmcp.com/code/repo/main>"));
        assert!(nquads.contains("<https://narsilmcp.com/ontology/v1#calls>"));
        assert!(nquads.contains("<https://narsilmcp.com/code/repo/helper>"));
    }

    #[test]
    fn test_import_turtle() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        let turtle = r#"
            @prefix narsil: <https://narsilmcp.com/ontology/v1#> .
            @prefix code: <https://narsilmcp.com/code/> .

            code:repo%2Fmain narsil:calls code:repo%2Fhelper .
            code:repo%2Fmain narsil:signature "fn main()" .
        "#;

        graph.import_turtle(turtle).unwrap();

        assert_eq!(graph.len(), 2);
    }

    #[test]
    fn turtle_blank_labels_are_local_to_each_input_document() -> Result<()> {
        let graph = KnowledgeGraph::in_memory()?;
        graph.import_turtle("_:person <urn:name> 'Alice' .")?;
        graph.import_turtle("_:person <urn:name> 'Bob' .")?;
        assert!(!graph.ask("ASK { ?person <urn:name> 'Alice', 'Bob' }")?);
        assert_eq!(
            graph
                .query("SELECT DISTINCT ?person { ?person <urn:name> ?n }")?
                .len(),
            2
        );
        Ok(())
    }

    #[test]
    fn test_load_ontology() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        graph.load_ontology().unwrap();

        // Ontology should define the Function class
        let has_function_class = graph
            .ask(&format!(
                "ASK {{ <{NARSIL_BASE_IRI}Function> a <http://www.w3.org/2002/07/owl#Class> }}"
            ))
            .unwrap();

        assert!(has_function_class);
    }

    #[test]
    fn test_narsil_node_creation() {
        let node = KnowledgeGraph::narsil_node("calls");
        assert_eq!(node.as_str(), "https://narsilmcp.com/ontology/v1#calls");
    }

    #[test]
    fn test_code_node_creation() {
        let node = KnowledgeGraph::code_node("my-repo", "src/main.rs::main");
        // Path should be URL-encoded
        assert!(node.as_str().contains("my-repo"));
        assert!(node.as_str().contains("src%2Fmain.rs%3A%3Amain"));
    }

    #[test]
    fn test_persistent_storage() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("test-graph");

        // Create graph and add data
        {
            let graph = KnowledgeGraph::open(&path).unwrap();
            graph
                .add_triple(
                    "https://narsilmcp.com/code/test/main",
                    "https://narsilmcp.com/ontology/v1#calls",
                    "https://narsilmcp.com/code/test/helper",
                )
                .unwrap();
            assert_eq!(graph.len(), 1);
        }

        // Reopen and verify data persisted
        {
            let graph = KnowledgeGraph::open(&path).unwrap();
            assert_eq!(graph.len(), 1);

            let exists = graph
                .ask("ASK { <https://narsilmcp.com/code/test/main> <https://narsilmcp.com/ontology/v1#calls> ?x }")
                .unwrap();
            assert!(exists);
        }
    }

    #[test]
    fn test_transitive_call_query() {
        let graph = KnowledgeGraph::in_memory().unwrap();

        // Build a call chain: a -> b -> c
        graph
            .add_triple(
                "https://narsilmcp.com/code/repo/a",
                "https://narsilmcp.com/ontology/v1#calls",
                "https://narsilmcp.com/code/repo/b",
            )
            .unwrap();
        graph
            .add_triple(
                "https://narsilmcp.com/code/repo/b",
                "https://narsilmcp.com/ontology/v1#calls",
                "https://narsilmcp.com/code/repo/c",
            )
            .unwrap();

        // Query transitive closure: what does 'a' eventually call?
        let results = graph
            .query(
                r#"
                SELECT ?target WHERE {
                    <https://narsilmcp.com/code/repo/a> <https://narsilmcp.com/ontology/v1#calls>+ ?target
                }
            "#,
            )
            .unwrap();

        // Should find both 'b' and 'c' (transitive)
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_code_node_special_characters_dont_panic() {
        // Characters that could break IRI construction should be safely encoded
        let node = KnowledgeGraph::code_node("repo with spaces", "path/with:special#chars");
        let iri = node.as_str();
        assert!(iri.contains("repo%20with%20spaces"));
        assert!(!iri.contains(' '));
    }

    #[test]
    fn test_repo_graph_special_characters_dont_panic() {
        // Unicode and special characters in repo names should be safely encoded
        let graph = KnowledgeGraph::repo_graph("café-project");
        match graph {
            GraphName::NamedNode(node) => {
                assert!(!node.as_str().contains("é"));
            }
            _ => panic!("Expected NamedNode"),
        }
    }

    #[test]
    fn test_try_code_node_returns_result() {
        let result = KnowledgeGraph::try_code_node("repo", "src/main.rs");
        assert!(result.is_ok());
    }
}
