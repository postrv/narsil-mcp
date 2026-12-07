//! Storage routing and query views for the owner's active project set.

use super::*;
#[cfg(feature = "native")]
use anyhow::Context;
use oxigraph::model::{BlankNode, GraphNameRef, NamedNodeRef, NamedOrBlankNodeRef, TermRef};
use oxigraph::store::QuadIter;
#[cfg(feature = "native")]
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Blank-node labels identify nodes only within the source RDF dataset.
#[derive(Default)]
struct SourceBlankNodes(HashMap<BlankNode, BlankNode>);

impl SourceBlankNodes {
    fn rename(&mut self, node: &mut BlankNode) {
        *node = self.0.entry(node.clone()).or_default().clone();
    }

    fn rename_node(&mut self, node: &mut NamedOrBlankNode) {
        if let NamedOrBlankNode::BlankNode(blank) = node {
            self.rename(blank);
        }
    }

    fn rename_quad(&mut self, mut quad: Quad) -> Quad {
        self.rename_node(&mut quad.subject);
        if let Term::BlankNode(blank) = &mut quad.object {
            self.rename(blank);
        }
        if let GraphName::BlankNode(blank) = &mut quad.graph_name {
            self.rename(blank);
        }
        quad
    }
}

#[cfg(feature = "native")]
fn graph_path(cache: &Path, roots: &[&Path]) -> PathBuf {
    let mut digest = Sha256::new();
    for root in roots {
        let bytes = root.as_os_str().as_encoded_bytes();
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
    }
    cache
        .join("graphs")
        .join(format!("{:x}", digest.finalize()))
}

impl KnowledgeGraph {
    pub(super) fn from_store(store: Store) -> Self {
        Self {
            store,
            projects: BTreeMap::new(),
            combined: parking_lot::Mutex::new(None),
        }
    }

    #[cfg(feature = "native")]
    pub(crate) fn open_projects(
        default_cache: &Path,
        roots: &[PathBuf],
        directories: &HashMap<PathBuf, PathBuf>,
    ) -> Result<Self> {
        let mut active = BTreeMap::new();
        let mut legacy = HashSet::new();
        for root in roots {
            let cache = directories
                .get(root)
                .map_or(default_cache, PathBuf::as_path);
            let path = graph_path(cache, &[root]);
            std::fs::create_dir_all(&path)?;
            let graph = Self::open(&path)
                .with_context(|| format!("Cannot open project graph {}", path.display()))?;
            if graph.is_empty() {
                graph.load_ontology()?;
            }
            active.insert(root.clone(), graph.store);
            legacy.insert(cache.join("graph"));
            #[cfg(windows)]
            {
                let old_root = root.canonicalize()?;
                let old_path = graph_path(cache, &[&old_root]);
                if old_path != path {
                    legacy.insert(old_path);
                }
            }
        }
        let Some((_, primary)) = active.first_key_value() else {
            return Self::in_memory();
        };
        let mut graph = Self::from_store(primary.clone());
        if active.len() > 1 {
            let ordered: Vec<_> = active.keys().map(PathBuf::as_path).collect();
            legacy.insert(graph_path(default_cache, &ordered));
            #[cfg(windows)]
            {
                let mut old = ordered
                    .iter()
                    .map(|root| root.canonicalize())
                    .collect::<std::io::Result<Vec<_>>>()?;
                old.sort_unstable();
                legacy.insert(graph_path(
                    default_cache,
                    &old.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
                ));
            }
        }
        for path in legacy {
            if path.join("CURRENT").is_file() {
                graph.migrate_imports(&path)?;
            }
        }
        graph.projects = active;
        Ok(graph)
    }

    pub(super) fn invalidate_read_store(&self) {
        if self.projects.len() > 1 {
            self.combined.lock().take();
        }
    }

    /// A SPARQL join can span projects. Reuse one query view until a contributing
    /// store changes. Single-project and explicit stores can be queried directly.
    pub(super) fn read_store(&self) -> Result<Store> {
        if self.projects.len() <= 1 {
            return Ok(self.store.clone());
        }
        let mut combined = self.combined.lock();
        if let Some(view) = combined.as_ref() {
            return Ok(view.clone());
        }
        let view = Store::new()?;
        let mut tx = view.start_transaction()?;
        for source in self.projects.values() {
            let mut blanks = SourceBlankNodes::default();
            for name in source.named_graphs() {
                let mut name = name?;
                blanks.rename_node(&mut name);
                tx.insert_named_graph(name.as_ref());
            }
            for quad in source.iter() {
                tx.insert(&blanks.rename_quad(quad?));
            }
        }
        tx.commit()?;
        *combined = Some(view.clone());
        Ok(view)
    }

    #[cfg(feature = "native")]
    pub(crate) fn replace_root_index<'a>(
        &self,
        root: &Path,
        repo: &str,
        generation: &str,
        symbols: &[crate::symbols::Symbol],
        files: impl Iterator<Item = &'a str>,
    ) -> Result<bool> {
        let Some(store) = self.projects.get(root) else {
            let bound = self.explicit_project_name(root, repo)?;
            return self.replace_project_index(&bound, generation, symbols, files);
        };
        let project = Self::from_store(store.clone());
        let changed = project.publish_index(repo, generation, symbols, files, true)?;
        if changed {
            self.invalidate_read_store();
        }
        Ok(changed)
    }

    // An explicit database can serve unrelated root groups at different times.
    // Keep the first public repository name for compatibility and bind subsequent
    // collisions to their canonical root.
    #[cfg(feature = "native")]
    fn explicit_project_name(&self, root: &Path, requested: &str) -> Result<String> {
        let identity = Sha256::digest(root.as_os_str().as_encoded_bytes());
        let subject = NamedNode::new(format!("urn:narsil:project:{identity:x}"))?;
        let predicate = Self::narsil_node("projectIndexName");
        let graph = Self::narsil_node("indexMetadata");
        let mut tx = self.store.start_transaction()?;
        if let Some(binding) = tx
            .quads_for_pattern(
                Some(subject.as_ref().into()),
                Some(predicate.as_ref()),
                None,
                Some(graph.as_ref().into()),
            )
            .next()
        {
            let Term::Literal(name) = binding?.object else {
                anyhow::bail!("Invalid project name binding");
            };
            return Ok(name.value().to_owned());
        }
        let candidate = Literal::new_simple_literal(requested);
        let used = tx
            .quads_for_pattern(
                None,
                Some(predicate.as_ref()),
                Some(candidate.as_ref().into()),
                Some(graph.as_ref().into()),
            )
            .next()
            .transpose()?
            .is_some();
        let name = if used {
            root.to_string_lossy().into_owned()
        } else {
            requested.to_owned()
        };
        tx.insert(&Quad::new(
            subject,
            predicate,
            Literal::new_simple_literal(&name),
            graph,
        ));
        tx.commit()?;
        Ok(name)
    }

    #[cfg(feature = "native")]
    fn migrate_imports(&self, path: &Path) -> Result<()> {
        let id = Sha256::digest(path.as_os_str().as_encoded_bytes());
        let marker = Quad::new(
            NamedNode::new(format!("urn:narsil:legacy-graph:{id:x}"))?,
            Self::narsil_node("imported"),
            Literal::new_simple_literal("1"),
            Self::narsil_node("indexMetadata"),
        );
        if self.store.contains(&marker)? {
            return Ok(());
        }
        let old = Store::open_read_only(path)
            .with_context(|| format!("Cannot read legacy graph {}", path.display()))?;
        let mut tx = self.store.start_transaction()?;
        let generated =
            Self::generated_facts(|s, p, o, g| old.quads_for_pattern(s, p, o, g), None)?;
        let metadata = GraphName::NamedNode(Self::narsil_node("indexMetadata"));
        let mut blanks = SourceBlankNodes::default();
        for name in old.named_graphs() {
            let mut name = name?;
            blanks.rename_node(&mut name);
            tx.insert_named_graph(name.as_ref());
        }
        for quad in old.iter() {
            let quad = quad?;
            if quad.graph_name == metadata
                && matches!(
                    quad.predicate.as_str().strip_prefix(NARSIL_BASE_IRI),
                    Some("indexGeneration" | "projectIndexName" | "imported")
                )
            {
                continue;
            }
            if !generated.contains(&quad) {
                tx.insert(&blanks.rename_quad(quad));
            }
        }
        tx.insert(&marker);
        tx.commit()?;
        Ok(())
    }

    /// Follow the exact links emitted by RepositoryTransformer and SymbolTransformer.
    /// Leave unrelated triples on the same repository, file and symbol untouched.
    pub(super) fn generated_facts<'a>(
        query: impl Fn(
            Option<NamedOrBlankNodeRef<'_>>,
            Option<NamedNodeRef<'_>>,
            Option<TermRef<'_>>,
            Option<GraphNameRef<'_>>,
        ) -> QuadIter<'a>,
        only_repo: Option<&NamedNode>,
    ) -> Result<HashSet<Quad>> {
        let mut generated = HashSet::new();
        let class = Self::narsil_node("Repository");
        let contains = Self::narsil_node("containsFile");
        let defines = Self::narsil_node("definesSymbol");
        let file_path = Self::narsil_node("filePath");
        let name = Self::narsil_node("name");
        let default = Some(GraphNameRef::DefaultGraph);
        for repo_type in query(
            only_repo.map(|r| r.as_ref().into()),
            Some(vocab::rdf::TYPE),
            Some(class.as_ref().into()),
            default,
        ) {
            let repo_type = repo_type?;
            let NamedOrBlankNode::NamedNode(subject) = &repo_type.subject else {
                continue;
            };
            let Some(repo_id) = subject.as_str().strip_prefix(CODE_BASE_IRI) else {
                continue;
            };
            if repo_id.contains('/') {
                continue;
            }
            for fact in query(Some(repo_type.subject.as_ref()), None, None, default) {
                let fact = fact?;
                if fact.predicate == contains {
                    if let Term::NamedNode(file) = &fact.object {
                        for file_fact in query(Some(file.as_ref().into()), None, None, default) {
                            let file_fact = file_fact?;
                            if file_fact.predicate == defines {
                                if let Term::NamedNode(symbol) = &file_fact.object {
                                    for symbol_fact in
                                        query(Some(symbol.as_ref().into()), None, None, default)
                                    {
                                        let symbol_fact = symbol_fact?;
                                        if Self::is_generated_symbol_fact(&symbol_fact) {
                                            generated.insert(symbol_fact);
                                        }
                                    }
                                }
                            } else if file_fact.predicate != file_path
                                && !(file_fact.predicate.as_ref() == vocab::rdf::TYPE
                                    && file_fact.object
                                        == Term::NamedNode(Self::narsil_node("File")))
                            {
                                continue;
                            }
                            generated.insert(file_fact);
                        }
                    }
                } else if fact.predicate != name
                    || fact.object != Term::Literal(Literal::new_simple_literal(repo_id))
                {
                    continue;
                }
                generated.insert(fact);
            }
            generated.insert(repo_type);
        }
        let metadata = Self::narsil_node("indexMetadata");
        let predicate = Self::narsil_node("indexGeneration");
        for marker in query(
            only_repo.map(|r| r.as_ref().into()),
            Some(predicate.as_ref()),
            None,
            Some(metadata.as_ref().into()),
        ) {
            generated.insert(marker?);
        }
        Ok(generated)
    }
}
