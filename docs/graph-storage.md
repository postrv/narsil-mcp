# Project knowledge graphs

With `--graph`, each canonical project root has a RocksDB directory under `<project-cache>/graphs/`. Opening the same project alone or with other projects reuses that directory. A SPARQL query can join data from all active projects. The owner builds the combined query view in memory on demand and refreshes it after a graph changes.

The first canonical project root in sorted order receives unscoped RDF imports for the group. Those imports remain available whenever that project is active. Supply an explicit `--graph-path <directory>` to retain a particular shared database for generated facts and imports. An explicit database binds each project name to its canonical root. If two unrelated roots use the same name, the later project receives its canonical path as its RDF identifier.

## Migrating an existing graph

1. Stop any process writing the old database. Record its path and back it up with the database closed. Older installations used `<index-path>/graph`. Preview builds also used `<index-path>/graphs/<hash>`, with the hash determined by the configured project roots.
2. To verify a known imported triple before migration, start the server with the original roots, `--graph`, and `--graph-path <old-directory>`. Run `sparql_query` with an ASK query such as `ASK { <urn:my-project> <urn:my-note> "reviewed" }`, substituting a triple from your data. For named graphs, include the graph name inside the query. Stop this server.
3. Start the server with `--graph`, the same roots and the same routed cache directories. A previous single-project preview graph is reused in place. For an old group database, supply the same collection of roots on its first launch for the new version to recognize the group. The owner transactionally copies imported facts from the exact old group database and recognized `<project-cache>/graph` databases into the first active project's store. It reconstructs generated code facts from the current checkout. It records a completed import so later launches skip that copy.
4. Wait for `get_index_status` to report completion and repeat the ASK query without an explicit graph path. Also check a known current symbol and verify that it is available when the same project is opened with a different set of roots.

Old group and shared databases remain on disk. Keep the backup and verify your imported data before deciding whether to archive the old directories. To continue using a database at a custom location directly, pass its existing path to `--graph-path`.
