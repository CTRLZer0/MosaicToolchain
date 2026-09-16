# Incremental Dependency Engine

The dependency engine treats analysis as a persistent incremental computation rather than a one-shot parser.

## Layers of reuse

1. **Content witness** — a persistent stat witness avoids rehashing unchanged files. Suspicious or changed metadata falls back to a full content fingerprint.
2. **Observed-input manifest** — cached inspections record files that were read and candidate paths that were probed but missing. A child change or a newly appearing candidate invalidates the inspection even when the root binary is unchanged.
3. **Normalized report** — every backend translates native data into the shared `InspectionReport` model.
4. **Semantic projections** — closure, symbol, reference and type projections deliberately exclude paths, build metadata and diagnostics. Their combined planning key is an invalidation firewall.
5. **Persistent incremental state** — the summary, stable symbol/family indexes and call graph survive between invocations in `.mdstate` entries.
6. **Semantic state reuse** — after a changed binary is parsed, an unchanged planning projection can reuse an older incremental state and promote it under the new content key.

## Incremental contract

A byte-level change is not automatically an analysis-level change. A consumer should depend on the smallest projection that contains the facts it actually uses. This prevents unrelated binary changes from cascading through expensive planning work.

Runtime evidence and support updates can use the deferred APIs to mutate only touched symbols and families. Ordering is materialized only when a ranked result is required.

## Backend guidance

Backends should report every filesystem observation that can influence resolution. This includes successful reads and failed probes such as `@rpath` candidates. The cache layer is format-independent, so Mach-O, ELF, PE/COFF, DEX/APK and future formats share the same invalidation semantics.

Future per-image/member caches should use the same projection keys to stop propagation when a reparsed child produces an unchanged normalized result.

## Per-image summary cache

Closure inspection now has a second incremental boundary below the root report.
Each backend may persist a compact normalized `Image` summary keyed by the artifact
fingerprint plus a backend/query version. Mach-O uses this to reuse unchanged
dylibs/framework members independently when another member changes.

The normalized image carries dependency search paths and import-completeness state,
so closure expansion no longer requires retaining the parser-specific Mach-O AST.
The same model maps naturally to ELF RPATH/RUNPATH and future PE/DEX search data.

This follows the ThinLTO split between cheap per-module summaries and a global
combined index: local parse work is reused independently and only the global view
is recomposed. The next storage tier should reduce cold-population cost by pairing
path/stat or intrinsic binary identities with the strong content-addressed cache.

### Deterministic frontier parallelism

Closure expansion is breadth-first and deterministic. A backend may parse a newly discovered
frontier concurrently, but results are merged in discovery order so scheduler timing never changes
the normalized report or its projection keys. `InspectionRequest::maximumParallelism` controls the
upper bound; zero enables a conservative auto policy, while `mosaic-deps --jobs N` is an explicit
override. Auto mode accounts for aggregate frontier bytes because binary parsing and callsite scans
can become memory-bandwidth bound; small frontiers stay sequential instead of paying thread/cache
contention for no useful latency reduction.

### Demand-driven reference projections

Planning now distinguishes `Summary`, `Reachability`, and `Full` inspection detail.
`Summary` materializes closure and symbols without callsites, `Reachability` preserves the
Full symbol universe but scans only functions reachable from the query entry points, and
`Full` remains the exhaustive graph required by refinement. Reachability is propagated
across image boundaries through exported symbols and is query-keyed by its roots. This
keeps partial reference graphs from being reused as exhaustive graphs while allowing
entry-point planning to avoid scanning unrelated executable code.

### Single-read artifact snapshots

On a cold image-cache miss, hashing and parsing share the same immutable byte snapshot. The cache first tries the stat witness without opening the artifact; only a witness miss reads bytes. Those bytes produce the same stable SHA-256 content key and are then passed directly to the backend parser if the image summary is also absent.

The snapshot path validates the file witness before and after the read/hash operation, so a concurrently modified artifact is never published under a stale fingerprint. This keeps warm runs metadata-only while eliminating duplicate cold reads. The API is backend-neutral at the cache/fingerprint boundary and can be reused by ELF, PE/COFF, DEX and archive-member loaders.

### Compact relation index

Warm incremental states persist the static call/reference graph as a canonical CSR-like relation index:
unique lexically ordered symbol IDs plus forward/reverse offset and target arrays. Repeated edge strings are
not persisted. `refine` traverses integer IDs and only materializes names for result nodes. Legacy string maps
remain a construction/fallback surface for source compatibility, but cached states use the compact relation as
the primary representation. This makes graph queries suitable for long-lived Studio sessions and also reduces
multi-process CLI state load cost.

### Compact per-image reference projections

Full per-image summaries use a dual reference representation. Public/default inspection still materializes
`ReferenceEdge` strings, while incremental planning can request compact-only images backed by one symbol blob,
numeric offsets and fixed-size edge records. Projection hashing, CHA/RTA and global CSR construction consume a
non-owning reference view, so planning no longer reconstructs repeated `from`/`to` strings merely to intern them
again. The `.mdimage` schema is versioned independently (`MDIMG004`) and bulk-transfers edge records through
the compressed stream. Planning persists per-image summaries plus the observed-input manifest rather than
duplicating the Full graph in the monolithic report cache.

On the development Xcode `swift-frontend` Full refinement workload, the compact planning path reduced first-run
latency from roughly 8.66 s to 7.44 s, peak RSS from about 782 MB to 738 MB, and cache footprint from roughly
28.36 MB to 11.15 MB while preserving byte-identical output. Default `inspect --json` remains byte-identical
across no-cache, cold-cache and warm-cache runs.

### Reverse impact queries

The compact reference index also supports reverse-impact traversal. `mosaic-deps impact`
starts from one or more symbols and follows callers transitively, reporting affected symbols,
actionable demands, static-reference weight and consumer images. This is intended as the
foundation for Studio workflows such as “what does this shim unlock?” without rebuilding the graph.

### Differential fact propagation

Support and runtime updates can be represented as an `IncrementalDelta`. Only symbols whose
facts changed seed the propagation frontier; reverse dependencies are then visited from that delta
until a fixed point, budget or depth boundary is reached. The full demand set is not rescanned.
`mosaic-deps delta` exposes the same update model for tooling and Studio integrations.

### Profile-guided prewarming

Runtime evidence can be converted into a bounded prewarm plan. Hot symbols are selected by hit
coverage, then candidate images are ranked by hotness, static reference density and estimated parse
cost. `mosaic-deps prewarm` materializes only the selected images with closure expansion disabled,
using the target architecture as a cache key hint for fat binaries. Operational size hints never enter
semantic projection fingerprints.

### SCC leverage analysis

The compact reference index can be condensed into strongly connected components before ranking work. `mosaic-deps leverage` uses an iterative SCC walk, a cheap coarse ranking over every actionable demand, and exact reverse-impact traversal only for the top rerank budget.

This avoids recursive graph walks, prevents recursive cycles from inflating unlock estimates, and makes the output directly useful for prioritizing shims or compatibility work. The query reports affected/actionable symbols, consumer images, SCC size, static/runtime evidence, and truncation.

On the Xcode `swift-frontend` corpus used during development, a 145k-symbol / 746k-edge warm state can rank 128 exact candidates in roughly 0.3 seconds on the development machine.
### Packed warm-state symbol tables

`MDSTAT04` stores the compact reference-index symbol table as one contiguous byte blob plus numeric offsets. Cold-built states may still use `vector<string>` while constructing the graph, but persisted warm states avoid one heap allocation per symbol and expose stable ID-based `symbol()` / `findSymbol()` accessors.

On the development `swift-frontend` state (about 145k graph symbols), this reduced a warm `refine` from roughly 0.36 s to 0.21 s and a 30-process batch from roughly 10.59 s to 6.89 s, with byte-identical refinement output.
### Shared reference graph objects

`MDSTAT05` separates query-specific state from the immutable compact reference graph. Artifact-keyed and semantic states store only a graph key, while a content-addressed `.mdgraph` contains the packed symbol table and CSR edges once.

A small stat witness validates unchanged graph sidecars without re-hashing the canonical graph on every warm load. Corrupted or changed sidecars fall back to strong validation and are discarded on mismatch. On the development `swift-frontend` state, two equivalent states dropped from roughly 9.4 MB total to 4.9 MB while keeping first-warm `refine` around 0.21 s; a 30-run batch measured about 5.8 s.

### Bulk cache codec

The binary cache codec transfers fixed-width integers and CSR `uint32_t` vectors in bulk instead of issuing one zlib read/write call per byte or per element. The on-disk representation remains little-endian and backward-compatible with existing cache entries.

On the development `swift-frontend` state this reduced warm `refine` latency from roughly 0.21 s to 0.07 s, a 30-process batch from about 5.83 s to 2.18 s, and in-process state loading from about 200 ms to about 58 ms.

### Zero-copy projection canonicalization

Projection-key sorting uses non-owning string views rather than materializing temporary symbol-name tuples for every comparison. On the development `swift-frontend` closure this reduced a report-to-state cold rebuild from roughly 9.7 s to 8.0 s with byte-identical query output.

### Canonical multiset projection digests

Projection v2 hashes each dependency/import/export/reference/type record once into a stable 128-bit record digest, sorts fixed-size digests, and folds that canonical multiset into the projection key. This preserves order independence while avoiding repeated long-symbol comparisons during sorting. On the development `swift-frontend` closure, report-to-state rebuild fell from roughly 8.0 s to 6.9 s after the earlier zero-copy sort improvement, with byte-identical refinement output.

### Entry-gated reachability analysis

The combined summary no longer constructs temporary direct/CHA call graphs, subtype tables or RTA reachability when a query has no entry points. Reference edges are still retained in the persistent compact graph for `refine`, `impact` and differential queries. On the development `swift-frontend` workload this reduced the report-to-state cold rebuild from roughly 6.9 s to 5.3 s with identical refinement output; `_main` entry-point output remains byte-identical to the previous reachability/full baselines.

### Semantic donor discovery

`mosaic-deps donors` treats compatibility work as a sparse API-set search rather than byte-level fuzzy matching. The subject's consumer API context is normalized across binary families (for example Mach-O `_foo` and ELF `foo`, plus owner-qualified method tails) and queried against an inverted export index.

Candidate generation is exact over posting lists. Rare shared API tokens receive higher IDF-like weight, then candidates are reranked with exact overlap and Jaccard similarity. Exact symbol matches and normalized cross-platform matches are reported separately, so tooling can distinguish direct implementations from likely semantic donors.

The CLI accepts one subject plus an explicit donor corpus and inspects each artifact in Summary/root-only mode, allowing existing per-image caches to make repeated searches cheap. On the development Xcode corpus, querying `swift-frontend` for `_swift_retain` ranks `libswiftCore.dylib` first with an exact match and hundreds of shared normalized API tokens; the warm search completes in a few hundredths of a second.

### Reusable donor corpus index

Donor corpus construction is separated from donor queries through `DonorIndex`. Normalized export sets and posting lists are built once, then `queryDonorIndex` can service many compatibility gaps without rescanning or re-interning corpus exports. `buildDonorPlan` remains as a convenience wrapper for one-shot callers.

On a synthetic development benchmark with 400 donor images and 100,000 export postings, rebuilding the corpus for 50 queries took about 3.17 s. Building one resident index took about 62 ms and the same 50 queries about 41 ms total, while producing the same posting traversal results. This is the intended integration path for long-lived Mosaic Studio sessions.

`mosaic-deps donors` can also accept multiple `--symbol` values. The explicit donor corpus is indexed once per invocation and every requested gap reuses the same postings. On the development Xcode corpus, four Swift runtime gaps completed in about 0.09 s in one warm batch versus roughly 0.26 s as four separate warm processes, with `libswiftCore.dylib` ranked first for each query.

### Persistent donor corpus indexes

Donor corpora can now be stored as immutable `.mdonor` indexes keyed by a domain-separated SHA-256 digest of the donor artifact content keys. A warm process validates only artifact witnesses/content keys, then loads the posting lists directly without re-inspecting donor images. On the Xcode Swift donor corpus used during development, the first build took about 2.75 s while the next process completed in about 0.03 s with `donor-index-hits=1`, zero donor image misses/stores, and identical ranking output. Corrupted `.mdonor` objects are discarded as cache misses and the format participates in normal cache pruning.

### Incremental donor shards

The donor cache has a two-level layout: immutable per-artifact L1 shards plus a merged L2 corpus index. On an L2 miss, unchanged donors are loaded from their content-keyed shards and only changed donors are reinspected; shard merges deduplicate artifact/image/path identities before rebuilding global postings. In the Xcode donor test, changing only one of four donor copies produced three shard hits, one shard miss/store and one donor image reinspection, reducing rebuild latency from about 2.80 s cold to about 0.09 s while preserving identical ranking output.

### Prevalidated artifact fingerprint hints

Higher-level orchestrators that already resolved a root content key can attach that key together with the exact stat witness to an inspection request. The Mach-O backend accepts the hint only while the current root size/mtime still matches; stale hints fall back to normal strong fingerprinting. In the copied Xcode donor corpus this reduced cold full-content fingerprints from nine to five, and a one-donor incremental rebuild from two hashes to one, without changing ranking output.

### Android APK member summaries

APK DEX and native ELF members now use independent content-addressed image summaries. The ZIP layer separates compressed reads from decode/inflate, so the backend hashes the compressed member once, checks the member image cache before decompression, and reuses the same compressed buffer on a miss. Changing one member therefore leaves unchanged `classes*.dex`/`.so` images green across APK revisions. The ZIP reader also bounds compressed allocation separately from uncompressed size. The synthetic APK regression verifies a warm 2/2 member hit and then a one-member rewrite producing exactly one hit plus one miss/store.

### Weighted donor coverage

`donor-cover` reuses the persistent donor inverted index to choose a small set of images that maximizes weighted subject-API coverage. Strong imports and frequently referenced/runtime-observed APIs receive more weight. Selection is incremental over posting lists: when a donor is chosen, only postings for newly covered tokens have their remaining gain updated. This avoids rescanning the whole corpus for each greedy step and stops early when additional donors provide no new coverage.

### Closure-derived donor coverage

`donor-cover --closure` builds the donor corpus directly from the subject's resolved dependency closure. The root image remains the subject while resolved child images become donor candidates. It uses `InspectionDetail::Summary`, so warm runs reuse query-aware per-image summaries without polluting the full inspection report cache. On the Xcode `swift-frontend` corpus, eight automatically selected closure donors cover roughly 67% of the weighted root import demand while warm execution remains interactive.

### Gap clustering
`mosaic-deps gaps` groups root imports by resolved provider, DEX/OO owner, Objective-C family, special lookup mode, or native-unresolved fallback. Clusters aggregate static/runtime weight and report whether matching donor images already exist in the resolved closure. This keeps resolution failure explicit instead of treating missing evidence as a proven dependency.

### Zero-copy APK member reads
For sufficiently large parallel APK inspections, the ZIP layer may map the archive read-only and expose validated spans over compressed members. Hashing and inflate then consume the mapped bytes directly, avoiding one compressed-buffer allocation/copy per member; streaming remains the fallback and the cache identity is unchanged.

### Cost-aware donor coverage
`donor-cover --cost api` ranks marginal coverage against the square root of the donor API surface. The raw API count is still reported as estimated cost; the sublinear scoring avoids over-penalizing foundational libraries while preferring compact donors when coverage is comparable. `--cost uniform` remains the compatibility/default policy.

`donor-cover --cost api --cost-budget N` adds a hard API-surface budget. Plans expose per-step `cumulativeCost` plus `costBudgetExhausted`, so callers can render a coverage/cost frontier or stop work when a porting budget is consumed.

`donor-cover --cost size` uses persisted physical artifact size as a second cost axis, reported in MiB. This is intentionally separate from `api`: API surface approximates semantic porting complexity, while binary size approximates ingestion/storage cost. Virtual members without an independent physical path use a neutral fallback rather than a fabricated size.

Android member workers use longest-processing-time-first scheduling while preserving original ZIP result slots. On a deliberately skewed 124 MiB APK (20 medium ELF members followed by one 42 MiB member), 4-worker no-cache inspection improved from a 0.41 s median to 0.30 s with byte-identical output.

### Memory-aware member scheduling
`InspectionRequest::maximumWorkingSetBytes` bounds transient Android decode/parse buffers without throttling image-cache hits. The CLI exposes it as `--memory-mib N`; zero uses an automatic per-worker budget. A member larger than the budget may run alone to avoid deadlock/rejecting valid artifacts. Cache stats expose `workingSetWaits` and `peakWorkingSetBytes` for tuning.

- Mach-O path parsing now prefers a read-only file mapping, with buffered-read fallback. On swift-frontend this removed the dominant copy cost from no-cache Summary/Reachability parsing while preserving identical parser output.

- Cold Mach-O cache misses now reuse the same read-only mapping for SHA-256, image-cache lookup, and parsing. Artifact witnesses are rechecked after hashing and parsing so mapping never weakens snapshot consistency.

- The CLI no longer publishes legacy `.mdplan` entries on every planning miss or semantic promotion. The richer `.mdstate` path is the only automatic planner cache; explicit `load/storeAnalysis` APIs remain available for compatibility.

- Artifact-keyed and semantic `.mdstate` entries now share the same immutable state payload when possible: the cache publishes a hard-link alias and falls back to a file copy or ordinary serialization on unsupported filesystems.
