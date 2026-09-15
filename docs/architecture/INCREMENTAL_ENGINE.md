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
