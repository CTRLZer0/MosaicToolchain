# Mosaic Compatibility Studio

Compatibility Studio is the native macOS frontend for Mosaic's portable compatibility engine. It authors, validates, analyzes and compiles compatibility updates without rebuilding the mobile application, while `mosaic-compat` exposes the same engine to scripts, CI and contributors who do not need the GUI.

The design rule is simple: **frontends do not own compatibility logic**. SwiftUI, the CLI and the future mobile interface consume the same C++ project schema, support-pack codec, registry, analysis engine and learning model.

## Goals

- ship compatibility metadata independently from Mosaic application releases;
- let contributors author support changes through both a native GUI and a complete CLI;
- keep runtime lookup fast and deterministic;
- reuse the existing `ShimRegistry` and legacy shim infrastructure instead of replacing it;
- share Apple-side models and visual primitives between iOS and macOS;
- keep analysis and learning portable enough to run on iOS/iPadOS later;
- learn reusable compatibility gaps from runtime evidence without creating application-specific runtime branches;
- leave the binary format extensible for selector tables, symbol aliases, behavior recipes, resources and signatures.

## Engine-first architecture

The compatibility subsystem is split by responsibility:

- `ShimRegistry` remains the runtime hot path. Component lookup stays O(1)-average and support updates are applied before execution rather than interpreted during every symbol lookup.
- `SupportProjectCodec` is the dependency-free C++ source of truth for `.mosaicproj` validation and canonical JSON. GUI and CLI therefore cannot silently diverge on project semantics.
- `SupportPack` owns the compact `.mosaicpack` binary ABI.
- `CompatibilityAnalyzer` inspects bundles, Mach-O metadata and dependency disposition.
- `CompatibilityEngine` coordinates profile loading, support-pack overlays, incremental bundle analysis and compatibility suggestions.
- `CompatibilityKnowledgeBase` turns generic runtime evidence into confidence-ranked candidate work items.

The engine has no SwiftUI/AppKit dependency. The same library can be linked by a future mobile frontend without porting the Studio application itself.

## Analysis performance

Compatibility analysis is a cold-path operation, but it still needs to be cheap enough for interactive use on iPad-class hardware. `CompatibilityEngine` therefore keeps a bounded in-memory cache keyed by a lightweight bundle fingerprint derived from the canonical bundle path and relevant `Info.plist`, executable and framework metadata.

Repeated analysis of an unchanged bundle reuses the parsed report and avoids reparsing Mach-O load commands and dependency state. Cache capacity is bounded and old entries are evicted by access stamp. Support-pack reloads invalidate the cache because dependency disposition may have changed.

The learning database is deliberately kept out of runtime dispatch. It is consulted only by analysis/authoring surfaces, so additional evidence does not make guest symbol or framework lookup slower.

## Three formats, three responsibilities

### `.mosaicproj`

The project format is the editable source document used by Compatibility Studio and `mosaic-compat`. Version 1 is UTF-8 JSON with a Mosaic-specific extension and schema.

Current top-level fields:

- `formatVersion`
- `name`
- `identifier`
- `version`
- `minimumMosaicVersion`
- `shims`

`src/compatibility/SupportProject.*` provides the canonical parser, validator and deterministic encoder. The shared Swift model in `apple/MosaicShared/SupportProject.swift` is a presentation/editing model; Studio passes project data through the C++ canonicalizer when opening, saving and building.

The parser is bounded by document size, nesting depth and shim count, validates enum values and rejects duplicate component identities.

### `.mosaicpack`

The runtime format is binary and optimized for validation plus compact loading. Version 1 uses:

- 8-byte magic: `MOSPACK\0`
- 64-byte fixed header
- 32-byte section directory entries
- 8-byte section alignment
- fixed-stride descriptor records
- one deduplicated NUL-terminated UTF-8 string pool
- a whole-file FNV-1a integrity value with the hash field treated as zero

The current encoder emits two sections:

| Type | Section | Purpose |
| ---: | --- | --- |
| 1 | Descriptor table | Fixed-size runtime shim descriptors |
| 2 | String pool | Deduplicated descriptor strings |

The v1 namespace reserves section identifiers for selector tables, symbol tables, recipe bytecode, resource indexes and signatures. Readers locate sections by type rather than relying on hard-coded offsets, so later capabilities can be added without changing the fast descriptor layout.

The integrity hash detects accidental corruption and malformed downloads. **It is not an authenticity mechanism.** Network-distributed packs must remain disabled until the source pipeline verifies a cryptographic signature against an explicit Mosaic trust store.

### `.mosaicknowledge`

The knowledge file is portable runtime evidence, not executable code. It stores aggregated observation kind, component, subject, detail and hit count in an escaped, versioned text format.

Recognized generic evidence currently includes:

- missing dependencies;
- missing symbols;
- Objective-C `unrecognized selector` failures;
- compatibility fallback/stub hits;
- launch failures and successes;
- crash/stability signatures.

The database is bounded and indexed for O(1)-average evidence aggregation. Repeated evidence raises a candidate's confidence score; it never changes the runtime automatically.

## Controlled self-evolution

Mosaic's compatibility loop is designed to improve from real executions without turning support updates into arbitrary downloaded native code:

1. analyze an application and classify its dependencies;
2. run it through Mosaic;
3. ingest generic runtime evidence from the log;
4. aggregate repeated signatures in the knowledge base;
5. rank candidate dependency, selector, symbol, fallback or stability work by confidence;
6. review the candidate against native macOS semantics;
7. encode the accepted generic behavior as a project/support-pack update;
8. validate and hot-load the new pack;
9. feed later runs back into the same evidence model.

Suggestions intentionally expose `automatic=false` today. The system can discover and prioritize gaps by itself, but a confidence score is not proof that a guessed implementation is semantically correct. Future constrained recipe sections can automate more of the final step without allowing downloaded native Mach-O code.

## Runtime integration

`SupportPack` decodes a pack into the same `ShimDescriptor` objects used by the built-in compatibility registry. `SupportPack::applyTo()` calls `ShimRegistry::registerShim()`, so existing loader logic keeps its O(1)-average lookup and no application-specific routing is added.

`ShimRegistry::makeBuiltIn()` returns only the compiled baseline for tooling. `ShimRegistry::makeDefault()` adds validated packs from `MOSAIC_SUPPORT_PACK_DIR`. Files are loaded in lexical filename order; later files override earlier entries for the same component.

This is the bridge to the legacy shim infrastructure: built-in mappings remain the baseline, support packs are data-driven overlays, and every existing consumer of the default registry sees the same result.

## `mosaic-compat` CLI

The CLI is built with the normal Darwin host tools and links `mosaic::compatibility` directly.

```sh
mosaic-compat --help
```

### Analyze and suggest

```sh
mosaic-compat analyze /Applications/FreeCAD.app
mosaic-compat analyze /Applications/FreeCAD.app --pack-dir ./packs --profiles ./profiles --json
mosaic-compat suggest /Applications/FreeCAD.app --knowledge ./local.mosaicknowledge
mosaic-compat benchmark /Applications/FreeCAD.app --iterations 100
```

`benchmark` repeatedly analyzes the same bundle in one engine session and reports cache hits/misses and average elapsed microseconds.

### Learn from runtime logs

```sh
mosaic-compat learn ./freecad.log --knowledge ./local.mosaicknowledge
mosaic-compat knowledge ./local.mosaicknowledge
mosaic-compat knowledge ./local.mosaicknowledge --json
```

The CLI prints candidate kind, component/subject, evidence count, confidence and rationale. JSON output is available for automation.

### Project authoring

```sh
mosaic-compat project init freecad.mosaicproj \
  --name "FreeCAD support" \
  --id dev.mosaic.support.freecad

mosaic-compat project add-shim freecad.mosaicproj \
  --component AppKit \
  --category appkit \
  --install-name @rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat \
  --implementation mosaicReimplementation \
  --maturity functionalSubset

mosaic-compat project list freecad.mosaicproj
mosaic-compat project validate freecad.mosaicproj
mosaic-compat project remove-shim freecad.mosaicproj --component AppKit
mosaic-compat build freecad.mosaicproj -o freecad.mosaicpack
```

### Pack inspection

```sh
mosaic-compat pack validate freecad.mosaicpack
mosaic-compat pack inspect freecad.mosaicpack
mosaic-compat pack inspect freecad.mosaicpack --json
mosaic-compat pack apply-dir ./packs
```

## Native macOS application

The XcodeGen project is in `studio/`.

```sh
cd studio
xcodegen generate
open MosaicCompatibilityStudio.xcodeproj
```

The application is SwiftUI/AppKit and shares `studio/Shared` with the iOS target. Its Objective-C++ bridge calls the C++ project codec, pack encoder, compiled baseline registry and learning engine directly.

The current UI provides:

- project create/open/save through the shared schema;
- compiled Mosaic baseline browser;
- shim override editor and inspector;
- implementation/maturity editing;
- native `.mosaicpack` build/export;
- a Compatibility Intelligence tool window (`Shift-Command-I`);
- runtime-log import and confidence-ranked candidate fixes;
- project/build status surfaces using shared Mosaic UI primitives.

The Intelligence window deliberately does not apply candidates automatically. It exposes the same evidence model as the CLI and keeps contributor review explicit.

## Shared Apple infrastructure

`studio/project.yml` compiles `studio/Shared`; Mosaic may consume the same models again after the external dependency migration is approved. Platform-specific navigation, file pickers, window management and runtime integration stay in their respective targets. Shared authoring and suggestion presentation models plus semantic UI components live in the shared directory.

The deeper compatibility engine is C++, not Swift. This boundary prevents the desktop tool from becoming a parallel application architecture and makes a future on-device Compatibility Intelligence view primarily a presentation port.

## Planned format sections

The section directory is designed for the next compatibility layers:

1. **Selector table** — Objective-C class/selector declarations consumed by generic AppKit compatibility dispatch.
2. **Symbol table** — aliases, constants and forwarding recipes for C/CF-style exports.
3. **Recipe bytecode** — a constrained, non-native behavior format interpreted by Mosaic, allowing safe support expansion without downloading executable code.
4. **Resource index** — immutable data used by recipes and compatibility surfaces.
5. **Signature** — signer identity and cryptographic signature for source-distributed packs.

Executable Mach-O payloads are intentionally not part of the initial format. On iOS/iPadOS, downloadable executable code would conflict with platform code-signing constraints and would also create a much larger trust boundary. The recipe path extends behavior while keeping execution inside code already shipped with Mosaic.

## Validation rules

Pack readers reject data when any of the following is true:

- the file is smaller than the fixed header;
- magic or major version is unsupported;
- file size or section directory is inconsistent;
- a section range escapes the file or overlaps the header/directory area;
- required descriptor/string sections are absent or duplicated;
- descriptor stride/count does not match the v1 ABI;
- a string offset is outside the string pool or lacks a terminator;
- implementation/maturity values are outside the known enum range;
- a descriptor has an empty component identity;
- the integrity hash does not match.

Project readers additionally reject unsupported project versions, missing required fields, malformed JSON, oversized documents and duplicate component identities. These checks happen before descriptors are compiled or applied to the registry.
