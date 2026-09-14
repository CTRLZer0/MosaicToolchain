# Dependency backend model

`mosaic::dependency::Engine` is a dispatcher. It owns no Mach-O-, ELF-, PE- or Android-specific policy.

Each backend implements `mosaic::dependency::Backend` and provides:

1. a stable backend identifier;
2. capability metadata;
3. a bounded `probe()` score from 0 to 100;
4. `inspect()` producing the normalized report.

The engine reads only a small prefix for backend selection. The winning backend then owns parsing and closure expansion. A specific backend should score above the generic `header-probe` fallback when it can provide authoritative dependency semantics.

## Normalized contract

Backends emit `Image` records containing:

- binary format, platform and architecture;
- direct dependencies;
- symbol imports and their providers;
- exports;
- failures associated with concrete images/paths.

Format-specific details should stay behind the backend unless a portable semantic is genuinely required by routing or compatibility analysis.

## Planned backends

### Mach-O

`macho` is the authoritative in-process backend for Mach-O. It performs bounded thin/FAT inspection, selects dependency slices in the root architecture family, resolves local `@loader_path`/`@executable_path`/`@rpath` closure edges, decodes classic dyld imports and export tries, and supplements symbols from `LC_SYMTAB`. armv7/armv7s are first-class architectures alongside modern 64-bit slices.

System install names remain external closure edges rather than being resolved against the host filesystem. Images that use import formats not yet decoded by the backend, such as chained fixups, are still inspected but carry an explicit failure record instead of being reported as fully covered.

### ELF

Parse `DT_NEEDED`, SONAME/RPATH/RUNPATH, dynamic symbols and architecture from ELF metadata. Linux and Android share ELF mechanics but should use platform adapters for search paths, namespace/linker rules and system-provider classification.

### PE/COFF

Parse the import table, delay imports, exports, machine type and API-set/provider resolution. Windows runtime/provider policy stays outside the generic PE parser.

### Android

Treat APK/AAB containers and DEX as a graph rather than forcing them through ELF. The Android backend can combine manifest/package metadata, DEX class/method references and contained native ELF libraries into one report.

## Rules for new backends

- No application-specific routing tables in a parser.
- No host-only subprocess is part of the canonical parser if a bounded in-process parser is practical.
- Report weak/optional references distinctly from strong blockers.
- Preserve provider identity instead of flattening every import to a symbol set.
- Add deterministic fixtures for malformed/truncated inputs and architecture variants.
- Keep container/package discovery separate from binary parsing when the distinction is useful.
