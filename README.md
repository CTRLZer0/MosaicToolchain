# Mosaic Toolchain

Mosaic Toolchain contains the compatibility/dependency analysis stack that was originally developed inside [CTRLZer0/Mosaic](https://github.com/CTRLZer0/Mosaic), together with Mosaic Compatibility Studio.

The repository exists so dependency discovery, compatibility intelligence and authoring tools can evolve independently from the Mosaic runtime and support more guest/host combinations without turning Mosaic itself into the source of truth for every binary format.

## Components

- **Portable Dependency Engine** — C++20 backend registry and normalized dependency model under `src/dependency`.
- **Compatibility Engine** — the existing Mosaic compatibility, support-pack, semantic and learning implementation under `src/compatibility`.
- **`mosaic-deps`** — small portable CLI for the new backend layer.
- **`mosaic-compat`** — the extracted rich compatibility CLI while its Mach-O-facing pieces are migrated onto format backends.
- **Audit + shimgen** — the existing offline compatibility audit and conservative shim generator.
- **Mosaic Compatibility Studio** — native macOS authoring/laboratory application under `studio/`.

The Git history for the extracted components is preserved from Mosaic rather than being flattened into a single import commit.

## Architecture direction

The portable engine deliberately does not make Mach-O the universal internal model. Backends translate their native format into the normalized `mosaic::dependency` model and register with `Engine`:

- Mach-O: macOS/iOS, arm64/arm64e and legacy armv7/armv7s;
- ELF: Linux and Android native libraries;
- PE/COFF: Windows;
- DEX/APK: Android managed bytecode and package closure;
- future formats can be added without changing the dispatcher.

The built-in `header-probe` backend is only a safe format/architecture fallback. Full dependency, import/export and closure semantics belong in dedicated backends with higher probe priority.

See `docs/BACKENDS.md` and `docs/MIGRATION.md`.

## Build the portable core

```sh
cmake -S . -B .build/core -DCMAKE_BUILD_TYPE=Debug
cmake --build .build/core
ctest --test-dir .build/core --output-on-failure

.build/core/mosaic-deps backends
.build/core/mosaic-deps inspect /path/to/artifact
```

## Run the Python engine tests

```sh
python3 -m pytest -q \
  scripts/test_audit_guest_compatibility.py \
  scripts/test_compatibility_workflow.py \
  scripts/test_build_initialization_corpus.py \
  tools/shimgen/test_shimgen.py
```

## Build Mosaic Compatibility Studio

```sh
cd studio
xcodegen generate
xcodebuild \
  -project MosaicCompatibilityStudio.xcodeproj \
  -scheme CompatibilityStudio \
  -configuration Debug \
  -derivedDataPath ../.build/studio \
  CODE_SIGNING_ALLOWED=NO build
```

Studio consumes the compatibility sources in this repository; it no longer needs source paths from a Mosaic checkout.

## Mosaic integration

Mosaic is intentionally **not** switched to this repository yet. During migration the original sources remain in Mosaic, and Mosaic continues to build exactly as before. Once the standalone backend boundary is mature, Mosaic can consume this repository as a third-party dependency in a separate, explicitly approved integration step.

## License

AGPL-3.0-only. See `LICENSE`.
