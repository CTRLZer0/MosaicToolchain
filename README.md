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
.build/core/mosaic-deps inspect --json /path/to/artifact
```

Build-version fingerprints and verified on-demand metadata packs are documented in [`docs/METADATA.md`](docs/METADATA.md).

## Run the Python engine tests

```sh
python3 -m pytest -q \
  scripts/test_audit_guest_compatibility.py \
  scripts/test_compatibility_workflow.py \
  scripts/test_objc_abi_catalog.py \
  scripts/test_objc_abi_oracle.py \
  scripts/test_dependency_metadata.py \
  scripts/test_apple_bundle_metadata.py \
  scripts/test_build_initialization_corpus.py \
  tools/shimgen/test_shimgen.py
```

For armv7/armv7s guests, `compatibility_workflow.py` also authors an
`objc-abi.mosaicabi` artifact. The authoring step asks Clang to emit exact
Objective-C method encodings for the active iPhoneOS SDK and never guesses
pointer-sized Apple typedefs from the host ABI. It is an analysis-time step;
the portable dependency parser itself does not invoke Xcode or subprocesses.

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

Mosaic consumes this repository as the pinned `third_party/MosaicToolchain` dependency. Dependency/compatibility engine changes belong here; Mosaic keeps only runtime adapters and consumer integration. Update the pinned revision only after standalone Toolchain validation and Mosaic regression tests agree on behavior.

## License

AGPL-3.0-only. See `LICENSE`.
