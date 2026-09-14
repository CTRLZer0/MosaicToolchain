# Mosaic Toolchain development guide

## Source of truth

This repository is the new home for Dependency Engine, compatibility-authoring logic and Mosaic Compatibility Studio. New portable dependency analysis belongs here, not in new parallel routing tables inside Mosaic.

## Backend boundary

Do not add another universal parser switch to `Engine`. Add or extend a `mosaic::dependency::Backend` instead. Format parsers own binary-format mechanics; platform adapters own platform search/provider semantics; compatibility policy consumes normalized reports.

Keep Mach-O, ELF, PE/COFF and Android/DEX implementation files separate. ARM32 is an architecture capability, not a one-off application mode.

## Migration safety

Mosaic now consumes this repository as a pinned `third_party/MosaicToolchain` dependency. Keep public engine behavior stable for Mosaic consumers, preserve the legacy CLI/build paths, and validate host plus iOS embedding before changing shared compatibility APIs.

When importing an in-progress Mosaic fix, preserve the exact working-tree change and identify the Mosaic base commit in the commit message when useful.

## Validation

For portable core changes run:

```sh
cmake -S . -B .build/core -DCMAKE_BUILD_TYPE=Debug
cmake --build .build/core
ctest --test-dir .build/core --output-on-failure
```

For audit/shimgen changes run the focused Python suite described in `README.md`.

For Studio changes regenerate the Xcode project with XcodeGen and perform a no-sign Debug build. Studio must build using only paths inside this repository.
