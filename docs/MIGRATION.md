# Migration from Mosaic

This repository was extracted from the Mosaic working tree without deleting or moving files from Mosaic.

## Provenance

- Source repository: `CTRLZer0/Mosaic`
- Source working-tree base at extraction: `9862920cfdec4eb1ed5ceb2ec5863d2672719429`
- Extracted history: compatibility engine, CLI/shimgen/audit tooling, Compatibility Studio, shared Studio models and selected engine tests.
- The source tree had in-progress changes in `CompatibilityAnalyzer.h`, `CompatibilityAnalyzer.cpp` and `GuestClosureInspector.cpp`; the current working-tree versions were intentionally carried into the migration instead of being discarded.

`git filter-repo` was used on a separate clone, so the original Mosaic checkout was never rewritten.

## Deliberate non-step

Mosaic does not consume Mosaic Toolchain yet. The source remains duplicated during the migration window so runtime development can continue without a forced dependency transition.

Switching Mosaic to this repository is a later integration operation and must be done only after explicit approval. At that point the expected direction is Mosaic -> Mosaic Toolchain, not Mosaic Toolchain -> Mosaic.

## Migration sequence

1. Preserve the current engine/Studio behavior and tests in this repository.
2. Establish a portable backend model independent of `mosaic::loader` public types.
3. Move Mach-O closure inspection behind the backend boundary.
4. Add ELF, PE/COFF and Android package/DEX backends with their own fixtures.
5. Move compatibility analysis from format-owned types to the normalized dependency model.
6. Validate Studio, CLI and offline audit against the same engine contracts.
7. Only then replace the duplicated engine inside Mosaic with a third-party dependency.
