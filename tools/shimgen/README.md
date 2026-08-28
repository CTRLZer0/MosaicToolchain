# shimgen

Generates ABI-safe compatibility sources from the JSON emitted by
`scripts/audit_guest_compatibility.py`. The same command accepts the older
`mosaic.api-diff/1` shape for migration.

The generator is deliberately conservative:

- Objective-C class and metaclass imports become identity-only classes;
- pointer-sized data imports become exported null placeholders;
- C functions, C++ symbols, Swift metadata, and ivars go into
  `UNRESOLVED.md` and are not guessed.

The last rule is important. A function with the wrong return type, callback
ABI, structure layout, or ownership convention may load successfully and then
corrupt the guest. Those entries must be implemented in the category-specific
shim with the real SDK declaration or forwarded to an iOS equivalent.

## Usage

```bash
python3 scripts/audit_guest_compatibility.py \
  /path/to/Guest.app \
  --shim-root ios/MosaicAOT/.build/sym/Debug-iphoneos \
  --output /tmp/mosaic-compatibility.json

python3 tools/shimgen/shimgen.py \
  --diff /tmp/mosaic-compatibility.json \
  --out-dir ios/MosaicAOT/.build/generated-shims
```

The generated `.m` files are grouped by provider shim, for example
`MosaicAppKitCompat.generated.m` and `MC.generated.m`. Add them to the
corresponding Xcode target only after reviewing the report. The generated
files are build artifacts and should normally remain under `.build/`.

The build script invokes `--empty` when no guest was selected. This keeps the
generated source references valid without coupling a generic build to one
application.
