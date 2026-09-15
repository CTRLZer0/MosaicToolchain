# On-demand dependency metadata

The Dependency Engine derives build facts from the artifact itself. Mach-O images expose architecture, platform, deployment target, SDK version, `LC_SOURCE_VERSION`, and `LC_BUILD_VERSION` tool records such as Clang, Swift and the linker. Apple bundle authoring tools may additionally read `DTXcode`, `DTXcodeBuild`, `DTSDKName`, `DTSDKBuild`, `DTCompiler` and related `Info.plist` provenance when those keys are present.

Network enrichment is deliberately outside binary parsing. The parser is deterministic and offline; `scripts/resolve_dependency_metadata.py` optionally resolves small metadata packs after inspection. Guest-controlled strings never become download URLs.

## Metadata index

An index is UTF-8 JSON with schema version 1:

```json
{
  "schemaVersion": 1,
  "packs": [{
    "id": "ios-10.3-arm32-objc",
    "kind": "objc-abi",
    "platform": "iOS",
    "architectures": ["armv7", "armv7s"],
    "sdk": "10.3.0",
    "url": "packs/ios-10.3-arm32.mosaicabi",
    "sha256": "<64 lowercase hex characters>",
    "size": 575469
  }]
}
```

Optional `tools`, `sdkBuild`, and `xcodeBuild` constraints make selection stricter. Packs are selected only on exact constraints; the resolver never silently substitutes a different SDK generation.

## Safety and cache

Network access is off by default. With `--allow-network`, only HTTPS sources are accepted. Indexes are capped at 2 MiB, packs at 32 MiB, declared sizes are checked, SHA-256 is mandatory, and verified files are stored in a content-addressed cache. Metadata is analysis data, not executable guest code.

Generate a report and resolve metadata with:

```sh
.build/core/mosaic-deps inspect --json /path/to/AppBinary > /tmp/app.json
python3 scripts/resolve_dependency_metadata.py \
  --report /tmp/app.json \
  --bundle /path/to/App.app \
  --index /path/or/https/url/to/index.json \
  --cache ~/.cache/mosaic/metadata
```

A future CTRLZer0-hosted index can therefore publish SDK symbol manifests, API availability tables and `.mosaicabi` catalogs independently from the engine itself. Historical SDK-derived packs let analysis use the SDK generation an application was actually built against rather than whichever Xcode happens to be installed on the analysis host.
