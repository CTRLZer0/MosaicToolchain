#!/usr/bin/env python3
"""Generate Dependency Engine export contracts from concrete provider artifacts."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def run(command: list[str]) -> str:
    return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def archive_exports(path: Path) -> set[str]:
    symbols: set[str] = set()
    for line in run(["xcrun", "nm", "-gU", str(path)]).splitlines():
        match = re.search(r"\s[STDBCR]\s+(_\S+)$", line)
        if match:
            symbols.add(match.group(1))
    return symbols


def macho_exports(path: Path) -> set[str]:
    output = run(["dyld_info", "-exports", str(path)])
    symbols: set[str] = set()
    for line in output.splitlines():
        match = re.match(r"^\s*(?:0x[0-9a-fA-F]+|\[re-export\])\s+(\S+)", line)
        if match:
            symbols.add(match.group(1))
    return symbols


def exports(path: Path) -> set[str]:
    return archive_exports(path) if path.suffix == ".a" else macho_exports(path)


def parse_provider(value: str) -> tuple[str, Path]:
    provider, separator, raw_path = value.partition("=")
    if not separator or not re.fullmatch(r"[A-Za-z0-9._+-]+", provider):
        raise argparse.ArgumentTypeError("provider must be RUNTIME_PROVIDER=/path/to/artifact")
    path = Path(raw_path).expanduser().resolve()
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"provider artifact is missing: {path}")
    return provider, path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", action="append", type=parse_provider, default=[], required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    providers: dict[str, set[str]] = {}
    artifacts: list[dict[str, object]] = []
    for provider, path in args.provider:
        symbols = exports(path)
        if not symbols:
            raise SystemExit(f"provider artifact exposes no symbols: {provider}={path}")
        providers.setdefault(provider, set()).update(symbols)
        artifacts.append({
            "provider": provider,
            "artifact": path.name,
            "sha256": sha256(path),
            "exportCount": len(symbols),
        })

    document = {
        "schemaVersion": 1,
        "providers": {key: sorted(value) for key, value in sorted(providers.items())},
        "artifacts": artifacts,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for provider, symbols in sorted(providers.items()):
        print(f"{provider}: {len(symbols)} concrete exports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
