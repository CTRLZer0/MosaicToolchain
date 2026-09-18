#!/usr/bin/env python3
"""Cross-check a mosaic-deps plan against the MosaicAndroid runtime sources.

The plan ranks the framework symbols an artifact demands. Symbols that are already handled by
a dedicated semantic still show up because the support file only records what a session
actually hit, so this tool greps the runtime for each demanded member and reports the ones
that look unimplemented. That turns the ranked plan into an implementation batch.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

SYMBOL_RE = re.compile(r"(L[^;]+;)->([^(:]+)(\(.*\)[^()]*|:.+)$")


def run_plan(deps: Path, apk: Path, trace: Path | None, support: Path | None,
             limit: int) -> list[str]:
    command = [str(deps), "plan", "--rta"]
    if trace and trace.exists():
        command += ["--trace", str(trace)]
    if support and support.exists():
        command += ["--support", str(support)]
    command.append(str(apk))
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    symbols: list[str] = []
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) < 6 or "->" not in line:
            continue
        symbol = line.split()[-1]
        symbols.append(symbol)
        if len(symbols) >= limit:
            break
    return symbols


def load_runtime_text(sources: list[Path]) -> str:
    chunks: list[str] = []
    for root in sources:
        for path in root.rglob("*.cpp"):
            chunks.append(path.read_text(errors="ignore"))
        for path in root.rglob("*.h"):
            chunks.append(path.read_text(errors="ignore"))
    return "\n".join(chunks)


def looks_implemented(symbol: str, runtime: str) -> bool:
    match = SYMBOL_RE.match(symbol)
    if not match:
        return False
    owner, name, tail = match.groups()
    if name in {"<init>", "<clinit>"}:
        return f'"{name}"' in runtime
    # A dedicated handler names the method and usually the property it maps to.
    if f'"{name}"' not in runtime:
        return False
    if tail.startswith("("):
        return True
    # Field demand: look for the field name as well.
    return f'"{name}"' in runtime


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--trace", type=Path)
    parser.add_argument("--support", type=Path)
    parser.add_argument("--runtime", type=Path, action="append", required=True)
    parser.add_argument("--limit", type=int, default=400)
    parser.add_argument("--show", type=int, default=120)
    args = parser.parse_args()

    symbols = run_plan(args.deps, args.apk, args.trace, args.support, args.limit)
    runtime = load_runtime_text(args.runtime)
    missing: dict[str, list[str]] = defaultdict(list)
    for symbol in symbols:
        if looks_implemented(symbol, runtime):
            continue
        match = SYMBOL_RE.match(symbol)
        if not match:
            continue
        missing[match.group(1)].append(symbol)
    ordered = sorted(missing.items(), key=lambda item: -len(item[1]))
    print(f"plan symbols={len(symbols)} classes-with-inline-method-gaps={len(ordered)}")
    shown = 0
    for owner, items in ordered:
        if shown >= args.show:
            break
        print(f"\n{owner} ({len(items)})")
        for symbol in items[:14]:
            print(f"   {symbol}")
            shown += 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
