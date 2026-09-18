#!/usr/bin/env python3
"""Merge framework hierarchy edges from generated headers and Java declaration corpora.

A generated hierarchy header is a snapshot of whatever corpus was available when it ran.
Android API coverage grows as more corpora become reachable (AOSP sources, ATL's api-impl
declarations, SDK jars), so this tool unions an existing header with additional corpora and
rewrites the same header, keeping earlier edges instead of replacing them.
"""
from __future__ import annotations

import argparse
import importlib.util
import re
from pathlib import Path

EDGE_RE = re.compile(r'\{"(L[^"]*)",\s*"(L[^"]*)"\}')


def load_generator(path: Path):
    spec = importlib.util.spec_from_file_location("hierarchy_generator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def edges_from_header(path: Path) -> set[tuple[str, str]]:
    if not path.exists():
        return set()
    return set(EDGE_RE.findall(path.read_text()))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generator", type=Path, required=True)
    parser.add_argument("--header", type=Path, required=True,
                        help="Generated header to extend in place")
    parser.add_argument("--java-root", type=Path, action="append", default=[],
                        help="Additional Java declaration corpus (repeatable)")
    parser.add_argument("--namespace", default="generated_framework_hierarchy")
    args = parser.parse_args()

    generator = load_generator(args.generator)
    edges = edges_from_header(args.header)
    before = len(edges)
    for root in args.java_root:
        for path in sorted(root.rglob("*.java")):
            edges.update(generator.parse_file(path))

    ordered = sorted(edges)
    lines = [
        "#pragma once",
        "// Generated from Java package/type declarations (extends/implements metadata only).",
        "// No method body or framework implementation source is copied into Mosaic.",
        "#include <algorithm>",
        "#include <array>",
        "#include <cstddef>",
        "#include <string_view>",
        "",
        f"namespace mosaic::android::{args.namespace} {{",
        "struct Edge { std::string_view source; std::string_view target; };",
        f"inline constexpr std::array<Edge, {len(ordered)}> kEdges{{{{",
    ]
    for source, target in ordered:
        lines.append(f'    {{"{source}", "{target}"}},')
    lines += [
        "}};",
        "// Edges are sorted by source, so the direct supertypes of one type are a",
        "// contiguous range that binary search locates without a full scan.",
        "template <typename Sink>",
        "inline void appendDirectSupertypes(std::string_view source, Sink&& sink) {",
        "    const auto first = std::lower_bound(",
        "        kEdges.begin(), kEdges.end(), source,",
        "        [](const Edge& edge, std::string_view value) { return edge.source < value; });",
        "    for (auto cursor = first; cursor != kEdges.end() && cursor->source == source; ++cursor)",
        "        sink(cursor->target);",
        "}",
        f"inline constexpr size_t kSourceFileCount = {len(ordered)}u;",
        f"inline constexpr size_t kEdgeCount = {len(ordered)}u;",
        f"}}  // namespace mosaic::android::{args.namespace}",
        "",
    ]
    args.header.write_text("\n".join(lines))
    print(f"merged hierarchy: {before} existing edges -> {len(ordered)} edges in {args.header}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
