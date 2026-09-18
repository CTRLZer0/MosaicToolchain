#!/usr/bin/env python3
"""Generate Android framework inheritance metadata from a Java API corpus.

Only package/type declarations and extends/implements edges are consumed. Method
bodies and implementation source are never emitted into Mosaic.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

PACKAGE_RE = re.compile(r"\bpackage\s+([A-Za-z_][\w.]*)\s*;")
IMPORT_RE = re.compile(r"\bimport\s+(?!static\b)([A-Za-z_][\w.]*)\s*;")
TYPE_RE = re.compile(
    r"\b(?:public\s+|protected\s+|private\s+|abstract\s+|final\s+|static\s+|strictfp\s+)*"
    r"(class|interface|enum)\s+([A-Za-z_$][\w$]*)(?:\s*<[^{};]*?>)?\s*([^{};]*)\{",
    re.S,
)
JAVA_LANG = {
    "Object", "String", "CharSequence", "Throwable", "Exception", "RuntimeException",
    "IllegalArgumentException", "IllegalStateException", "IndexOutOfBoundsException",
    "Cloneable", "Comparable", "Iterable", "AutoCloseable", "Enum", "Number",
}


def descriptor(name: str) -> str:
    return "L" + name.replace(".", "/") + ";"


def erase_generics(text: str) -> str:
    out: list[str] = []
    depth = 0
    for char in text:
        if char == "<":
            depth += 1
        elif char == ">" and depth:
            depth -= 1
        elif depth == 0:
            out.append(char)
    return "".join(out)


def split_types(text: str) -> list[str]:
    return [part.strip() for part in erase_generics(text).split(",") if part.strip()]


def resolve_type(raw: str, package: str, imports: dict[str, str]) -> str | None:
    name = raw.strip().replace("@NonNull", "").replace("@Nullable", "").strip()
    name = re.sub(r"\s+", "", name)
    if not name or name in {"?", "void"} or name.endswith("[]"):
        return None
    first, dot, rest = name.partition(".")
    if first in imports:
        resolved = imports[first] + (dot + rest if dot else "")
    elif first in JAVA_LANG:
        resolved = "java.lang." + name
    elif "." in name and first and first[0].islower():
        resolved = name
    else:
        resolved = package + "." + name if package else name
    return descriptor(resolved)


BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")


def strip_comments(text: str) -> str:
    """Drop comments before parsing: javadoc prose contains sentences such as
    "class implements the Set interface" that otherwise match the type pattern."""
    return LINE_COMMENT_RE.sub("", BLOCK_COMMENT_RE.sub("", text))


def parse_file(path: Path) -> list[tuple[str, str]]:
    text = strip_comments(path.read_text(errors="ignore"))
    package_match = PACKAGE_RE.search(text)
    if not package_match:
        return []
    package = package_match.group(1)
    imports = {name.rsplit(".", 1)[-1]: name for name in IMPORT_RE.findall(text)}
    match = TYPE_RE.search(text)
    if not match:
        return []
    kind, type_name, tail = match.groups()
    source = descriptor(f"{package}.{type_name}")
    edges: list[tuple[str, str]] = []

    extends_match = re.search(r"\bextends\s+(.+?)(?=\bimplements\b|$)", tail, re.S)
    if extends_match:
        bases = split_types(extends_match.group(1))
        if kind == "class" and bases:
            bases = bases[:1]
        for base in bases:
            target = resolve_type(base, package, imports)
            if target and target != source:
                edges.append((source, target))

    implements_match = re.search(r"\bimplements\s+(.+)$", tail, re.S)
    if implements_match:
        for base in split_types(implements_match.group(1)):
            target = resolve_type(base, package, imports)
            if target and target != source:
                edges.append((source, target))
    return edges


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--java-root", type=Path, required=True,
                        help="Root containing declarative Java framework API sources")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--namespace", default="generated_framework_hierarchy",
                        help="Namespace of the generated hierarchy accessor")
    args = parser.parse_args()

    edges: set[tuple[str, str]] = set()
    files = 0
    for path in sorted(args.java_root.rglob("*.java")):
        files += 1
        edges.update(parse_file(path))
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
        f"inline constexpr size_t kSourceFileCount = {files}u;",
        f"inline constexpr size_t kEdgeCount = {len(ordered)}u;",
        f"}}  // namespace mosaic::android::{args.namespace}",
        "",
    ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines))
    print(f"generated {len(ordered)} framework hierarchy edges from {files} Java files -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
