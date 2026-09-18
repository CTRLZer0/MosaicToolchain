#!/usr/bin/env python3
"""Generate Mosaic Android public framework resource defaults from framework-res XML."""
from __future__ import annotations
import argparse
import re
from pathlib import Path
import xml.etree.ElementTree as ET

TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12
TYPE_DIMENSION = 0x05
TYPE_INT_COLOR_ARGB8 = 0x1C
UNITS = {"px": 0, "dp": 1, "dip": 1, "sp": 2, "pt": 3, "in": 4, "mm": 5}
DIMENSION_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))(px|dp|dip|sp|pt|in|mm)$")


def encode_dimension(text: str) -> int | None:
    match = DIMENSION_RE.match(text.strip())
    if not match:
        return None
    value = float(match.group(1))
    unit = UNITS[match.group(2)]
    av = abs(value)
    if av < 1.0:
        radix, scale = 3, 1 << 23
    elif av < 256.0:
        radix, scale = 2, 1 << 15
    elif av < 65536.0:
        radix, scale = 1, 1 << 7
    else:
        radix, scale = 0, 1
    mantissa = int(round(value * scale))
    if not -(1 << 23) <= mantissa < (1 << 23):
        return None
    return ((mantissa & 0xFFFFFF) << 8) | (radix << 4) | unit


def parse_color(text: str) -> int | None:
    value = text.strip()
    if not value.startswith("#"):
        return None
    digits = value[1:]
    try:
        raw = int(digits, 16)
    except ValueError:
        return None
    if len(digits) == 3:
        r, g, b = ((raw >> 8) & 0xF, (raw >> 4) & 0xF, raw & 0xF)
        return 0xFF000000 | (r * 17 << 16) | (g * 17 << 8) | b * 17
    if len(digits) == 4:
        a, r, g, b = ((raw >> 12) & 0xF, (raw >> 8) & 0xF, (raw >> 4) & 0xF, raw & 0xF)
        return (a * 17 << 24) | (r * 17 << 16) | (g * 17 << 8) | b * 17
    if len(digits) == 6:
        return 0xFF000000 | raw
    if len(digits) == 8:
        return raw
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--framework-res", type=Path, required=True,
                        help="Path containing res/values/public-final.xml")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    values_dir = args.framework_res / "res" / "values"
    public_file = values_dir / "public-final.xml"
    public_root = ET.parse(public_file).getroot()
    ids: dict[tuple[str, str], int] = {}
    for node in public_root.findall("public"):
        try:
            ids[(node.attrib["type"], node.attrib["name"])] = int(node.attrib["id"], 16)
        except (KeyError, ValueError):
            continue

    raw_values: dict[tuple[str, str], str] = {}
    for xml_file in sorted(values_dir.glob("*.xml")):
        try:
            root = ET.parse(xml_file).getroot()
        except ET.ParseError:
            continue
        for kind in ("integer", "bool", "color", "dimen"):
            for node in root.findall(kind):
                name = node.attrib.get("name")
                text = (node.text or "").strip()
                if name and text:
                    raw_values[(kind, name)] = text

    entries: list[tuple[int, int, int, str, str]] = []
    for (kind, name), resource_id in ids.items():
        text = raw_values.get((kind, name))
        if text is None or text.startswith("@") or text.startswith("?"):
            continue
        data_type: int
        data: int | None
        try:
            if kind == "integer":
                data_type, data = TYPE_INT_DEC, int(text, 0) & 0xFFFFFFFF
            elif kind == "bool":
                if text.lower() not in {"true", "false"}:
                    continue
                data_type, data = TYPE_INT_BOOLEAN, 1 if text.lower() == "true" else 0
            elif kind == "color":
                data_type, data = TYPE_INT_COLOR_ARGB8, parse_color(text)
            elif kind == "dimen":
                data_type, data = TYPE_DIMENSION, encode_dimension(text)
            else:
                continue
        except ValueError:
            continue
        if data is None:
            continue
        entries.append((resource_id, data_type, data, kind, name))
    entries.sort()

    lines = [
        "#pragma once",
        "// Generated from Android framework-res public/default resources.",
        "// The generator consumes declarative XML metadata; no Java implementation is copied.",
        "#include <cstdint>",
        "#include <mosaicandroid/resources/AndroidResourceTable.h>",
        "",
        "namespace mosaic::android::generated_framework_resources {",
        "inline bool resolve(uint32_t resourceID, AndroidResourceValue& out) noexcept {",
        "    switch (resourceID) {",
    ]
    for resource_id, data_type, data, kind, name in entries:
        lines.append(
            f"        case 0x{resource_id:08x}u: out = {{0x{data_type:02x}u, 0x{data:08x}u}}; "
            f"return true; // {kind}/{name}"
        )
    lines += [
        "        default: return false;",
        "    }",
        "}",
        f"inline constexpr uint32_t kEntryCount = {len(entries)}u;",
        "}  // namespace mosaic::android::generated_framework_resources",
        "",
    ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines))
    print(f"generated {len(entries)} framework resource defaults -> {args.output}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
