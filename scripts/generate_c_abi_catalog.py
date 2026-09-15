#!/usr/bin/env python3
"""Generate exact ARM32 C/data ABI contracts from Dependency Engine imports."""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import subprocess

import audit_guest_compatibility as audit
from c_abi_catalog import CABIRecord, write

TARGET = "armv7-apple-ios10.0"
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
MAX_SYMBOLS = 65_536
RECIPE_PATH = pathlib.Path(__file__).resolve().parents[1] / "data/c_bridge_recipes.json"
BUILTIN_CONTRACT_PATH = pathlib.Path(__file__).resolve().parents[1] / "data/c_builtin_contracts.json"
SYSTEM_PROVIDER_HEADERS = {
    "libSystem": (
        "stdio.h", "stdlib.h", "string.h", "unistd.h", "math.h", "time.h", "errno.h",
        "ctype.h", "dirent.h", "ifaddrs.h", "setjmp.h", "sys/time.h", "sys/socket.h",
        "sys/stat.h", "sys/mman.h", "sys/mount.h", "sys/sysctl.h", "syslog.h",
        "mach-o/dyld.h", "netdb.h", "arpa/inet.h", "spawn.h", "pthread.h",
        "dispatch/dispatch.h", "Block.h",
    ),
    "libobjc": ("objc/objc.h", "objc/runtime.h", "objc/message.h",),
    "libz": ("zlib.h",),
    "libsqlite3": ("sqlite3.h",),
}


def provider_component(provider: str,
                       registry: dict[str, dict[str, object]]) -> str | None:
    descriptor = registry.get(provider)
    if descriptor is not None:
        component = str(descriptor.get("component", ""))
        if IDENTIFIER_RE.fullmatch(component):
            return component
    match = re.search(r"(?:^|/)([A-Za-z_][A-Za-z0-9_]*)\.framework(?:/|$)", provider)
    if match:
        return match.group(1)
    return provider if IDENTIFIER_RE.fullmatch(provider) else None


def imported_symbols(report: dict[str, object],
                     registry: dict[str, dict[str, object]]) -> dict[str, dict[str, str]]:
    grouped: dict[str, dict[str, str]] = collections.defaultdict(dict)
    imports = report.get("imports", [])
    if not isinstance(imports, list):
        return {}
    count = 0
    for record in imports:
        if not isinstance(record, dict):
            continue
        symbol = str(record.get("symbol", ""))
        if symbol.startswith(("_OBJC_", "_$s", "_$S")):
            continue
        identifier = symbol[1:] if symbol.startswith("_") else symbol
        if not IDENTIFIER_RE.fullmatch(identifier):
            continue
        provider = str(record.get("provider", ""))
        component = provider_component(provider, registry)
        if not component:
            continue
        grouped[component][identifier] = symbol
        count += 1
        if count > MAX_SYMBOLS:
            raise ValueError("C ABI symbol set exceeds safety limit")
    return dict(grouped)


def _scan_component(sdk: pathlib.Path, component: str,
                    wanted: dict[str, str]) -> tuple[dict[str, dict[str, object]], dict[str, str]]:
    framework_header = audit.sdk_framework_umbrella_header(sdk, component)
    system_headers = SYSTEM_PROVIDER_HEADERS.get(component, ())
    if framework_header is None and not system_headers:
        return {}, {}
    if not wanted:
        return {}, {}
    process = subprocess.Popen([
        "xcrun", "clang", "-target", TARGET, "-isysroot", str(sdk),
        "-fsyntax-only", "-x", "objective-c", "-", "-Xclang", "-ast-dump",
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
       stderr=subprocess.DEVNULL, text=True, errors="replace")
    assert process.stdin is not None and process.stdout is not None
    if framework_header is not None:
        process.stdin.write(f'#import "{framework_header}"\n')
    for header in system_headers:
        process.stdin.write(f'#include <{header}>\n')
    process.stdin.close()
    declarations: dict[str, dict[str, object]] = {}
    typedefs: dict[str, str] = {}
    for line in process.stdout:
        typedef_match = audit.SDK_AST_TYPEDEF_RE.search(line)
        if typedef_match:
            name, spelled_type, canonical_type = typedef_match.groups()
            typedefs.setdefault(name, canonical_type or spelled_type)
        match = audit.SDK_AST_DECL_RE.search(line)
        if not match:
            continue
        decl_kind, name, spelled_type, canonical_type = match.groups()
        if name not in wanted:
            continue
        declarations.setdefault(name, {
            "kind": "F" if decl_kind == "FunctionDecl" else "D",
            "type": canonical_type or spelled_type,
            "spelledType": spelled_type,
            "component": component,
        })
    if process.wait() != 0:
        return {}, {}
    return declarations, typedefs


def load_recipes(path: pathlib.Path = RECIPE_PATH) -> dict[str, str]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise ValueError("C bridge recipe registry has an unsupported schema")
    recipes = payload.get("recipes")
    if not isinstance(recipes, dict):
        raise ValueError("C bridge recipe registry is missing recipes")
    result: dict[str, str] = {}
    for symbol, recipe in recipes.items():
        if not IDENTIFIER_RE.fullmatch(str(symbol)) or not IDENTIFIER_RE.fullmatch(str(recipe).replace("-", "_")):
            raise ValueError("C bridge recipe registry contains an invalid entry")
        result[str(symbol)] = str(recipe)
    return result


def load_builtin_contracts(path: pathlib.Path = BUILTIN_CONTRACT_PATH) -> dict[str, dict[str, object]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise ValueError("C builtin contract registry has an unsupported schema")
    if payload.get("targetFamily") != "armv7-apple-ios":
        raise ValueError("C builtin contract registry targets the wrong ABI family")
    contracts = payload.get("contracts")
    if not isinstance(contracts, dict):
        raise ValueError("C builtin contract registry is missing contracts")
    result: dict[str, dict[str, object]] = {}
    for symbol, contract in contracts.items():
        if not IDENTIFIER_RE.fullmatch(str(symbol)) or not isinstance(contract, dict):
            raise ValueError("C builtin contract registry contains an invalid entry")
        result[str(symbol)] = contract
    return result


def _ownership(symbol: str, declaration_kind: str) -> str:
    if declaration_kind == "D":
        return "n/a"
    logical = symbol[1:] if symbol.startswith("_") else symbol
    lower = logical.lower()
    if re.search(r"(?:create|copy)", lower):
        return "retained"
    if re.search(r"(?:get|find|lookup)", lower):
        return "borrowed"
    return "unspecified"


def generate(report: dict[str, object], sdk: pathlib.Path,
             registry: dict[str, dict[str, object]], output: pathlib.Path) -> dict[str, object]:
    grouped = imported_symbols(report, registry)
    recipes = load_recipes()
    builtins = load_builtin_contracts()
    records: list[CABIRecord] = []
    unresolved: list[str] = []
    scanned = 0
    for component, wanted in sorted(grouped.items()):
        declarations, typedefs = _scan_component(sdk, component, wanted)
        if declarations:
            scanned += 1
        for identifier, symbol in sorted(wanted.items()):
            declaration = declarations.get(identifier)
            if declaration is None:
                builtin = builtins.get(identifier)
                if builtin is None:
                    unresolved.append(symbol)
                    continue
                recipe = recipes.get(identifier, "")
                if recipe != str(builtin.get("recipe", "")):
                    raise ValueError(f"builtin recipe mismatch for {identifier}")
                records.append(CABIRecord(
                    kind="F", provider=component, symbol=symbol, type=str(builtin["type"]),
                    return_abi=str(builtin["returnABI"]),
                    parameter_abi=tuple(str(value) for value in builtin["parameterABI"]),
                    variadic=bool(builtin["variadic"]), ownership="unspecified", recipe=recipe,
                ))
                continue
            kind = str(declaration["kind"])
            type_name = str(declaration["type"])
            if kind == "F":
                abi = audit.function_abi_profile(type_name, typedefs)
                records.append(CABIRecord(
                    kind="F", provider=component, symbol=symbol, type=type_name,
                    return_abi=str(abi["returnABI"]),
                    parameter_abi=tuple(str(value) for value in abi["parameterABI"]),
                    variadic=bool(abi["variadic"]),
                    ownership=_ownership(symbol, kind),
                    recipe=recipes.get(identifier, ""),
                ))
            else:
                records.append(CABIRecord(
                    kind="D", provider=component, symbol=symbol, type=type_name,
                    ownership="n/a",
                ))
    write(output, records)
    return {
        "catalog": str(output),
        "target": TARGET,
        "recordCount": len(records),
        "functionCount": sum(record.kind == "F" for record in records),
        "dataCount": sum(record.kind == "D" for record in records),
        "recipeCount": sum(bool(record.recipe) for record in records),
        "componentsConsidered": len(grouped),
        "componentsScanned": scanned,
        "unresolvedSymbols": sorted(set(unresolved)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=pathlib.Path)
    parser.add_argument("--sdk", required=True, type=pathlib.Path)
    parser.add_argument("--registry", type=pathlib.Path)
    parser.add_argument("-o", "--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError("Dependency Engine report root must be an object")
    registry = audit.load_registry(args.registry) if args.registry else {}
    summary = generate(report, args.sdk, registry, args.output)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
