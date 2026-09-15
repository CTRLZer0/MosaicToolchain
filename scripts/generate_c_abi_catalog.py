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
from target_abi import target_family
from recipe_traits import load_recipe_traits

DEFAULT_TARGET = "armv7-apple-ios10.0"
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
MAX_SYMBOLS = 65_536
RECIPE_PATH = pathlib.Path(__file__).resolve().parents[1] / "data/c_bridge_recipes.json"
BUILTIN_CONTRACT_PATH = pathlib.Path(__file__).resolve().parents[1] / "data/c_builtin_contracts.json"
POSIX_HEADERS = (
    "stdio.h", "stdlib.h", "string.h", "unistd.h", "math.h", "time.h", "errno.h",
    "ctype.h", "dirent.h", "ifaddrs.h", "setjmp.h", "sys/time.h", "sys/socket.h",
    "sys/stat.h", "sys/mman.h", "netdb.h", "arpa/inet.h", "spawn.h", "pthread.h",
)
SYSTEM_PROVIDER_HEADERS = {
    "libSystem": POSIX_HEADERS + ("sys/mount.h", "sys/sysctl.h", "syslog.h",
                                  "mach-o/dyld.h", "dispatch/dispatch.h", "Block.h"),
    "libc": POSIX_HEADERS,
    "libm": ("math.h",),
    "libpthread": ("pthread.h",),
    "libdl": ("dlfcn.h",),
    "ucrtbase": ("stdio.h", "stdlib.h", "string.h", "math.h", "time.h", "errno.h"),
    "msvcrt": ("stdio.h", "stdlib.h", "string.h", "math.h", "time.h", "errno.h"),
    "kernel32": ("windows.h",),
    "libobjc": ("objc/objc.h", "objc/runtime.h", "objc/message.h",),
    "libz": ("zlib.h",),
    "libsqlite3": ("sqlite3.h",),
}


def compiler_prefix(target: str, compiler: str | None = None) -> list[str]:
    if compiler:
        return [compiler]
    return ["xcrun", "clang"] if "apple-" in target.lower() else ["clang"]


def _portable_provider_name(provider: str) -> str | None:
    base = provider.rsplit("/", 1)[-1]
    lower = base.lower()
    if lower.startswith("libstdc++"): return "libstdc++"
    if lower.startswith("libc++"): return "libc++"
    if lower.startswith("libsystem"): return "libSystem"
    if lower.startswith("libobjc"): return "libobjc"
    if lower.startswith("libsqlite3"): return "libsqlite3"
    if lower.startswith("libz.") or lower == "libz.dylib": return "libz"
    for prefix, component in (("libc.so", "libc"), ("libm.so", "libm"),
                              ("libpthread.so", "libpthread"), ("libdl.so", "libdl")):
        if lower.startswith(prefix): return component
    if lower.endswith(".dll"):
        return base[:-4].lower()
    return None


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
    # Historical runtimes and ELF/PE import names are often not C identifiers.
    # Normalize only well-known provider spellings; registry mappings remain authoritative.
    if portable := _portable_provider_name(provider):
        return portable
    return provider if IDENTIFIER_RE.fullmatch(provider) else None


def imported_symbols(report: dict[str, object],
                     registry: dict[str, dict[str, object]]) -> dict[str, dict[str, str]]:
    grouped: dict[str, dict[str, str]] = collections.defaultdict(dict)
    imports = report.get("imports")
    if not isinstance(imports, list):
        imports = []
        images = report.get("images", [])
        if isinstance(images, list):
            for image in images:
                if not isinstance(image, dict):
                    continue
                image_imports = image.get("imports", [])
                if isinstance(image_imports, list):
                    imports.extend(record for record in image_imports if isinstance(record, dict))
    count = 0
    for record in imports:
        if not isinstance(record, dict):
            continue
        # Auditor reports use `symbol`; Dependency Engine inspection reports use
        # `name`. Accept both so contract authoring and planning share one source
        # of truth instead of maintaining parallel import inventories.
        symbol = str(record.get("symbol", record.get("name", "")))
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


def _parse_ast_output(lines: list[str], component: str,
                      wanted: dict[str, str]) -> tuple[dict[str, dict[str, object]], dict[str, str]]:
    declarations: dict[str, dict[str, object]] = {}
    typedefs: dict[str, str] = {}
    for line in lines:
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
    return declarations, typedefs


def _run_header_probe(sdk: pathlib.Path | None, component: str, wanted: dict[str, str],
                      target: str, compiler: str | None, headers: tuple[str, ...],
                      framework_header: str | None) -> tuple[bool, dict[str, dict[str, object]], dict[str, str]]:
    command = compiler_prefix(target, compiler) + ["-target", target]
    if sdk is not None:
        command += ["-isysroot", str(sdk)]
    language = "objective-c" if framework_header is not None or component == "libobjc" else "c"
    command += ["-fsyntax-only", "-x", language, "-", "-Xclang", "-ast-dump"]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, errors="replace")
    assert process.stdin is not None and process.stdout is not None
    if framework_header is not None:
        process.stdin.write(f'#import "{framework_header}"\n')
    for header in headers:
        process.stdin.write(f'#include <{header}>\n')
    process.stdin.close()
    lines = list(process.stdout)
    success = process.wait() == 0
    declarations, typedefs = _parse_ast_output(lines, component, wanted)
    return success, declarations, typedefs


def _scan_component(sdk: pathlib.Path | None, component: str,
                    wanted: dict[str, str], target: str = DEFAULT_TARGET,
                    compiler: str | None = None) -> tuple[dict[str, dict[str, object]], dict[str, str]]:
    apple_target = "apple-" in target.lower()
    framework_header = audit.sdk_framework_umbrella_header(sdk, component) if apple_target and sdk else None
    system_headers = SYSTEM_PROVIDER_HEADERS.get(component, ())
    if framework_header is None and not system_headers:
        return {}, {}
    if not wanted:
        return {}, {}

    success, declarations, typedefs = _run_header_probe(
        sdk, component, wanted, target, compiler, tuple(system_headers), framework_header)
    if success:
        return declarations, typedefs

    # SDK/sysroot sets are frequently partial (old Apple SDKs, Android NDK slices,
    # MinGW/UCRT layouts). A single unavailable umbrella header must not discard
    # every declaration from the component. Retry independent sources and merge.
    merged_declarations: dict[str, dict[str, object]] = {}
    merged_typedefs: dict[str, str] = {}
    sources: list[tuple[tuple[str, ...], str | None]] = []
    if framework_header is not None:
        sources.append(((), framework_header))
    sources.extend(((header,), None) for header in system_headers)
    for headers, framework in sources:
        ok, partial_declarations, partial_typedefs = _run_header_probe(
            sdk, component, wanted, target, compiler, headers, framework)
        if not ok:
            continue
        for name, declaration in partial_declarations.items():
            merged_declarations.setdefault(name, declaration)
        for name, type_name in partial_typedefs.items():
            merged_typedefs.setdefault(name, type_name)
        if len(merged_declarations) == len(wanted):
            break
    return merged_declarations, merged_typedefs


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


def load_builtin_contracts(path: pathlib.Path = BUILTIN_CONTRACT_PATH,
                           expected_target_family: str = "armv7-apple-ios",
                           allow_mismatch: bool = False) -> dict[str, dict[str, object]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise ValueError("C builtin contract registry has an unsupported schema")
    if payload.get("targetFamily") != expected_target_family:
        if allow_mismatch:
            return {}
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


def generate(report: dict[str, object], sdk: pathlib.Path | None,
             registry: dict[str, dict[str, object]], output: pathlib.Path,
             target: str = DEFAULT_TARGET, compiler: str | None = None) -> dict[str, object]:
    grouped = imported_symbols(report, registry)
    recipes = load_recipes()
    builtins = load_builtin_contracts(expected_target_family=target_family(target), allow_mismatch=True)
    records: list[CABIRecord] = []
    unresolved: list[str] = []
    scanned = 0
    for component, wanted in sorted(grouped.items()):
        declarations, typedefs = _scan_component(sdk, component, wanted, target, compiler)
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
    trait_registry = load_recipe_traits()
    recipe_records = [record for record in records if record.kind == "F" and record.recipe]
    trait_values = [trait_registry.traits_for(record.recipe) for record in recipe_records]
    domain_counts = collections.Counter(value.domain for value in trait_values)
    portability_counts = collections.Counter(value.portability for value in trait_values)
    state_counts = collections.Counter(value.state for value in trait_values)
    return {
        "catalog": str(output),
        "target": target,
        "targetFamily": target_family(target),
        "recordCount": len(records),
        "functionCount": sum(record.kind == "F" for record in records),
        "dataCount": sum(record.kind == "D" for record in records),
        "recipeCount": sum(bool(record.recipe) for record in records),
        "semanticPortableRecordCount": sum(value.semantic_portable for value in trait_values),
        "adapterReviewRecordCount": sum(value.requires_adapter_review for value in trait_values),
        "recipeDomainCounts": dict(sorted(domain_counts.items())),
        "recipePortabilityCounts": dict(sorted(portability_counts.items())),
        "recipeStateCounts": dict(sorted(state_counts.items())),
        "componentsConsidered": len(grouped),
        "componentsScanned": scanned,
        "unresolvedSymbols": sorted(set(unresolved)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=pathlib.Path)
    parser.add_argument("--sdk", type=pathlib.Path, help="SDK/sysroot; required for Apple framework probing")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Clang target triple")
    parser.add_argument("--compiler", help="Clang-compatible compiler executable; auto-selects xcrun clang for Apple")
    parser.add_argument("--registry", type=pathlib.Path)
    parser.add_argument("-o", "--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError("Dependency Engine report root must be an object")
    if "apple-" in args.target.lower() and args.sdk is None:
        raise ValueError("Apple C ABI probing requires --sdk")
    registry = audit.load_registry(args.registry) if args.registry else {}
    summary = generate(report, args.sdk, registry, args.output, args.target, args.compiler)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
