"""Generate an ARM32 Objective-C ABI catalog from a compatibility audit."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
from typing import Callable

import audit_guest_compatibility as audit
from objc_abi_catalog import ABIRecord, write
import objc_abi_store as abi_store
from objc_abi_oracle import ClangARM32Oracle

OBJC_PREFIXES = ("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_")
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
ARM32_ARCHITECTURES = {"armv7", "armv7s"}
MAX_CLASSES = 2_048


def objective_c_classes(report: dict[str, object]) -> list[str]:
    classes: set[str] = set()
    imports = report.get("imports", [])
    if not isinstance(imports, list):
        return []
    for record in imports:
        if not isinstance(record, dict):
            continue
        symbol = str(record.get("symbol", ""))
        for prefix in OBJC_PREFIXES:
            if symbol.startswith(prefix):
                name = symbol[len(prefix):]
                if IDENTIFIER_RE.fullmatch(name):
                    classes.add(name)
                break
    if len(classes) > MAX_CLASSES:
        raise ValueError("Objective-C ABI class set exceeds safety limit")
    return sorted(classes)


def _provider_component(provider: str,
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


def sdk_headers(report: dict[str, object], sdk: pathlib.Path,
                registry: dict[str, dict[str, object]]) -> list[pathlib.Path]:
    components: set[str] = set()
    imports = report.get("imports", [])
    if isinstance(imports, list):
        for record in imports:
            if not isinstance(record, dict):
                continue
            for key in ("provider", "runtimeProvider"):
                value = record.get(key)
                if not isinstance(value, str) or not value:
                    continue
                component = _provider_component(value, registry)
                if component:
                    components.add(component)
    headers: list[pathlib.Path] = []
    for component in sorted(components):
        header = audit.sdk_framework_umbrella_header(sdk, component)
        if header is not None:
            headers.append(header)
    return headers


def guest_architectures(guest: pathlib.Path) -> set[str]:
    return {audit.macho_architecture(binary) for binary in audit.guest_binaries(guest)}


def is_arm32_guest(guest: pathlib.Path) -> bool:
    return bool(guest_architectures(guest) & ARM32_ARCHITECTURES)


def _unresolved_for_class(class_name: str, values: list[str]) -> list[str]:
    prefix = class_name + " "
    return [value for value in values if value.startswith(prefix)]


def generate(report: dict[str, object], sdk: pathlib.Path,
             registry: dict[str, dict[str, object]], output: pathlib.Path,
             oracle_factory: Callable[..., ClangARM32Oracle] = ClangARM32Oracle,
             *, cache: pathlib.Path | None = None,
             environment_factory: Callable[..., abi_store.ABIEnvironment] =
                 abi_store.fingerprint_environment) -> dict[str, object]:
    classes = objective_c_classes(report)
    headers = sdk_headers(report, sdk, registry)
    target = "armv7-apple-ios10.0"
    records: list[ABIRecord] = []
    unresolved: list[str] = []
    unresolved_methods: list[str] = []
    hits = 0
    misses = len(classes)
    environment_key: str | None = None
    knowledge_store: abi_store.ObjCABIKnowledgeStore | None = None
    cached: dict[str, abi_store.CachedClassABI] = {}

    if cache is not None:
        environment = environment_factory(sdk, headers, target)
        environment_key = environment.key
        knowledge_store = abi_store.ObjCABIKnowledgeStore(cache, environment)
        cached = knowledge_store.lookup_many(classes)
        hits = len(cached)
        misses = len(classes) - hits
        for value in cached.values():
            records.extend(value.records)
            if value.unresolved:
                unresolved.append(value.class_name)
            unresolved_methods.extend(value.unresolved_methods)

    missing = [class_name for class_name in classes if class_name not in cached]
    generated_records: list[ABIRecord] = []
    generated_unresolved = list(missing)
    generated_unresolved_methods: list[str] = []
    if missing and headers:
        oracle = oracle_factory(sdk, headers)
        generated_records, generated_unresolved, generated_unresolved_methods =             oracle.encode_classes(missing)
    records.extend(generated_records)
    unresolved.extend(generated_unresolved)
    unresolved_methods.extend(generated_unresolved_methods)

    if knowledge_store is not None and missing:
        by_class: dict[str, list[ABIRecord]] = {name: [] for name in missing}
        for record in generated_records:
            by_class.setdefault(record.class_name, []).append(record)
        unresolved_set = set(generated_unresolved)
        entries = {
            class_name: (by_class.get(class_name, []), class_name in unresolved_set,
                         _unresolved_for_class(class_name, generated_unresolved_methods))
            for class_name in missing
        }
        knowledge_store.put_many(entries)

    write(output, records)
    return {
        "catalog": str(output),
        "classCount": len(classes),
        "recordCount": len(records),
        "headerCount": len(headers),
        "headers": [str(path) for path in headers],
        "unresolvedClasses": sorted(set(unresolved)),
        "unresolvedMethods": sorted(set(unresolved_methods)),
        "target": target,
        "cache": {
            "enabled": cache is not None,
            "environment": environment_key,
            "hits": hits,
            "misses": misses,
            "reusePercent": round((100.0 * hits / len(classes)), 2) if classes else 100.0,
        },
    }


def _load_registry(path: pathlib.Path | None) -> dict[str, dict[str, object]]:
    return audit.load_registry(path) if path is not None else {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit", type=pathlib.Path)
    parser.add_argument("--sdk", required=True, type=pathlib.Path)
    parser.add_argument("--registry", type=pathlib.Path)
    parser.add_argument("-o", "--output", required=True, type=pathlib.Path)
    parser.add_argument("--cache", type=pathlib.Path,
                        default=pathlib.Path.home() / ".cache/mosaic/abi",
                        help="reusable content-addressed ABI cache")
    parser.add_argument("--no-cache", action="store_true",
                        help="disable reusable ABI cache")
    args = parser.parse_args()
    report = json.loads(args.audit.read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError("audit report root must be a JSON object")
    summary = generate(report, args.sdk, _load_registry(args.registry), args.output,
                       cache=None if args.no_cache else args.cache)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not summary["unresolvedClasses"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
