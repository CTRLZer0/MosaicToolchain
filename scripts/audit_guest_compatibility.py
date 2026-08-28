#!/usr/bin/env python3
"""Audit a guest Mach-O closure against Mosaic and the iOS SDK.

The audit is intentionally read-only. It resolves every imported symbol to
its SDK provider, accounts for Mosaic's alias/re-export graph, and reports
required symbols that would otherwise be discovered only by launching the
guest.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Iterable


MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf",
    b"\xbf\xba\xfe\xca",
}

IMPORT_RE = re.compile(
    r"^\s+(?:0x[0-9A-Fa-f]+\s+)?(\S+)"
    r"(?:\s+\[([^\]]+)\])?\s+\(from\s+([^\)]+)\)"
)
SDK_FUNCTION_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)")

# These names mirror the Mach-O rewrite table and the frameworks packaged by
# scripts/build_mobile_host.sh. Values are the canonical binary that owns the
# implementation; aliases only re-export that binary.
PROVIDER_TO_SHIM = {
    "Cocoa": "MC",
    "ApplicationServices": "MC",
    "Carbon": "MC",
    "CoreWLAN": "MC",
    "DiskArbitration": "MC",
    "ForceFeedback": "MC",
    "IOBluetooth": "MC",
    "OpenDirectory": "MC",
    "OpenGL": "MC",
    "Quartz": "MC",
    "ScreenCaptureKit": "MC",
    "SecurityInterface": "MC",
    "ServiceManagement": "MC",
    "CoreServices": "MC",
    "libcups": "MC",
    "libsandbox": "MC",
    "libbsm": "MC",
    "AppKit": "MosaicAppKitCompat",
    "IOKit": "MI",
    "AudioUnit": "MH",
    "CoreMediaIO": "MQ",
    "CFNetwork": "CFN",
    "HIToolbox": "MHIT",
    "CoreFoundation": "MS",
    "CoreGraphics": "MT",
    "ColorSync": "MT",
    "Foundation": "MZ",
    "Security": "MZ",
    "Metal": "MW",
    "CoreVideo": "MV",
    "CoreText": "MZ",
    "CoreLocation": "MZ",
    "AuthenticationServices": "MZ",
    "SafariServices": "MZ",
    "LocalAuthenticationEmbeddedUI": "MZ",
    "Accessibility": "MZ",
}

ALIASES_TO_CANONICAL = {
    "M0": "MC", "M1": "MC", "M2": "MC", "M3": "MC",
    "M4": "MC", "M5": "MC", "M6": "MC", "M7": "MC",
    "M8": "MC", "M9": "MC", "MA": "MC", "MB": "MC",
    "MD": "MC", "ME": "MC", "MF": "MC", "MG": "MC",
    "MJ": "MC", "MK": "MC", "MU": "MZ", "MV": "MZ",
    "MW": "MZ", "MX": "MZ", "MY": "MZ", "NU": "MZ",
    "NV": "MZ", "NW": "MZ", "NX": "MZ",
}

NATIVE_PROVIDER_ALIASES = {
    # The iOS AudioUnit ABI is re-exported by AudioToolbox, which is the
    # native dependency behind Mosaic's MH compatibility image.
    "AudioUnit": "AudioToolbox",
}

CATEGORY_BY_PROVIDER = {
    "AppKit": "appkit",
    "Foundation": "foundation",
    "CoreFoundation": "foundation",
    "CoreGraphics": "graphics",
    "CoreText": "graphics",
    "CoreVideo": "graphics",
    "Metal": "graphics",
    "Security": "security",
    "ApplicationServices": "desktop-services",
    "CoreServices": "desktop-services",
    "Cocoa": "desktop-services",
    "Carbon": "input",
    "HIToolbox": "input",
    "IOKit": "hardware",
    "IOBluetooth": "hardware",
    "CoreMediaIO": "media",
    "CFNetwork": "network",
    "AudioUnit": "audio",
    "OpenGL": "graphics",
}

SYSTEM_PROVIDERS = {
    "libSystem", "libobjc", "libc", "libm", "libpthread", "libc++",
    "libz", "libiconv", "libresolv", "libbz2.1", "libbsm",
    "<weak-def-coalesce>",
}


def run(command: list[str]) -> str:
    result = subprocess.run(command, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "command failed: " + " ".join(command))
    return result.stdout


def is_macho(path: pathlib.Path) -> bool:
    try:
        with path.open("rb") as stream:
            return stream.read(4) in MACHO_MAGICS
    except OSError:
        return False


def guest_binaries(root: pathlib.Path) -> list[pathlib.Path]:
    if root.is_file():
        return [root] if is_macho(root) else []
    return sorted(path for path in root.rglob("*") if path.is_file() and is_macho(path))


def parse_imports(path: pathlib.Path) -> list[dict[str, object]]:
    try:
        output = run(["dyld_info", "-arch", "arm64", "-imports", str(path)])
    except RuntimeError:
        return []

    imports: list[dict[str, object]] = []
    for line in output.splitlines():
        match = IMPORT_RE.match(line)
        if not match:
            continue
        symbol, attributes, provider = match.groups()
        imports.append({
            "symbol": symbol,
            "provider": provider,
            "weak": attributes == "weak-import",
        })
    return imports


def parse_exports(path: pathlib.Path) -> set[str]:
    try:
        output = run(["nm", "-arch", "arm64", "-gU", str(path)])
    except RuntimeError:
        return set()
    exports: set[str] = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[-1] not in {"no", "symbols"}:
            exports.add(fields[-1])
    return exports


def shim_exports(root: pathlib.Path | None) -> dict[str, set[str]]:
    if root is None or not root.exists():
        return {}
    collected: dict[str, set[str]] = collections.defaultdict(set)
    for path in root.rglob("*"):
        if not path.is_file() or not is_macho(path):
            continue
        binary = path.name
        collected[binary].update(parse_exports(path))
        if binary.endswith(".framework"):
            collected[binary.removesuffix(".framework")].update(parse_exports(path))
        if path.parent.name.endswith(".framework"):
            collected[path.parent.name.removesuffix(".framework")].update(parse_exports(path))
    return dict(collected)


def guest_exports(binaries: Iterable[pathlib.Path]) -> set[str]:
    """Collect symbols supplied by another image in the guest closure."""
    collected: set[str] = set()
    for binary in binaries:
        collected.update(parse_exports(binary))
    return collected


def sdk_frameworks(sdk_root: pathlib.Path) -> set[str]:
    framework_root = sdk_root / "System" / "Library" / "Frameworks"
    return {
        path.name.removesuffix(".framework")
        for path in framework_root.glob("*.framework")
    }


def sdk_exports(sdk_root: pathlib.Path, frameworks: set[str]) -> dict[str, set[str]]:
    """Read the symbols Apple actually publishes for this target SDK.

    Framework presence alone is not enough: iOS ships CoreVideo, but it does
    not ship macOS-only CVDisplayLink symbols. The text-based stubs let us
    distinguish a native export from a framework that merely has the same
    name. We parse the tbd directly because public umbrella stubs may
    re-export a private implementation whose symbols are not printed by
    ``nm`` when pointed only at the umbrella file.
    """
    framework_root = sdk_root / "System" / "Library" / "Frameworks"
    collected: dict[str, set[str]] = {}
    for framework in sorted(frameworks):
        candidates = [
            framework_root / f"{framework}.framework" / f"{framework}.tbd",
            framework_root / f"{framework}.framework" / "Versions" / "A" / f"{framework}.tbd",
        ]
        stub = next((candidate for candidate in candidates if candidate.exists()), None)
        if stub is None:
            continue
        try:
            contents = stub.read_text(errors="ignore")
        except OSError:
            continue

        symbols = set(re.findall(r"(?<![A-Za-z0-9])_[A-Za-z0-9_$]+", contents))
        for block in re.findall(r"objc-classes:\s*\[(.*?)\]", contents, re.DOTALL):
            for class_name in re.findall(r"(?<![A-Za-z0-9])([A-Z][A-Za-z0-9_]+)(?=\s*(?:,|$))", block):
                symbols.add(f"_OBJC_CLASS_$_{class_name}")
                symbols.add(f"_OBJC_METACLASS_$_{class_name}")
        for block in re.findall(r"objc-eh-types:\s*\[(.*?)\]", contents, re.DOTALL):
            for type_name in re.findall(r"(?<![A-Za-z0-9])([A-Z][A-Za-z0-9_]+)(?=\s*(?:,|$))", block):
                symbols.add(f"_OBJC_EHTYPE_$_{type_name}")
        collected[framework] = symbols
    return collected


def sdk_function_symbols(sdk_root: pathlib.Path) -> set[str]:
    """Collect C function names from the macOS SDK headers.

    TAPI ``.tbd`` files expose symbol names but do not reliably distinguish
    data from functions. That distinction matters to shim generation: a data
    symbol can be represented by a pointer-sized export, while a guessed
    function prototype is unsafe. The public headers provide the missing type
    information without relying on a macOS framework binary being available.
    """
    framework_root = sdk_root / "System" / "Library" / "Frameworks"
    if not framework_root.exists():
        return set()
    functions: set[str] = set()
    for header in framework_root.rglob("*"):
        if not header.is_file() or header.suffix not in {".h", ".inc", ".r"}:
            continue
        try:
            contents = header.read_text(errors="ignore")
        except OSError:
            continue
        functions.update(match.group(1) for match in SDK_FUNCTION_RE.finditer(contents))
    return functions


def symbol_kind(symbol: str, function_symbols: set[str] | None = None) -> str:
    if symbol.startswith("_OBJC_CLASS_$_"):
        return "objc-class"
    if symbol.startswith("_OBJC_METACLASS_$_"):
        return "objc-metaclass"
    if symbol.startswith("_OBJC_IVAR_$_"):
        return "objc-ivar"
    if function_symbols:
        identifier = symbol[1:] if symbol.startswith("_") else symbol
        if identifier in function_symbols:
            return "function-or-unknown"
    if symbol.startswith("_k") or symbol.startswith("_NS"):
        return "data-or-constant"
    return "function-or-unknown"


def target_shim(provider: str) -> str | None:
    return PROVIDER_TO_SHIM.get(provider)


def classify(
    symbol: str,
    provider: str,
    weak: bool,
    guest_export_symbols: set[str],
    exports: dict[str, set[str]],
    native_exports: dict[str, set[str]],
) -> tuple[str, str | None]:
    if provider == "<weak-def-coalesce>":
        return "linker-weak", None
    if symbol in guest_export_symbols:
        return "guest", None
    if provider in SYSTEM_PROVIDERS or provider.startswith("lib"):
        return "native", None

    shim = target_shim(provider)
    canonical = ALIASES_TO_CANONICAL.get(shim or shim or "", shim)
    if canonical is not None and symbol in exports.get(canonical, set()):
        return "mosaic", canonical
    if shim is not None and symbol in exports.get(shim, set()):
        return "mosaic", shim
    native_provider = NATIVE_PROVIDER_ALIASES.get(provider, provider)
    if symbol in native_exports.get(native_provider, set()):
        return "native", None
    return ("optional-missing" if weak else "required-missing"), shim


def relative_path(path: pathlib.Path, root: pathlib.Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def audit(
    guest: pathlib.Path,
    shim_root: pathlib.Path | None,
    sdk_root: pathlib.Path,
    macos_sdk_root: pathlib.Path | None = None,
) -> dict[str, object]:
    binaries = guest_binaries(guest)
    guest_export_symbols = guest_exports(binaries)
    exports = shim_exports(shim_root)
    available_frameworks = sdk_frameworks(sdk_root)
    native_exports = sdk_exports(sdk_root, available_frameworks)
    function_symbols = sdk_function_symbols(macos_sdk_root) if macos_sdk_root else set()
    imports: dict[tuple[str, str, bool], dict[str, object]] = {}

    for binary in binaries:
        for imported in parse_imports(binary):
            key = (str(imported["symbol"]), str(imported["provider"]), bool(imported["weak"]))
            record = imports.setdefault(key, {
                "symbol": imported["symbol"],
                "provider": imported["provider"],
                "weak": imported["weak"],
                "kind": symbol_kind(str(imported["symbol"]), function_symbols),
                "binaries": [],
            })
            record["binaries"].append(relative_path(binary, guest if guest.is_dir() else binary.parent))

    records: list[dict[str, object]] = []
    for record in sorted(imports.values(), key=lambda item: (str(item["provider"]), str(item["symbol"]))):
        status, shim = classify(
            str(record["symbol"]),
            str(record["provider"]),
            bool(record["weak"]),
            guest_export_symbols,
            exports,
            native_exports,
        )
        record["status"] = status
        record["shim"] = shim
        record["category"] = CATEGORY_BY_PROVIDER.get(str(record["provider"]), "unclassified")
        record["binaries"] = sorted(set(record["binaries"]))
        records.append(record)

    counts = collections.Counter(str(record["status"]) for record in records)
    missing = [record for record in records if str(record["status"]).endswith("missing")]
    return {
        "schemaVersion": 1,
        "guest": str(guest),
        "sdkRoot": str(sdk_root),
        "macosSdkRoot": str(macos_sdk_root) if macos_sdk_root else None,
        "shimRoot": str(shim_root) if shim_root else None,
        "binaries": [relative_path(path, guest if guest.is_dir() else path.parent) for path in binaries],
        "guestExportCount": len(guest_export_symbols),
        "summary": dict(sorted(counts.items())),
        "requiredMissing": len([record for record in missing if record["status"] == "required-missing"]),
        "optionalMissing": len([record for record in missing if record["status"] == "optional-missing"]),
        "imports": records,
    }


def print_summary(report: dict[str, object]) -> None:
    summary = report["summary"]
    print("Compatibility closure")
    print(f"  required missing: {report['requiredMissing']}")
    print(f"  optional missing: {report['optionalMissing']}")
    print("  statuses: " + ", ".join(f"{key}={value}" for key, value in summary.items()))
    grouped: dict[str, list[str]] = collections.defaultdict(list)
    for record in report["imports"]:
        if str(record["status"]).endswith("missing"):
            grouped[str(record["provider"])].append(str(record["symbol"]))
    for provider, symbols in sorted(grouped.items()):
        print(f"  {provider}: {len(symbols)} missing")
        for symbol in symbols[:20]:
            print(f"    {symbol}")
        if len(symbols) > 20:
            print(f"    … {len(symbols) - 20} more")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", type=pathlib.Path, help="Guest .app, framework or Mach-O image")
    parser.add_argument(
        "--shim-root",
        type=pathlib.Path,
        help="Built shim directory, for example ios/MosaicAOT/.build/sym/Debug-iphoneos",
    )
    parser.add_argument(
        "--sdk-root",
        type=pathlib.Path,
        help="iPhoneOS SDK root (defaults to xcrun --sdk iphoneos --show-sdk-path)",
    )
    parser.add_argument(
        "--macos-sdk-root",
        type=pathlib.Path,
        help="macOS SDK root used to identify C functions from public headers",
    )
    parser.add_argument("--output", type=pathlib.Path, help="Write the complete JSON report")
    parser.add_argument("--summary", action="store_true", help="Print a compact report")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return failure when a required symbol is not covered",
    )
    args = parser.parse_args()

    try:
        sdk_root = args.sdk_root or pathlib.Path(
            run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]).strip()
        )
        macos_sdk_root = args.macos_sdk_root or pathlib.Path(
            run(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip()
        )
        report = audit(args.guest, args.shim_root, sdk_root, macos_sdk_root)
    except (OSError, RuntimeError) as error:
        print(f"audit_guest_compatibility: {error}", file=sys.stderr)
        return 2

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.summary or not args.output:
        print_summary(report)
    return 1 if args.strict and report["requiredMissing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
