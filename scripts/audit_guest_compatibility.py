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
import contextvars
import hashlib
import json
import mmap
import os
import pathlib
import plistlib
import re
import shutil
import subprocess
import struct
import tempfile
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
SDK_AST_DECL_RE = re.compile(
    r"\b(FunctionDecl|VarDecl)\b.*\b([A-Za-z_][A-Za-z0-9_]*) '([^']+)'"
    r"(?:\s*:'([^']+)')?"
)
SDK_AST_TYPEDEF_RE = re.compile(
    r"\bTypedefDecl\b.*\b([A-Za-z_][A-Za-z0-9_]*) '([^']+)'"
    r"(?:\s*:'([^']+)')?"
)

# These names mirror the Mach-O rewrite table and the frameworks packaged by
# scripts/build_mobile_host.sh. Values are the canonical binary that owns the
# implementation; aliases only re-export that binary.
PROVIDER_TO_SHIM = {
    "Cocoa": "MC",
    "ApplicationServices": "M1",
    "Carbon": "M2",
    "CoreWLAN": "M3",
    "DiskManagement": "MDM",
    "IconServices": "MIS",
    "OSAnalytics": "MOA",
    "PackageKit": "MPK",
    "QuickLookUI": "MQL",
    "SignpostSupport": "MSP",
    "ViewBridge": "MVB",
    "DiskArbitration": "M4",
    "ForceFeedback": "M5",
    "IOBluetooth": "M6",
    "OpenDirectory": "M7",
    "OpenGL": "M8",
    "Quartz": "MC",
    "ScreenCaptureKit": "MA",
    "SecurityInterface": "MB",
    "ServiceManagement": "MD",
    "CoreServices": "MC",
    "libcups": "ME",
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
    "M0": "MC",
    "M9": "MC", "MF": "MC", "MG": "MC",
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

DYNAMIC_LOADER_SYMBOLS = {
    "_dlopen", "_dlopen_preflight", "_NSCreateObjectFileImageFromFile",
    "_NSLinkModule", "_CFBundleLoadExecutable",
    "_CFBundleLoadExecutableAndReturnError",
}


class AnalysisCache:
    """Cache raw Mach-O tool output, never routing or coverage decisions.

    Content hashes are deliberately recomputed: timestamps alone miss replaced
    binaries. Tool resolution follows the active Xcode selection on every lookup.
    Unavailable/corrupt cache storage degrades to a normal scan.
    """
    def __init__(self, directory: pathlib.Path | None = None):
        self.directory = directory
        self.memory: dict[str, str] = {}
        self.hits = 0
        self.misses = 0

    @staticmethod
    def digest(path: pathlib.Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def key(self, command: list[str]) -> str | None:
        # Only file-local, read-only extraction commands are eligible. Registry,
        # SDK discovery, codesign and all other commands always execute afresh.
        if (len(command) != 5 or command[1] != "-arch" or
                (command[0], command[3]) not in {
                    ("dyld_info", "-imports"), ("dyld_info", "-exports"), ("otool", "-l")}):
            return None
        try:
            tool = pathlib.Path(_run_uncached(["xcrun", "--find", command[0]]).strip())
            launcher = shutil.which(command[0])
            if launcher is None:
                return None
            payload = [1, command, str(pathlib.Path.cwd()), str(tool),
                       self.digest(tool), launcher, self.digest(pathlib.Path(launcher)),
                       os.environ.get("DEVELOPER_DIR"),
                       self.digest(pathlib.Path(command[-1]))]
            return hashlib.sha256(json.dumps(payload).encode()).hexdigest()
        except (OSError, RuntimeError):
            return None

    def execute(self, command: list[str]) -> str:
        key = self.key(command)
        if key is None:
            return _run_uncached(command)
        if key in self.memory:
            self.hits += 1
            return self.memory[key]
        destination = self.directory / (key + ".json") if self.directory else None
        if destination:
            try:
                record = json.loads(destination.read_text())
                output = record["output"]
                if (record["key"] == key and isinstance(output, str) and
                        record["sha256"] == hashlib.sha256(output.encode()).hexdigest()):
                    self.memory[key] = output
                    self.hits += 1
                    return output
            except (OSError, ValueError, KeyError, TypeError):
                pass
        self.misses += 1
        output = _run_uncached(command)  # Failures are never cached.
        # A concurrent rebuild must not associate new output with old content.
        if self.key(command) != key:
            raise RuntimeError(f"image or analysis tool changed during scan: {command[-1]}; retry")
        self.memory[key] = output
        if destination:
            temporary = None
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(mode="w", dir=destination.parent,
                                                 delete=False, encoding="utf-8") as stream:
                    temporary = pathlib.Path(stream.name)
                    json.dump({"key": key, "output": output,
                               "sha256": hashlib.sha256(output.encode()).hexdigest()}, stream)
                temporary.replace(destination)
            except OSError:
                pass
            finally:
                if temporary is not None:
                    try:
                        temporary.unlink(missing_ok=True)
                    except OSError:
                        pass
        return output


ANALYSIS_CACHE: contextvars.ContextVar[AnalysisCache | None] = contextvars.ContextVar(
    "mosaic_analysis_cache", default=None)


def run(command: list[str]) -> str:
    cache = ANALYSIS_CACHE.get()
    return cache.execute(command) if cache is not None else _run_uncached(command)


def _run_uncached(command: list[str]) -> str:
    result = subprocess.run(command, check=False, capture_output=True, text=True, errors="replace")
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



def _looks_like_dynamic_load_literal(value: str) -> bool:
    if not (4 <= len(value) <= 4096) or "\x00" in value:
        return False
    # Keep this intentionally stricter than a generic string search. Runtime
    # tracing catches constructed/space-containing paths; static discovery is
    # useful only when the literal itself looks like a loader argument.
    if not re.fullmatch(r"[@A-Za-z0-9_./+~-]+", value):
        return False
    if value.startswith(("-", ".debug", ".framework", ".dylib", ".so")):
        return False
    has_slash = "/" in value
    if not has_slash and not (value.startswith("lib") and value.endswith(".dylib")):
        return False
    if ".framework/" in value:
        before, after = value.rsplit(".framework/", 1)
        framework_name = before.rsplit("/", 1)[-1]
        executable = after.rsplit("/", 1)[-1]
        if not framework_name or executable != framework_name:
            return False
        return True
    if re.search(r"(?:\.dylib|\.so(?:\.[0-9]+)*)$", value):
        return True
    if ".bundle/" in value:
        # Bundle executable paths normally terminate in Contents/MacOS/<name>.
        return "/Contents/MacOS/" in value
    return False


def binary_dynamic_load_candidates(path: pathlib.Path) -> set[str]:
    """Extract bounded ASCII path literals that can feed dlopen/NSBundle.

    mmap keeps the hot scan inside the regex engine instead of iterating every
    byte in Python. This remains candidate discovery rather than proof of use.
    """
    candidates: set[str] = set()
    try:
        with path.open("rb") as stream:
            if path.stat().st_size == 0:
                return candidates
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
                for match in re.finditer(rb"[ -~]{4,4096}", view):
                    raw = match.group(0)
                    if not (b".framework/" in raw or b".dylib" in raw or
                            b".bundle" in raw or b".so" in raw or
                            raw.startswith((b"@rpath/", b"@loader_path/", b"@executable_path/"))):
                        continue
                    value = raw.decode("ascii", errors="ignore").strip(" " + chr(39) + chr(34))
                    if _looks_like_dynamic_load_literal(value):
                        candidates.add(value)
    except (OSError, ValueError):
        return set()
    return candidates


def runtime_dynamic_load_evidence(path: pathlib.Path | None) -> dict[str, object]:
    if path is None:
        return {"observed": [], "failed": [], "events": 0}
    observed: set[str] = set()
    failed: set[str] = set()
    events = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        marker = re.search(r"\[MosaicDynamicLoad\] event=(request|loaded|fault-in|failed|dyld-image) path=(.*?)"
                           r"(?: resolved=(.*?))?(?: mode=0x[0-9a-fA-F]+)?$", line)
        if marker:
            events += 1
            event, requested, resolved = marker.groups()
            value = (resolved or requested).strip()
            if value:
                observed.add(value)
                if event == "failed":
                    failed.add(value)
            continue
        legacy = re.search(r"\[MosaicSys\] dlopen (?:failed path=|fault-in resolved -> retry )([^ ]+)", line)
        if legacy:
            events += 1
            value = legacy.group(1).strip()
            observed.add(value)
            if "dlopen failed path=" in line:
                failed.add(value)
    return {"observed": sorted(observed), "failed": sorted(failed), "events": events}


def dynamic_load_candidate_confidence(value: str, loader_callsite: bool) -> str:
    if loader_callsite:
        return "high"
    if value.startswith(("@rpath/", "@loader_path/", "@executable_path/")):
        return "medium"
    if value.startswith((
        "/System/Library/", "/System/Developer/", "/Developer/",
        "/Library/Developer/", "/usr/lib/", "/usr/appleinternal/",
    )):
        return "medium"
    return "low"


def dynamic_load_coverage(
    binaries: list[pathlib.Path], guest: pathlib.Path, imported_providers: set[str],
    runtime_log: pathlib.Path | None, loader_callers: set[str] | None = None,
) -> dict[str, object]:
    loader_callers = loader_callers or set()
    candidates: dict[str, set[str]] = collections.defaultdict(set)
    for binary in binaries:
        binary_name = relative_path(binary, guest if guest.is_dir() else binary.parent)
        for value in binary_dynamic_load_candidates(binary):
            provider = runtime_provider_name(value)
            if provider in imported_providers or provider.removesuffix(".dylib") in imported_providers:
                continue
            candidates[value].add(binary_name)
    runtime = runtime_dynamic_load_evidence(runtime_log)
    observed = set(runtime["observed"])
    observed_providers = {runtime_provider_name(value) for value in observed}
    records: list[dict[str, object]] = []
    unobserved: list[str] = []
    unobserved_high: list[str] = []
    confidence_counts: collections.Counter[str] = collections.Counter()
    for value in sorted(candidates):
        sources = sorted(candidates[value])
        confidence = dynamic_load_candidate_confidence(
            value, any(source in loader_callers for source in sources))
        confidence_counts[confidence] += 1
        seen = value in observed or runtime_provider_name(value) in observed_providers
        records.append({
            "path": value, "binaries": sources, "confidence": confidence,
            "observed": seen,
        })
        if not seen:
            unobserved.append(value)
            if confidence == "high":
                unobserved_high.append(value)
    return {
        "staticCandidates": records,
        "candidateConfidence": dict(sorted(confidence_counts.items())),
        "runtimeObserved": runtime["observed"],
        "runtimeFailures": runtime["failed"],
        "runtimeEvents": runtime["events"],
        "unobservedCandidates": unobserved,
        "unobservedHighConfidenceCandidates": unobserved_high,
        "candidateObservationRatio": (
            1.0 if not candidates else round((len(candidates) - len(unobserved)) / len(candidates), 6)
        ),
        "highConfidenceObservationRatio": (
            1.0 if confidence_counts["high"] == 0 else
            round((confidence_counts["high"] - len(unobserved_high)) / confidence_counts["high"], 6)
        ),
        "scope": "static load-string candidates ranked by loader-callsite evidence plus run-scoped dyld observations; candidates are not proof of execution",
    }


def _apple_architecture_name(cpu: int, subtype: int) -> str | None:
    base_subtype = subtype & 0x00ffffff
    if cpu == 0x0100000c:
        return "arm64e" if base_subtype == 2 else "arm64"
    if cpu == 12:
        if base_subtype == 9:
            return "armv7"
        if base_subtype == 11:
            return "armv7s"
    return None


def macho_architecture(path: pathlib.Path) -> str:
    """Return the exact Apple architecture consumed by the guest runtime."""
    try:
        with path.open("rb") as stream:
            header = stream.read(32)
            if len(header) < 12:
                return "arm64"
            if header[:4] in {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                              b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"}:
                endian = "<" if header[:1] in {b"\xcf", b"\xce"} else ">"
                cpu, subtype = struct.unpack_from(endian + "II", header, 4)
                architecture = _apple_architecture_name(cpu, subtype)
                if architecture is not None:
                    return architecture
                raise ValueError(f"unsupported Mach-O CPU type/subtype {cpu:#x}/{subtype:#x}: {path}")
            if header[:4] in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf",
                               b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"}:
                endian = ">" if header[0] == 0xca else "<"
                count = struct.unpack_from(endian + "I", header, 4)[0]
                if count > 64:
                    raise ValueError(f"invalid fat Mach-O architecture count: {path}")
                width = 32 if header[:4] in {b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"} else 20
                stream.seek(8)
                candidates: list[str] = []
                for _ in range(count):
                    item = stream.read(width)
                    if len(item) != width:
                        raise ValueError(f"truncated fat Mach-O architecture table: {path}")
                    cpu, subtype = struct.unpack_from(endian + "II", item)
                    architecture = _apple_architecture_name(cpu, subtype)
                    if architecture is not None:
                        candidates.append(architecture)
                for preferred in ("arm64e", "arm64", "armv7s", "armv7"):
                    if preferred in candidates:
                        return preferred
                raise ValueError(f"fat Mach-O has no supported Mosaic architecture: {path}")
    except OSError:
        pass  # The platform tool reports the actionable missing/unreadable file.
    return "arm64"


def parse_imports(path: pathlib.Path) -> list[dict[str, object]]:
    architecture = macho_architecture(path)
    output = run(["dyld_info", "-arch", architecture, "-imports", str(path)])
    if "-imports:" not in output:
        raise RuntimeError(f"no {architecture} import table returned for {path}")

    imports: list[dict[str, object]] = []
    for line in output.splitlines():
        match = IMPORT_RE.match(line)
        if not match:
            if "(from " in line:
                raise RuntimeError(f"unrecognized import in {path}: {line.strip()}")
            continue
        symbol, attributes, provider = match.groups()
        imports.append({
            "symbol": symbol,
            "provider": provider,
            "weak": "weak-import" in (attributes or "").split(),
        })
    return imports


def executable_anchor_paths(output: str) -> list[dict[str, str]]:
    """Find process-executable anchors that cannot survive guest dlopen unchanged."""
    commands = {"LC_RPATH", "LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB",
                "LC_REEXPORT_DYLIB", "LC_LOAD_UPWARD_DYLIB", "LC_LAZY_LOAD_DYLIB"}
    current = ""
    paths = []
    for line in output.splitlines():
        command = re.fullmatch(r"\s*cmd (LC_\w+)\s*", line)
        if command:
            current = command.group(1)
            continue
        value = re.fullmatch(r"\s*(?:name|path) (.+) \(offset \d+\)\s*", line)
        if value and current in commands:
            path = value.group(1)
            if path == "@executable_path" or path.startswith("@executable_path/"):
                paths.append({"command": current, "path": path})
    return paths


def parse_exports(path: pathlib.Path) -> set[str]:
    # The dyld export trie is authoritative even when a stripped symbol table
    # or rewritten platform commands cannot be consumed by nm.
    output = run(["dyld_info", "-arch", macho_architecture(path), "-exports", str(path)])
    if "-exports:" not in output:
        raise RuntimeError(f"no export table returned for {path}")
    exports: set[str] = set()
    for line in output.splitlines():
        match = re.match(r"^\s*(?:0x[0-9a-fA-F]+|\[re-export\])\s+(\S+)", line)
        if match:
            exports.add(match[1])
    return exports


def parse_reexports(path: pathlib.Path) -> set[str]:
    try:
        output = run(["otool", "-arch", macho_architecture(path), "-l", str(path)])
    except RuntimeError:
        return set()
    providers: set[str] = set()
    for block in re.split(r"Load command \d+", output):
        if not re.search(r"\bcmd LC_REEXPORT_DYLIB\b", block):
            continue
        match = re.search(r"^\s*name (.+?) \(offset \d+\)", block, re.MULTILINE)
        if match:
            providers.add(runtime_provider_name(match.group(1)))
    return providers


def runtime_provider_name(install_name: str) -> str:
    match = re.search(r"/([^/]+)\.framework/([^/]+)$", install_name)
    if match:
        return match.group(2)
    return pathlib.PurePosixPath(install_name).name


def load_registry(path: pathlib.Path | None) -> dict[str, dict[str, object]]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("registry JSON must be an array")
    result: dict[str, dict[str, object]] = {}
    for item in data:
        if not isinstance(item, dict) or not isinstance(item.get("component"), str):
            continue
        result[str(item["component"])] = item
        runtime_name = str(item.get("runtimeProvider", "")) or runtime_provider_name(
            str(item.get("runtimeInstallName", ""))
        )
        if runtime_name:
            # The Dependency Engine exports the canonical provider identity. Index
            # both the guest SDK component and rewritten runtime provider so audits
            # never need a second provider-routing table.
            result.setdefault(runtime_name, item)
    return result


def load_generated_export_manifest(path: pathlib.Path | None) -> dict[str, set[str]]:
    """Load exports emitted by shimgen for the previous guest build.

    Pre-generation audits must not treat those transient exports as stable Mosaic
    coverage, otherwise shimgen can remove the very source that supplied them.
    """
    if path is None or not path.exists():
        return {}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise ValueError(f"invalid generated export manifest: {path}")
    providers = payload.get("providers", [])
    if not isinstance(providers, list):
        raise ValueError(f"invalid generated export providers: {path}")
    result: dict[str, set[str]] = collections.defaultdict(set)
    for item in providers:
        if not isinstance(item, dict):
            raise ValueError(f"invalid generated export record: {path}")
        provider = item.get("runtimeProvider")
        symbols = item.get("symbols")
        if not isinstance(provider, str) or not provider or not isinstance(symbols, list):
            raise ValueError(f"invalid generated export record: {path}")
        for symbol in symbols:
            if not isinstance(symbol, str) or not symbol:
                raise ValueError(f"invalid generated export symbol: {path}")
            result[provider].add(symbol)
    return dict(result)


def scan_shim_images(
    root: pathlib.Path | None,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Scan Mosaic Mach-O exports/re-exports once for later native expansion."""
    if root is None or not root.exists():
        return {}, {}
    # A build tree contains the top-level framework product plus one embedded
    # copy per runner. Coverage must describe what *every* runnable slot can
    # actually resolve. Unioning duplicate facade copies creates false
    # status=mosaic records whenever only a stale/newer copy owns a symbol.
    export_instances: dict[str, list[set[str]]] = collections.defaultdict(list)
    reexport_instances: dict[str, list[set[str]]] = collections.defaultdict(list)
    for path in root.rglob("*"):
        if not path.is_file() or not is_macho(path):
            continue
        names = {path.name}
        if path.parent.name.endswith(".framework"):
            names.add(path.parent.name.removesuffix(".framework"))
        own_exports = parse_exports(path)
        linked = parse_reexports(path)
        for name in names:
            export_instances[name].append(set(own_exports))
            reexport_instances[name].append(set(linked))

    def common(instances: dict[str, list[set[str]]]) -> dict[str, set[str]]:
        result: dict[str, set[str]] = {}
        for name, copies in instances.items():
            if not copies:
                continue
            shared = set(copies[0])
            for copy in copies[1:]:
                shared.intersection_update(copy)
            result[name] = shared
        return result

    return common(export_instances), common(reexport_instances)


def shim_exports(
    root: pathlib.Path | None,
    native_exports: dict[str, set[str]] | None = None,
    scan: tuple[dict[str, set[str]], dict[str, set[str]]] | None = None,
    ignored_exports: dict[str, set[str]] | None = None,
) -> dict[str, set[str]]:
    collected, reexports = scan if scan is not None else scan_shim_images(root)
    collected = {name: set(symbols) for name, symbols in collected.items()}
    reexports = {name: set(dependencies) for name, dependencies in reexports.items()}
    for provider, symbols in (ignored_exports or {}).items():
        collected.setdefault(provider, set()).difference_update(symbols)
    changed = True
    while changed:
        changed = False
        for provider, dependencies in reexports.items():
            provider_symbols = collected.setdefault(provider, set())
            before = len(provider_symbols)
            for dependency in dependencies:
                provider_symbols.update(collected.get(dependency, set()))
                if native_exports is not None:
                    provider_symbols.update(native_exports.get(dependency, set()))
                    provider_symbols.update(native_exports.get(dependency.removesuffix(".dylib"), set()))
            changed = changed or len(provider_symbols) != before
    return collected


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


def sdk_swift_exports(sdk_root: pathlib.Path) -> dict[str, set[str]]:
    """Collect export sets for Apple Swift runtime dylibs in this SDK.

    Swift dylibs need symbol-level validation: macOS and iOS can ship the same
    install-name while exposing different stdlib/runtime entrypoints.
    """
    swift_root = sdk_root / "usr" / "lib" / "swift"
    collected: dict[str, set[str]] = {}
    if not swift_root.exists():
        return collected
    for stub in sorted(swift_root.glob("*.tbd")):
        try:
            contents = stub.read_text(errors="ignore")
        except OSError:
            continue
        symbols = set(re.findall(r"(?<![A-Za-z0-9])_[A-Za-z0-9_$]+", contents))
        for block in re.findall(r"objc-classes:\s*\[(.*?)\]", contents, re.DOTALL):
            for class_name in re.findall(r"(?<![A-Za-z0-9])([A-Z_][A-Za-z0-9_]+)(?=\s*(?:,|$))", block):
                symbols.add(f"_OBJC_CLASS_$_{class_name}")
                symbols.add(f"_OBJC_METACLASS_$_{class_name}")
        for block in re.findall(r"objc-eh-types:\s*\[(.*?)\]", contents, re.DOTALL):
            for type_name in re.findall(r"(?<![A-Za-z0-9])([A-Z_][A-Za-z0-9_]+)(?=\s*(?:,|$))", block):
                symbols.add(f"_OBJC_EHTYPE_$_{type_name}")
        collected[stub.stem] = symbols
    return collected



def _tapi_values(block: str, key: str) -> list[str]:
    match = re.search(r"(?:^|\n)\s*(?:-\s*)?" + re.escape(key) + r":\s*\[(.*?)\]",
                      block, re.DOTALL)
    if not match:
        return []
    return [item.strip().strip("'\"") for item in match[1].split(",") if item.strip()]


def _parse_tapi_stub(stub: pathlib.Path, target: str) -> dict[str, tuple[set[str], set[str]]]:
    """Parse one TAPI v4 file into per-install-name exports and re-exports."""
    contents = stub.read_text(encoding="utf-8", errors="replace")
    parsed: dict[str, tuple[set[str], set[str]]] = {}
    for document in re.split(r"^---[^\n]*\n", contents, flags=re.MULTILINE):
        if not document.strip():
            continue
        if not re.search(r"^tbd-version:\s*4\s*$", document, re.MULTILINE):
            raise ValueError(f"unsupported dylib TAPI format (expected v4): {stub}")
        install = re.search(r"^install-name:\s*([^\n]+)", document, re.MULTILINE)
        if not install:
            raise ValueError(f"dylib TAPI document has no install-name: {stub}")
        install_name = install[1].strip().strip("'\"")
        symbols: set[str] = set()
        links: set[str] = set()
        for section in ("exports", "reexports", "reexported-libraries"):
            match = re.search(r"^" + section + r":\s*\n(.*?)(?=^\S|\Z)",
                              document, re.MULTILINE | re.DOTALL)
            if not match:
                continue
            for entry in re.split(r"(?=^  - targets:)", match[1], flags=re.MULTILINE):
                if target not in _tapi_values(entry, "targets"):
                    continue
                links.update(_tapi_values(entry, "libraries"))
                for key in ("symbols", "weak-symbols", "thread-local-symbols"):
                    for symbol in _tapi_values(entry, key):
                        # Keep linker directives as directives only. In particular,
                        # $ld$previous$ describes compatibility for clients that are
                        # being linked now; it does not make the logical symbol part
                        # of this image's current dyld export trie. Treating it as a
                        # runtime export produces false native coverage for already
                        # linked macOS guests (for example Foundation.AffineTransform).
                        symbols.add(symbol)
                for class_name in _tapi_values(entry, "objc-classes"):
                    symbols.update({f"_OBJC_CLASS_$_{class_name}",
                                    f"_OBJC_METACLASS_$_{class_name}"})
                symbols.update(f"_OBJC_EHTYPE_$_{value}" for value in _tapi_values(entry, "objc-eh-types"))
                symbols.update(f"_OBJC_IVAR_$_{value}" for value in _tapi_values(entry, "objc-ivars"))
        parsed[install_name] = (symbols, links)
    return parsed


def _versioned_dylib_aliases(provider: str) -> tuple[str, ...]:
    """Return safe less-specific aliases for versioned ``lib*.dylib`` names.

    Apple SDK stubs often retain ABI versions (``libxml2.2``,
    ``libncurses.5.4``) while Mach-O imports can use a compatibility install
    name with fewer version components. Only numeric components and the
    conventional single-letter compatibility version are stripped.
    """
    parts = provider.split(".")
    aliases: list[str] = []
    while len(parts) > 1 and re.fullmatch(r"(?:[0-9]+|[A-Z])", parts[-1]):
        parts.pop()
        aliases.append(".".join(parts))
    return tuple(aliases)


def _tapi_stub_index(sdk_root: pathlib.Path, include_frameworks: bool) -> dict[str, list[pathlib.Path]]:
    """Index TAPI filenames, including only unambiguous version aliases."""
    roots = [sdk_root / "usr/lib"]
    if include_frameworks:
        roots.append(sdk_root / "System/Library")
    exact: dict[str, list[pathlib.Path]] = collections.defaultdict(list)
    aliases: dict[str, set[pathlib.Path]] = collections.defaultdict(set)
    for root in roots:
        if not root.exists():
            continue
        for stub in root.rglob("*.tbd"):
            exact[stub.stem].append(stub)
            for alias in _versioned_dylib_aliases(stub.stem):
                aliases[alias].add(stub)
    index = {name: list(stubs) for name, stubs in exact.items()}
    for alias, stubs in aliases.items():
        if alias not in index and len(stubs) == 1:
            index[alias] = [next(iter(stubs))]
    return index


def _tapi_stub_for_install_name(sdk_root: pathlib.Path, install_name: str) -> pathlib.Path | None:
    relative = pathlib.PurePosixPath(install_name.lstrip("/"))
    path = sdk_root.joinpath(*relative.parts)
    if path.suffix == ".dylib":
        candidate = path.with_suffix(".tbd")
    else:
        candidate = pathlib.Path(str(path) + ".tbd")
    return candidate if candidate.exists() else None


def _sdk_tapi_exports_lazy(
    sdk_root: pathlib.Path,
    providers: Iterable[str],
    *,
    include_frameworks: bool,
    target: str,
) -> dict[str, set[str]]:
    """Resolve only requested providers and the TAPI re-export closure they reach."""
    requested = {str(provider) for provider in providers if str(provider)}
    if not requested:
        return {}
    index = _tapi_stub_index(sdk_root, include_frameworks)
    own: dict[str, set[str]] = collections.defaultdict(set)
    links: dict[str, set[str]] = collections.defaultdict(set)
    provider_installs: dict[str, set[str]] = collections.defaultdict(set)
    parsed_stubs: set[pathlib.Path] = set()

    def register_stub(stub: pathlib.Path) -> None:
        if stub in parsed_stubs:
            return
        parsed_stubs.add(stub)
        for install_name, (symbols, dependencies) in _parse_tapi_stub(stub, target).items():
            own[install_name].update(symbols)
            links[install_name].update(dependencies)
            provider = runtime_provider_name(install_name)
            provider_installs[provider].add(install_name)
            logical_provider = provider.removesuffix(".dylib")
            provider_installs[logical_provider].add(install_name)
            for alias in _versioned_dylib_aliases(logical_provider):
                provider_installs[alias].add(install_name)

    def register_provider(provider: str) -> None:
        normalized = provider.removesuffix(".dylib")
        candidates = list(index.get(normalized, []))
        if provider != normalized:
            candidates.extend(index.get(provider, []))
        for stub in candidates:
            register_stub(stub)

    for provider in sorted(requested):
        register_provider(provider)

    roots: set[str] = set()
    for provider in requested:
        roots.update(provider_installs.get(provider, set()))
        roots.update(provider_installs.get(provider.removesuffix(".dylib"), set()))

    reachable: set[str] = set()
    pending = list(roots)
    while pending:
        install_name = pending.pop()
        if install_name in reachable:
            continue
        reachable.add(install_name)
        for dependency in links.get(install_name, set()):
            if dependency not in own:
                exact = _tapi_stub_for_install_name(sdk_root, dependency)
                if exact is not None:
                    register_stub(exact)
                if dependency not in own:
                    register_provider(runtime_provider_name(dependency))
            if dependency in own and dependency not in reachable:
                pending.append(dependency)

    memo: dict[str, set[str]] = {}
    def resolved(install_name: str, stack: set[str]) -> set[str]:
        if install_name in memo:
            return memo[install_name]
        if install_name in stack:
            return set(own.get(install_name, set()))
        symbols = set(own.get(install_name, set()))
        next_stack = set(stack)
        next_stack.add(install_name)
        for dependency in links.get(install_name, set()):
            if dependency in own:
                symbols.update(resolved(dependency, next_stack))
        memo[install_name] = symbols
        return symbols

    result: dict[str, set[str]] = collections.defaultdict(set)
    for install_name in reachable:
        symbols = resolved(install_name, set())
        provider = runtime_provider_name(install_name)
        result[provider].update(symbols)
        logical_provider = provider.removesuffix(".dylib")
        result[logical_provider].update(symbols)
        for alias in _versioned_dylib_aliases(logical_provider):
            result[alias].update(symbols)
    return dict(result)


def sdk_tapi_exports(
    sdk_root: pathlib.Path, *, include_frameworks: bool = True, target: str = "arm64-ios",
    providers: Iterable[str] | None = None,
) -> dict[str, set[str]]:
    """Read TAPI v4 exports and their explicit re-export graph.

    When ``providers`` is supplied, only those providers and their reachable
    TAPI re-export closure are parsed. This is the normal audit fast path.

    libSystem.B.tbd embeds its component dylibs as separate YAML documents;
    looking only at its own nm output loses libc, unwind, dispatch, etc.
    Conversely, unioning the whole file would include unrelated documents,
    undefined symbols and other architectures. Keep each install-name separate.
    """
    if providers is not None:
        return _sdk_tapi_exports_lazy(
            sdk_root, providers, include_frameworks=include_frameworks, target=target)

    own: dict[str, set[str]] = collections.defaultdict(set)
    links: dict[str, set[str]] = collections.defaultdict(set)

    def values(block: str, key: str) -> list[str]:
        match = re.search(r"(?:^|\n)\s*(?:-\s*)?" + re.escape(key) + r":\s*\[(.*?)\]",
                          block, re.DOTALL)
        if not match:
            return []
        return [item.strip().strip("'\"") for item in match[1].split(",") if item.strip()]

    stubs = set((sdk_root / "usr/lib").rglob("*.tbd"))
    if include_frameworks:
        stubs.update((sdk_root / "System/Library").rglob("*.tbd"))
    for stub in sorted(stubs):
        contents = stub.read_text(encoding="utf-8", errors="replace")
        for document in re.split(r"^---[^\n]*\n", contents, flags=re.MULTILINE):
            if not document.strip():
                continue
            if not re.search(r"^tbd-version:\s*4\s*$", document, re.MULTILINE):
                raise ValueError(f"unsupported dylib TAPI format (expected v4): {stub}")
            install = re.search(r"^install-name:\s*([^\n]+)", document, re.MULTILINE)
            if not install:
                raise ValueError(f"dylib TAPI document has no install-name: {stub}")
            name = install[1].strip().strip("'\"")
            own[name]  # Preserve even an empty export set for this image.
            for section in ("exports", "reexports", "reexported-libraries"):
                match = re.search(r"^" + section + r":\s*\n(.*?)(?=^\S|\Z)",
                                  document, re.MULTILINE | re.DOTALL)
                if not match:
                    continue
                for block in re.split(r"(?=^  - targets:)", match[1], flags=re.MULTILINE):
                    if target not in values(block, "targets"):
                        continue
                    links[name].update(values(block, "libraries"))
                    for key in ("symbols", "weak-symbols", "thread-local-symbols"):
                        for symbol in values(block, key):
                            # Linker compatibility directives are not runtime
                            # exports. Preserve the directive string for diagnostics,
                            # but never synthesize its logical symbol into dyld
                            # coverage for an already-linked guest.
                            own[name].add(symbol)
                    for class_name in values(block, "objc-classes"):
                        own[name].update({f"_OBJC_CLASS_$_{class_name}",
                                          f"_OBJC_METACLASS_$_{class_name}"})
                    own[name].update(f"_OBJC_EHTYPE_$_{value}" for value in values(block, "objc-eh-types"))
                    own[name].update(f"_OBJC_IVAR_$_{value}" for value in values(block, "objc-ivars"))
    changed = True
    while changed:
        changed = False
        for name, dependencies in links.items():
            before = len(own[name])
            for dependency in dependencies:
                own[name].update(own.get(dependency, set()))
            changed |= len(own[name]) != before
    result: dict[str, set[str]] = {}
    for name, symbols in own.items():
        provider = runtime_provider_name(name)
        result[provider] = symbols
        result[provider.removesuffix(".dylib")] = symbols
    return result


def sdk_dylib_exports(sdk_root: pathlib.Path) -> dict[str, set[str]]:
    return sdk_tapi_exports(sdk_root, include_frameworks=False)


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


def sdk_framework_umbrella_header(sdk_root: pathlib.Path, component: str) -> pathlib.Path | None:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", component):
        return None
    for library in ("Frameworks", "PrivateFrameworks"):
        framework = sdk_root / "System/Library" / library / f"{component}.framework"
        for candidate in (
            framework / "Headers" / f"{component}.h",
            framework / "Versions/Current/Headers" / f"{component}.h",
            framework / "Versions/A/Headers" / f"{component}.h",
        ):
            if candidate.is_file():
                return candidate
    return None


def sdk_component_tapi_exports(sdk_root: pathlib.Path, component: str) -> set[str]:
    """Read only one framework tree's arm64 exports via Apple's TAPI-aware nm."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", component):
        return set()
    for library in ("Frameworks", "PrivateFrameworks"):
        framework = sdk_root / "System/Library" / library / f"{component}.framework"
        if not framework.is_dir():
            continue
        symbols: set[str] = set()
        for stub in sorted(framework.rglob("*.tbd")):
            try:
                output = run(["xcrun", "nm", "-arch", "arm64", "-gU", str(stub)])
            except RuntimeError:
                continue
            for line in output.splitlines():
                fields = line.split()
                if fields:
                    symbols.add(fields[-1])
        return symbols
    return set()


def sdk_component_ast_declarations(
    sdk_root: pathlib.Path, component: str, wanted: set[str],
) -> tuple[dict[str, dict[str, str]], dict[str, str]]:
    header = sdk_framework_umbrella_header(sdk_root, component)
    if header is None or not wanted:
        return {}, {}
    process = subprocess.Popen([
        "xcrun", "clang", "-target", "arm64-apple-macos15.0",
        "-isysroot", str(sdk_root), "-fsyntax-only", "-x", "objective-c", "-",
        "-Xclang", "-ast-dump",
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
    assert process.stdin is not None and process.stdout is not None
    process.stdin.write(f'#import "{header}"\n')
    process.stdin.close()
    declarations: dict[str, dict[str, str]] = {}
    typedefs: dict[str, str] = {}
    for line in process.stdout:
        typedef_match = SDK_AST_TYPEDEF_RE.search(line)
        if typedef_match:
            name, spelled_type, canonical_type = typedef_match.groups()
            typedefs.setdefault(name, canonical_type or spelled_type)
        match = SDK_AST_DECL_RE.search(line)
        if not match:
            continue
        decl_kind, name, spelled_type, canonical_type = match.groups()
        if name in wanted:
            declarations.setdefault(name, {
                "declarationKind": "function" if decl_kind == "FunctionDecl" else "data",
                "type": canonical_type or spelled_type, "spelledType": spelled_type,
                "component": component,
            })
    if process.wait() != 0:
        return {}, {}
    return declarations, typedefs


def _normalize_abi_type(type_name: str) -> str:
    value = re.sub(r"\b_(?:Nullable|Nonnull|Null_unspecified)\b", "", type_name).strip()
    value = re.sub(r"\b(?:const|volatile|restrict|__restrict)\b", "", value).strip()
    return re.sub(r"\s+", " ", value)


def _desugar_abi_type(type_name: str, typedefs: dict[str, str] | None = None) -> str:
    value = _normalize_abi_type(type_name)
    if not typedefs:
        return value
    seen: set[str] = set()
    while re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and value in typedefs and value not in seen:
        seen.add(value)
        value = _normalize_abi_type(typedefs[value])
    return value


def abi_type_class(type_name: str, typedefs: dict[str, str] | None = None) -> str:
    value = _desugar_abi_type(type_name, typedefs)
    if value == "void":
        return "void"
    if ("^" in value or "*" in value or value in {"id", "Class", "SEL"} or
        re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*Ref", value)):
        return "pointer"
    if re.search(r"\b(?:float|double|CGFloat)\b", value):
        return "floating"
    if value.startswith(("struct ", "union ")) or value in {
        "NSPoint", "NSSize", "NSRect", "CGPoint", "CGSize", "CGRect", "CGAffineTransform",
    }:
        return "aggregate"
    if value.startswith("enum "):
        return "integer"
    if re.search(r"\b(?:bool|BOOL|Boolean|char|short|int|long|NSInteger|NSUInteger|"
                 r"CFIndex|OSStatus|OSErr|OSType|FourCharCode|size_t|ssize_t|"
                 r"pid_t|uid_t|gid_t|int8_t|uint8_t|int16_t|uint16_t|int32_t|"
                 r"uint32_t|int64_t|uint64_t|intptr_t|uintptr_t|UniChar|UniCharCount|"
                 r"OptionBits|CFOptionFlags)\b", value):
        return "integer"
    if re.fullmatch(r"(?:U?Int|SInt)(?:8|16|32|64)", value):
        return "integer"
    return "unknown"


def function_return_abi(
    function_type: str, typedefs: dict[str, str] | None = None,
) -> str:
    match = re.match(r"^(.+?)\s*\(", function_type.strip())
    if not match:
        return "unknown"
    return abi_type_class(match.group(1), typedefs)


def _split_top_level_csv(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for char in value:
        if char in "([{<":
            depth += 1
        elif char in ")]}>" and depth > 0:
            depth -= 1
        if char == "," and depth == 0:
            item = "".join(current).strip()
            if item:
                parts.append(item)
            current.clear()
            continue
        current.append(char)
    item = "".join(current).strip()
    if item:
        parts.append(item)
    return parts


def function_parameter_types(function_type: str) -> tuple[list[str], bool]:
    text = function_type.strip()
    opening = text.find("(")
    closing = text.rfind(")")
    if opening < 0 or closing < opening:
        return [], False
    body = text[opening + 1:closing].strip()
    if not body or body == "void":
        return [], False
    values = _split_top_level_csv(body)
    variadic = bool(values and values[-1] == "...")
    if variadic:
        values.pop()
    return values, variadic




def function_abi_profile(
    function_type: str, typedefs: dict[str, str] | None = None,
) -> dict[str, object]:
    parameters, variadic = function_parameter_types(function_type)
    parameter_abi = [abi_type_class(value, typedefs) for value in parameters]
    return_abi = function_return_abi(function_type, typedefs)
    has_callback = any("^" in value or re.search(r"\(\s*\*", value) for value in parameters)
    has_output_pointer = any(
        "**" in value or
        ("*" in value and not re.search(r"\bconst\b", value) and
         abi_type_class(value, typedefs) == "pointer")
        for value in parameters
    )
    exact = return_abi != "unknown" and all(value != "unknown" for value in parameter_abi)
    return {
        "returnABI": return_abi,
        "parameterABI": parameter_abi,
        "parameterTypes": parameters,
        "parameterCount": len(parameters),
        "variadic": variadic,
        "hasCallback": has_callback,
        "hasOutputPointer": has_output_pointer,
        "confidence": "exact-sdk-declaration" if exact else "partial-sdk-declaration",
    }


def semantic_profile(symbol: str, declaration: dict[str, object] | None) -> dict[str, object]:
    identifier = symbol[1:] if symbol.startswith("_") else symbol
    if declaration is None:
        return {
            "behaviorClass": "unknown",
            "ownership": "unknown",
            "requiresContract": True,
            "risk": "high",
            "reason": "No authoritative SDK declaration is available.",
        }
    if declaration.get("declarationKind") == "data":
        return {
            "behaviorClass": "constant-value",
            "ownership": "n/a",
            "requiresContract": True,
            "risk": "medium",
            "reason": "A loader-safe data address does not prove the constant value is semantically valid.",
        }
    abi = declaration.get("abi") if isinstance(declaration.get("abi"), dict) else declaration
    has_callback = bool(abi.get("hasCallback"))
    has_output = bool(abi.get("hasOutputPointer"))
    lower = identifier.lower()
    ownership = "retained" if re.search(r"(?:create|copy)", lower) else (
        "borrowed" if re.search(r"(?:get|find|lookup)", lower) else "unspecified")
    if has_callback:
        behavior = "callback-or-async"
    elif re.search(r"(?:register|unregister|schedule|unschedule|start|stop|open|close|invalidate)", lower):
        behavior = "resource-lifecycle"
    elif re.search(r"(?:set|enable|disable|update|post|send|execute|perform|write|remove|add)", lower):
        behavior = "state-mutation"
    elif re.search(r"(?:get|copy|create|is|has|count|value|result|type|state|find|lookup)", lower):
        behavior = "query-or-factory"
    else:
        behavior = "unknown"
    risk = "high" if (has_callback or has_output or behavior in {
        "resource-lifecycle", "state-mutation", "unknown"
    } or ownership == "retained") else "medium"
    reasons: list[str] = []
    if has_callback:
        reasons.append("signature carries a callback")
    if has_output:
        reasons.append("signature carries a writable/output pointer")
    if ownership == "retained":
        reasons.append("Create/Copy naming implies ownership semantics")
    if behavior in {"resource-lifecycle", "state-mutation"}:
        reasons.append("name implies observable state or lifecycle effects")
    if not reasons:
        reasons.append("ABI describes registers, not the API's returned value or side effects")
    return {
        "behaviorClass": behavior,
        "ownership": ownership,
        "requiresContract": True,
        "risk": risk,
        "reason": "; ".join(reasons) + ".",
    }

def sdk_abi_declarations(
    sdk_root: pathlib.Path, records: Iterable[dict[str, object]],
    registry: dict[str, dict[str, object]],
) -> tuple[dict[tuple[str, str], dict[str, str]], dict[str, object]]:
    """Resolve exact macOS declarations for imported C/data symbols."""
    wanted_by_component: dict[str, dict[str, str]] = collections.defaultdict(dict)
    for record in records:
        symbol = str(record.get("symbol", ""))
        provider = str(record.get("provider", ""))
        if symbol.startswith(("_OBJC_", "_$s")):
            continue
        identifier = symbol[1:] if symbol.startswith("_") else symbol
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", identifier):
            continue
        descriptor = registry.get(provider)
        component = str(descriptor.get("component", "")) if descriptor else provider
        if component:
            wanted_by_component[component][identifier] = symbol

    resolved: dict[tuple[str, str], dict[str, str]] = {}
    scanned = 0
    for component, identifiers in sorted(wanted_by_component.items()):
        if sdk_framework_umbrella_header(sdk_root, component) is None:
            continue
        exports = sdk_component_tapi_exports(sdk_root, component)
        exported = {identifier: symbol for identifier, symbol in identifiers.items() if symbol in exports}
        if not exported:
            continue
        scanned += 1
        declarations, typedefs = sdk_component_ast_declarations(
            sdk_root, component, set(exported))
        for identifier, declaration in declarations.items():
            symbol = exported[identifier]
            if declaration["declarationKind"] == "function":
                profile = function_abi_profile(declaration["type"], typedefs)
                declaration.update(profile)
                declaration["abi"] = dict(profile)
            resolved[(component, symbol)] = declaration
    return resolved, {
        "componentsConsidered": len(wanted_by_component),
        "componentsScanned": scanned,
        "declarationsResolved": len(resolved),
    }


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


def swift_symbol_class(demangled: str) -> str:
    lower = demangled.lower()
    if lower.startswith("type metadata accessor for "):
        return "swift-metadata-accessor"
    if any(marker in lower for marker in (
        "descriptor for ", "protocol conformance descriptor for ",
        "nominal type descriptor for ", "property descriptor for ",
        "method descriptor for ", "associated type descriptor for ",
        "protocol requirements base descriptor for ", "reflection metadata",
        "field offset for ", "protocol witness table for ",
    )):
        return "swift-descriptor"
    if "metadata" in lower and "accessor" not in lower:
        return "swift-descriptor"
    if (" -> " in demangled or "getter for " in lower or "setter for " in lower or
            ".__allocating_init" in demangled or ".init(" in demangled):
        return "swift-function"
    return "swift-mangled"


def swift_symbol_details(symbols: Iterable[str]) -> dict[str, dict[str, str]]:
    requested = sorted({symbol for symbol in symbols if symbol.startswith(("_$s", "_$S"))})
    if not requested:
        return {}
    logical = [symbol[1:] for symbol in requested]
    try:
        output = run(["xcrun", "swift-demangle", *logical])
    except RuntimeError:
        return {}
    lines = output.splitlines()
    if len(lines) != len(requested):
        return {}
    details: dict[str, dict[str, str]] = {}
    for symbol, mangled, demangled in zip(requested, logical, lines):
        value = demangled.strip()
        if value.startswith(mangled + " ---> "):
            value = value[len(mangled) + 6:]
        details[symbol] = {
            "demangled": value,
            "symbolClass": swift_symbol_class(value),
        }
    return details


def symbol_kind(
    symbol: str, function_symbols: set[str] | None = None,
    declaration: dict[str, str] | None = None,
) -> str:
    if symbol.startswith("_OBJC_CLASS_$_"):
        return "objc-class"
    if symbol.startswith("_OBJC_METACLASS_$_"):
        return "objc-metaclass"
    if symbol.startswith("_OBJC_IVAR_$_"):
        return "objc-ivar"
    if symbol.startswith(("_$s", "_$S")):
        return "swift-mangled"
    if declaration is not None:
        return "data-or-constant" if declaration.get("declarationKind") == "data" else "function-or-unknown"
    identifier = symbol[1:] if symbol.startswith("_") else symbol
    if function_symbols and identifier in function_symbols:
        return "function-or-unknown"
    # k/_k is a useful last-resort SDK constant convention. NS-prefixed names
    # are not guessed because private AppKit also exposes NS* C functions.
    if identifier.startswith(("k", "_k")):
        return "data-or-constant"
    return "function-or-unknown"


def target_shim(provider: str) -> str | None:
    return PROVIDER_TO_SHIM.get(provider)


def load_provider_export_manifest(path: pathlib.Path | None) -> dict[str, set[str]]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise ValueError("provider export manifest must use schemaVersion=1")
    providers = data.get("providers")
    if not isinstance(providers, dict):
        raise ValueError("provider export manifest needs a providers object")
    result: dict[str, set[str]] = {}
    for provider, symbols in providers.items():
        if not isinstance(provider, str) or not provider or not isinstance(symbols, list):
            raise ValueError("invalid provider export manifest entry")
        if any(not isinstance(symbol, str) or not symbol.startswith("_") for symbol in symbols):
            raise ValueError(f"invalid exported symbol list for {provider}")
        result[provider] = set(symbols)
    return result


def classify(
    symbol: str,
    provider: str,
    weak: bool,
    guest_export_symbols: set[str],
    exports: dict[str, set[str]],
    native_exports: dict[str, set[str]],
    registry: dict[str, dict[str, object]],
    allow_native_sdk_coverage: bool = True,
) -> tuple[str, str | None]:
    if provider == "<weak-def-coalesce>":
        return "linker-weak", None
    # A registry route replaces the original provider during preparation. Its
    # bundled desktop exports cannot satisfy the rewritten two-level import.
    if symbol in guest_export_symbols and provider not in registry:
        return "guest", None
    if allow_native_sdk_coverage and provider in SYSTEM_PROVIDERS:
        return "native", None
    if (allow_native_sdk_coverage and provider.startswith("libswift") and
            symbol in native_exports.get(provider, set())):
        return "native", None
    if symbol in exports.get(provider, set()):
        return "mosaic", provider

    descriptor = registry.get(provider)
    registry_shim = None
    if descriptor is not None:
        implementation = re.sub(r"[^a-z]", "", str(descriptor.get("implementation", "")).lower())
        runtime_name = str(descriptor.get("runtimeProvider", "")) or runtime_provider_name(
            str(descriptor.get("runtimeInstallName", ""))
        )
        if implementation == "nativeforwarded" and allow_native_sdk_coverage:
            return "native-forwarded", runtime_name or provider
        if runtime_name:
            registry_shim = runtime_name
            if symbol in exports.get(runtime_name, set()):
                return "mosaic", runtime_name
            # A rewritten guest names the runtime facade (MY/MX/MJ/...) rather
            # than the Apple component it augments. For NativeAugmented routes
            # the registry's component is still the authoritative native
            # provider, so preserve that relationship during symbol coverage.
            # This is deliberately registry-scoped: never borrow exports from
            # an unrelated host framework or from Mosaic-owned/fallback shims.
            if (allow_native_sdk_coverage and implementation == "nativeaugmented" and
                    provider == runtime_name):
                component = str(descriptor.get("component", ""))
                native_component = NATIVE_PROVIDER_ALIASES.get(component, component)
                if component and symbol in native_exports.get(native_component, set()):
                    return "native-augmented", runtime_name

    # With an engine registry, routing is exclusively registry-driven. The old
    # static table survives only for standalone legacy audits that omit --registry.
    shim = registry_shim if registry else target_shim(provider)
    canonical = shim if registry else ALIASES_TO_CANONICAL.get(shim or "", shim)
    if canonical is not None and symbol in exports.get(canonical, set()):
        return "mosaic", canonical
    if shim is not None and symbol in exports.get(shim, set()):
        return "mosaic", shim
    native_provider = NATIVE_PROVIDER_ALIASES.get(provider, provider)
    if (allow_native_sdk_coverage and
            symbol in native_exports.get(native_provider, set())):
        return "native", None
    return ("optional-missing" if weak else "required-missing"), shim


def relative_path(path: pathlib.Path, root: pathlib.Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def closure_coverage(
    guest: pathlib.Path, binaries: list[pathlib.Path], dependency_map: pathlib.Path | None,
) -> dict[str, object]:
    """Compare the on-disk inventory with the whole planner graph, not its hot set.

    A sparse runner's `images` list only describes materialized images. All graph
    nodes AND edges must be present before claiming that graph was audited.
    This does not prove coverage of future dlopen paths or deferred subtrees.
    """
    if dependency_map is None:
        return {"verified": False, "complete": None, "missingImages": []}
    with dependency_map.open("rb") as stream:
        data = plistlib.load(stream)
    if not isinstance(data, dict):
        raise ValueError("dependency map must be a dictionary")
    graph = data.get("dependencyGraph")
    if not isinstance(graph, dict) or not graph:
        raise ValueError("dependency map needs a non-empty dependencyGraph, not only images")
    expected: set[str] = set()

    def add(value: object) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("dependency map image must be a non-empty relative path")
        path = pathlib.PurePosixPath(value)
        if path.is_absolute() or ".." in path.parts or path == pathlib.PurePosixPath("."):
            raise ValueError(f"invalid dependency map image: {value}")
        expected.add(str(path))

    for source, dependencies in graph.items():
        add(source)
        if not isinstance(dependencies, list):
            raise ValueError("dependencyGraph edges must be arrays")
        for dependency in dependencies:
            add(dependency)
    for key in ("images", "promotedImages"):
        values = data.get(key, [])
        if not isinstance(values, list):
            raise ValueError(f"dependency map {key} must be an array")
        for value in values:
            add(value)
    available = {relative_path(path, guest) for path in binaries}
    missing = sorted(expected - available)
    return {
        "verified": True,
        "complete": not missing,
        "dependencyMap": str(dependency_map),
        "cacheKey": data.get("cacheKey"),
        "graphNodes": len(graph),
        "expectedImages": len(expected),
        "presentImages": len(expected & available),
        "missingImages": missing,
        "deferredRoots": data.get("deferredRoots", []),
        "scope": "enumerated dependency graph; dynamic loads outside it remain unverified",
    }


def audit(
    guest: pathlib.Path,
    shim_root: pathlib.Path | None,
    sdk_root: pathlib.Path,
    macos_sdk_root: pathlib.Path | None = None,
    registry_path: pathlib.Path | None = None,
    dependency_map: pathlib.Path | None = None,
    runtime_log: pathlib.Path | None = None,
    generated_exports_path: pathlib.Path | None = None,
    prepared: bool = False,
    provider_export_manifest: pathlib.Path | None = None,
    native_coverage: str = "sdk",
) -> dict[str, object]:
    if native_coverage not in {"sdk", "provider-only"}:
        raise ValueError(f"invalid native coverage policy: {native_coverage}")
    if not guest.exists():
        raise ValueError(f"guest path does not exist: {guest}")
    if not (sdk_root / "System/Library/Frameworks").is_dir():
        raise ValueError(f"invalid iOS SDK root: {sdk_root}")
    if shim_root is not None and not shim_root.is_dir():
        raise ValueError(f"shim directory does not exist: {shim_root}")
    if runtime_log is not None and not runtime_log.is_file():
        raise ValueError(f"runtime log does not exist: {runtime_log}")
    binaries = guest_binaries(guest)
    if not binaries:
        raise ValueError(f"no Mach-O binaries found in {guest}")
    coverage = closure_coverage(guest, binaries, dependency_map)
    scan_errors: list[dict[str, str]] = []
    guest_export_symbols: set[str] = set()
    for binary in binaries:
        try:
            guest_export_symbols.update(parse_exports(binary))
        except (OSError, RuntimeError, ValueError) as error:
            scan_errors.append({"binary": relative_path(binary, guest),
                                "stage": "exports", "error": str(error)})
    registry = load_registry(registry_path)
    if registry_path is not None and not registry:
        raise ValueError("the supplied runtime registry is empty")
    imports: dict[tuple[str, str], dict[str, object]] = {}
    executable_anchors: list[dict[str, str]] = []
    dynamic_loader_callers: set[str] = set()

    for binary in binaries:
        try:
            binary_imports = parse_imports(binary)
            anchors = executable_anchor_paths(run([
                "otool", "-arch", macho_architecture(binary), "-l", str(binary)]))
            executable_anchors.extend(dict(anchor, binary=relative_path(binary, guest))
                                      for anchor in anchors)
        except (OSError, RuntimeError, ValueError) as error:
            scan_errors.append({"binary": relative_path(binary, guest), "error": str(error)})
            continue
        binary_name = relative_path(binary, guest if guest.is_dir() else binary.parent)
        if any(str(item.get("symbol", "")) in DYNAMIC_LOADER_SYMBOLS for item in binary_imports):
            dynamic_loader_callers.add(binary_name)
        for imported in binary_imports:
            # Closure requirements are keyed by provider+symbol. If one image
            # imports a symbol weakly but another imports it strongly, the
            # closure as a whole has a strong requirement. Collapsing the two
            # records prevents duplicate missing counts while retaining every
            # importing binary for diagnostics.
            key = (str(imported["symbol"]), str(imported["provider"]))
            record = imports.setdefault(key, {
                "symbol": imported["symbol"],
                "provider": imported["provider"],
                "weak": imported["weak"],
                "binaries": [],
            })
            record["weak"] = bool(record["weak"]) and bool(imported["weak"])
            record["binaries"].append(relative_path(binary, guest if guest.is_dir() else binary.parent))

    imported_providers = {str(record["provider"]) for record in imports.values()}
    dynamic_coverage = dynamic_load_coverage(
        binaries, guest, imported_providers, runtime_log, dynamic_loader_callers)

    shim_scan = scan_shim_images(shim_root)
    native_provider_requests: set[str] = set()
    for dependencies in shim_scan[1].values():
        for dependency in dependencies:
            native_provider_requests.add(
                NATIVE_PROVIDER_ALIASES.get(dependency, dependency))
    for record in imports.values():
        symbol = str(record["symbol"])
        provider = str(record["provider"])
        if symbol in guest_export_symbols and provider not in registry:
            continue
        if provider in SYSTEM_PROVIDERS:
            continue
        native_provider_requests.add(NATIVE_PROVIDER_ALIASES.get(provider, provider))
        descriptor = registry.get(provider)
        if descriptor is None:
            continue
        implementation = re.sub(r"[^a-z]", "", str(descriptor.get("implementation", "")).lower())
        runtime_name = str(descriptor.get("runtimeProvider", "")) or runtime_provider_name(
            str(descriptor.get("runtimeInstallName", "")))
        component = str(descriptor.get("component", ""))
        if implementation == "nativeaugmented" and provider == runtime_name and component:
            native_provider_requests.add(NATIVE_PROVIDER_ALIASES.get(component, component))

    native_exports = sdk_tapi_exports(
        sdk_root, providers=native_provider_requests)
    ignored_generated_exports = load_generated_export_manifest(generated_exports_path)
    exports = shim_exports(
        shim_root, native_exports, scan=shim_scan, ignored_exports=ignored_generated_exports)
    provider_contract_exports = load_provider_export_manifest(provider_export_manifest)
    for runtime_provider, symbols in provider_contract_exports.items():
        exports.setdefault(runtime_provider, set()).update(symbols)

    records: list[dict[str, object]] = []
    for record in sorted(imports.values(), key=lambda item: (str(item["provider"]), str(item["symbol"]))):
        provider = str(record["provider"])
        descriptor = registry.get(provider)
        status, shim = classify(
            str(record["symbol"]),
            str(record["provider"]),
            bool(record["weak"]),
            guest_export_symbols,
            exports,
            native_exports,
            registry,
            allow_native_sdk_coverage=native_coverage == "sdk",
        )
        record["status"] = status
        # `runtimeProvider` is the authoritative Dependency Engine identity. Keep
        # `shim` as a compatibility alias for older shimgen/report consumers.
        record["runtimeProvider"] = shim
        record["shim"] = shim
        registry_category = str(descriptor.get("category", "")) if descriptor is not None else ""
        record["category"] = registry_category or CATEGORY_BY_PROVIDER.get(str(record["provider"]), "unclassified")
        record["binaries"] = sorted(set(record["binaries"]))
        records.append(record)

    abi_candidates = [record for record in records if str(record["status"]).endswith("missing")]
    if macos_sdk_root is not None:
        abi_declarations, abi_summary = sdk_abi_declarations(macos_sdk_root, abi_candidates, registry)
    else:
        abi_declarations, abi_summary = {}, {
            "componentsConsidered": 0, "componentsScanned": 0, "declarationsResolved": 0,
        }
    swift_details = swift_symbol_details(
        str(record["symbol"]) for record in records
        if str(record["status"]).endswith("missing"))

    for record in records:
        provider = str(record["provider"])
        symbol = str(record["symbol"])
        descriptor = registry.get(provider)
        component = str(descriptor.get("component", "")) if descriptor is not None else provider
        declaration = abi_declarations.get((component, symbol))
        record["kind"] = symbol_kind(symbol, declaration=declaration)
        swift = swift_details.get(symbol)
        if swift is not None:
            record["swift"] = swift
            record["kind"] = swift["symbolClass"]
        if declaration is not None:
            record["abi"] = declaration
        record["semanticProfile"] = semantic_profile(symbol, declaration)

    counts = collections.Counter(str(record["status"]) for record in records)
    missing = [record for record in records if str(record["status"]).endswith("missing")]
    return {
        "schemaVersion": 1,
        "guest": str(guest),
        "sdkRoot": str(sdk_root),
        "macosSdkRoot": str(macos_sdk_root) if macos_sdk_root else None,
        "shimRoot": str(shim_root) if shim_root else None,
        "registry": str(registry_path) if registry_path else None,
        "ignoredGeneratedExportManifest": (
            str(generated_exports_path) if generated_exports_path else None),
        "ignoredGeneratedExportCount": sum(
            len(symbols) for symbols in ignored_generated_exports.values()),
        "providerExportManifest": str(provider_export_manifest) if provider_export_manifest else None,
        "providerContractExportCount": sum(len(symbols) for symbols in provider_contract_exports.values()),
        "nativeCoverage": native_coverage,
        "scanComplete": not scan_errors and coverage["complete"] is not False,
        "closureCoverage": coverage,
        "executableAnchorRewrites": executable_anchors,
        "preparedClosure": prepared,
        "loadPathsReady": not executable_anchors if prepared else None,
        "dynamicLoadCoverage": dynamic_coverage,
        "runtimeLog": str(runtime_log) if runtime_log else None,
        "scanErrors": scan_errors,
        "binaries": [relative_path(path, guest if guest.is_dir() else path.parent) for path in binaries],
        "guestExportCount": len(guest_export_symbols),
        "nativeSdkProvidersRequested": len(native_provider_requests),
        "nativeSdkProvidersResolved": len(native_exports),
        "abiDiscovery": abi_summary,
        "summary": dict(sorted(counts.items())),
        "requiredMissing": len([record for record in missing if record["status"] == "required-missing"]),
        "optionalMissing": len([record for record in missing if record["status"] == "optional-missing"]),
        "imports": records,
    }


def print_summary(report: dict[str, object]) -> None:
    summary = report["summary"]
    print("Compatibility closure")
    print(f"  import scan complete: {report.get('scanComplete', False)}")
    coverage = report.get("closureCoverage", {})
    if coverage.get("verified"):
        print(f"  graph images present: {coverage['presentImages']}/{coverage['expectedImages']}")
        print(f"  graph images missing: {len(coverage['missingImages'])}")
    else:
        print("  graph coverage: unverified (no dependency map supplied)")
    for error in report.get("scanErrors", []):
        print(f"  scan error: {error['binary']}: {error['error']}")
    print(f"  required missing: {report['requiredMissing']}")
    print(f"  optional missing: {report['optionalMissing']}")
    if report.get("executableAnchorRewrites"):
        print(f"  executable anchors requiring preparation: {len(report['executableAnchorRewrites'])}")
        if report.get("preparedClosure"):
            print("  load paths NOT ready: prepared images still reference the Mosaic process executable")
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
    parser.add_argument(
        "--registry", type=pathlib.Path,
        help="mosaic-compat registry --json output used as the authoritative route map",
    )
    parser.add_argument("--output", type=pathlib.Path, help="Write the complete JSON report")
    parser.add_argument(
        "--dependency-map", type=pathlib.Path,
        help="Planner dependency-map.plist; require all graph images, including cold images",
    )
    parser.add_argument(
        "--runtime-log", type=pathlib.Path,
        help="Run-scoped log used to reconcile observed dlopen/fault-in activity with static candidates",
    )
    parser.add_argument(
        "--ignore-generated-exports", type=pathlib.Path,
        help=("shimgen generated-exports.json from the previous guest build; transient "
              "exports are excluded from pre-generation Mosaic coverage"),
    )
    parser.add_argument(
        "--provider-export-manifest", type=pathlib.Path,
        help=("Verified exports supplied by concrete packaged provider artifacts; "
              "prevents shim generation from shadowing real facade backends"),
    )
    parser.add_argument("--summary", action="store_true", help="Print a compact report")
    parser.add_argument("--prepared", action="store_true",
                        help="Check that a prepared closure has no remaining process-executable anchors")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return failure when a required symbol is not covered",
    )
    parser.add_argument("--cache-dir", type=pathlib.Path,
                        help="Reuse content-addressed Mach-O analysis across audit runs")
    args = parser.parse_args()
    cache_token = ANALYSIS_CACHE.set(AnalysisCache(args.cache_dir))

    try:
        sdk_root = args.sdk_root or pathlib.Path(
            run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]).strip()
        )
        macos_sdk_root = args.macos_sdk_root or pathlib.Path(
            run(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip()
        )
        report = audit(
            args.guest, args.shim_root, sdk_root, macos_sdk_root, args.registry,
            args.dependency_map, args.runtime_log, args.ignore_generated_exports, args.prepared,
            args.provider_export_manifest)
    except (OSError, RuntimeError, ValueError, plistlib.InvalidFileException) as error:
        print(f"audit_guest_compatibility: {error}", file=sys.stderr)
        return 2
    finally:
        ANALYSIS_CACHE.reset(cache_token)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.summary or not args.output:
        print_summary(report)
    if not report["scanComplete"]:
        return 2
    return 1 if (report.get("loadPathsReady") is False or
                 (args.strict and report["requiredMissing"])) else 0


if __name__ == "__main__":
    raise SystemExit(main())
