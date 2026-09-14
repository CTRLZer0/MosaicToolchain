"""Reusable content-addressed storage for Objective-C ABI knowledge."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import Iterator

import objc_abi_catalog as catalog

SCHEMA_VERSION = 1
NAMESPACE = "objc-abi-v1"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_DEPENDENCIES = 100_000
MAX_CLASSES = 8_192
LOCK_TIMEOUT_SECONDS = 15.0
STALE_LOCK_SECONDS = 300.0


@dataclass(frozen=True)
class ABIEnvironment:
    key: str
    target: str
    clang_version: str
    dependencies: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class CachedClassABI:
    class_name: str
    records: tuple[catalog.ABIRecord, ...]
    unresolved: bool
    unresolved_methods: tuple[str, ...]
    object_digest: str | None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _logical_dependency(path: Path, sdk: Path) -> str:
    try:
        return "sdk/" + path.resolve().relative_to(sdk.resolve()).as_posix()
    except ValueError:
        pass
    value = path.as_posix()
    marker = "/usr/lib/clang/"
    if marker in value:
        return "clang/" + value.split(marker, 1)[1]
    marker = "/Toolchains/"
    if marker in value:
        suffix = value.split(marker, 1)[1].split("/", 1)
        return "toolchain/" + (suffix[1] if len(suffix) == 2 else suffix[0])
    # External headers are uncommon. Include a path hash to avoid collisions;
    # cache portability is still preserved for normal SDK/toolchain headers.
    path_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"external/{path_hash}/{path.name}"


def _parse_make_dependencies(text: str) -> list[Path]:
    flattened = text.replace("\\\n", " ")
    if ":" not in flattened:
        raise ValueError("Clang dependency output has no target separator")
    body = flattened.split(":", 1)[1]
    tokens: list[str] = []
    current: list[str] = []
    escaped = False
    for char in body:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char.isspace():
            if current:
                tokens.append("".join(current))
                current.clear()
        else:
            current.append(char)
    if escaped:
        raise ValueError("Clang dependency output ends with an escape")
    if current:
        tokens.append("".join(current))
    paths = [Path(token) for token in tokens]
    if len(paths) > MAX_DEPENDENCIES:
        raise ValueError("Objective-C ABI dependency graph exceeds safety limit")
    return paths


def _clang_version() -> str:
    process = subprocess.run(
        ["xcrun", "clang", "--version"], text=True,
        capture_output=True, timeout=30,
    )
    if process.returncode != 0:
        raise RuntimeError(f"unable to query Clang version: {process.stderr.strip()}")
    return process.stdout.strip()


def _transitive_headers(sdk: Path, headers: list[Path], target: str) -> list[Path]:
    source = "".join(f'#import "{header}"\n' for header in sorted(dict.fromkeys(headers)))
    process = subprocess.run(
        ["xcrun", "clang", "-target", target, "-isysroot", str(sdk),
         "-fblocks", "-x", "objective-c", "-M", "-"],
        input=source, text=True, capture_output=True, timeout=120,
    )
    if process.returncode != 0:
        raise RuntimeError(f"Clang dependency scan failed: {process.stderr.strip()}")
    return _parse_make_dependencies(process.stdout)


def environment_from_components(
    target: str, clang_version: str,
    dependencies: list[tuple[str, str]],
) -> ABIEnvironment:
    normalized = tuple(sorted(dict(dependencies).items()))
    payload = {
        "schemaVersion": SCHEMA_VERSION,
        "target": target,
        "clangVersion": clang_version,
        "dependencies": [[name, digest] for name, digest in normalized],
    }
    key = _sha256_bytes(_canonical_json(payload))
    return ABIEnvironment(key, target, clang_version, normalized)


def fingerprint_environment(sdk: Path, headers: list[Path], target: str) -> ABIEnvironment:
    dependencies: list[tuple[str, str]] = []
    seen: set[str] = set()
    for path in _transitive_headers(sdk, headers, target):
        resolved = path.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(resolved)
        logical = _logical_dependency(resolved, sdk)
        if logical in seen:
            continue
        seen.add(logical)
        dependencies.append((logical, _sha256_file(resolved)))
    return environment_from_components(target, _clang_version(), dependencies)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".mosaic-abi-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


@contextmanager
def _directory_lock(path: Path) -> Iterator[None]:
    deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
    path.parent.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            path.mkdir()
            break
        except FileExistsError:
            try:
                age = time.time() - path.stat().st_mtime
            except FileNotFoundError:
                continue
            if age > STALE_LOCK_SECONDS:
                shutil.rmtree(path, ignore_errors=True)
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out waiting for ABI cache lock: {path}")
            time.sleep(0.025)
    try:
        yield
    finally:
        shutil.rmtree(path, ignore_errors=True)


class ObjCABIKnowledgeStore:
    def __init__(self, root: Path, environment: ABIEnvironment) -> None:
        self.root = root.expanduser()
        self.environment = environment
        self.namespace = self.root / NAMESPACE
        self.environment_dir = self.namespace / "environments" / environment.key
        self.objects_dir = self.namespace / "objects"
        self.manifest_path = self.environment_dir / "manifest.json"
        self.lock_path = self.environment_dir / ".lock"

    def _empty_manifest(self) -> dict[str, object]:
        return {
            "schemaVersion": SCHEMA_VERSION,
            "environment": {
                "key": self.environment.key,
                "target": self.environment.target,
                "clangVersion": self.environment.clang_version,
                "dependencies": [list(item) for item in self.environment.dependencies],
            },
            "classes": {},
        }

    def _load_manifest(self) -> dict[str, object]:
        if not self.manifest_path.exists():
            return self._empty_manifest()
        if self.manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise ValueError("Objective-C ABI cache manifest exceeds safety limit")
        payload = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or payload.get("schemaVersion") != SCHEMA_VERSION:
            raise ValueError("Objective-C ABI cache manifest has an unsupported schema")
        environment = payload.get("environment")
        if not isinstance(environment, dict) or environment.get("key") != self.environment.key:
            raise ValueError("Objective-C ABI cache manifest belongs to another environment")
        classes = payload.get("classes")
        if not isinstance(classes, dict) or len(classes) > MAX_CLASSES:
            raise ValueError("Objective-C ABI cache class index is invalid")
        return payload

    def _write_manifest(self, payload: dict[str, object]) -> None:
        data = _canonical_json(payload) + b"\n"
        if len(data) > MAX_MANIFEST_BYTES:
            raise ValueError("Objective-C ABI cache manifest exceeds safety limit")
        _atomic_write(self.manifest_path, data)

    def _object_path(self, digest: str) -> Path:
        return self.objects_dir / f"{digest}.mosaicabi"

    def _read_object(self, digest: str, class_name: str) -> tuple[catalog.ABIRecord, ...] | None:
        if not _is_sha256(digest):
            return None
        path = self._object_path(digest)
        if not path.is_file() or path.stat().st_size > catalog.MAX_BYTES:
            return None
        data = path.read_bytes()
        if _sha256_bytes(data) != digest:
            return None
        records = tuple(catalog.decode(data.decode("utf-8")))
        if any(record.class_name != class_name for record in records):
            return None
        return records

    def _lookup_entry(self, classes: dict[str, object],
                      class_name: str) -> CachedClassABI | None:
        raw = classes.get(class_name)
        if not isinstance(raw, dict):
            return None
        unresolved = bool(raw.get("unresolved", False))
        methods = raw.get("unresolvedMethods", [])
        if not isinstance(methods, list) or any(not isinstance(item, str) for item in methods):
            return None
        digest_value = raw.get("object")
        if digest_value is None:
            if unresolved:
                return CachedClassABI(class_name, (), True, tuple(methods), None)
            return None
        if not isinstance(digest_value, str):
            return None
        records = self._read_object(digest_value, class_name)
        if records is None:
            return None
        return CachedClassABI(
            class_name, records, unresolved, tuple(methods), digest_value)

    def lookup(self, class_name: str) -> CachedClassABI | None:
        payload = self._load_manifest()
        classes = payload["classes"]
        assert isinstance(classes, dict)
        return self._lookup_entry(classes, class_name)

    def lookup_many(self, class_names: list[str]) -> dict[str, CachedClassABI]:
        payload = self._load_manifest()
        classes = payload["classes"]
        assert isinstance(classes, dict)
        result: dict[str, CachedClassABI] = {}
        for class_name in class_names:
            value = self._lookup_entry(classes, class_name)
            if value is not None:
                result[class_name] = value
        return result

    def put_many(
        self,
        entries: dict[str, tuple[list[catalog.ABIRecord], bool, list[str]]],
    ) -> None:
        if not entries:
            return
        if len(entries) > MAX_CLASSES:
            raise ValueError("Objective-C ABI cache update exceeds class safety limit")

        prepared: dict[str, dict[str, object]] = {}
        for class_name, (records, unresolved, unresolved_methods) in entries.items():
            if any(record.class_name != class_name for record in records):
                raise ValueError("Objective-C ABI cache class shard contains another class")
            object_digest: str | None = None
            if records:
                data = catalog.encode(records).encode("utf-8")
                object_digest = _sha256_bytes(data)
                object_path = self._object_path(object_digest)
                if not object_path.is_file() or _sha256_file(object_path) != object_digest:
                    _atomic_write(object_path, data)
            prepared[class_name] = {
                "object": object_digest,
                "unresolved": bool(unresolved),
                "unresolvedMethods": sorted(set(unresolved_methods)),
            }

        with _directory_lock(self.lock_path):
            payload = self._load_manifest()
            classes = payload["classes"]
            assert isinstance(classes, dict)
            classes.update(prepared)
            if len(classes) > MAX_CLASSES:
                raise ValueError("Objective-C ABI cache class index exceeds safety limit")
            self._write_manifest(payload)
