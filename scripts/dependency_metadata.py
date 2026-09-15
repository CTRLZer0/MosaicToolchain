"""Safe on-demand metadata resolution for Dependency Engine reports."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Callable
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

MAX_INDEX_BYTES = 2 * 1024 * 1024
MAX_PACK_BYTES = 32 * 1024 * 1024
MAX_PACKS = 4096
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
SAFE_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")


@dataclass(frozen=True)
class BuildFingerprint:
    platform: str
    architecture: str
    sdk: str | None
    minimum_os: str | None
    tools: tuple[tuple[str, str], ...]
    sdk_build: str | None = None
    xcode_build: str | None = None
@dataclass(frozen=True)
class PackDescriptor:
    identifier: str
    kind: str
    platform: str
    architectures: tuple[str, ...]
    sdk: str | None
    tools: tuple[tuple[str, str], ...]
    url: str
    sha256: str
    size: int
    sdk_build: str | None = None
    xcode_build: str | None = None


@dataclass(frozen=True)
class ResolvedPack:
    descriptor: PackDescriptor
    path: Path
    cache_hit: bool


def fingerprint_from_image(image: dict[str, object]) -> BuildFingerprint:
    build = image.get("build")
    if not isinstance(build, dict):
        build = {}
    raw_tools = build.get("tools", [])
    tools: list[tuple[str, str]] = []
    if isinstance(raw_tools, list):
        for item in raw_tools:
            if isinstance(item, dict) and item.get("name") and item.get("version"):
                name = str(item["name"])
                if name == "unknown" and isinstance(item.get("id"), int):
                    name = f"tool-{item['id']}"
                tools.append((name, str(item["version"])))
    return BuildFingerprint(
        platform=str(image.get("platform", "unknown")),
        architecture=str(image.get("architecture", "unknown")),
        sdk=str(build["sdk"]) if build.get("sdk") is not None else None,
        minimum_os=(str(build["minimumOS"])
                    if build.get("minimumOS") is not None else None),
        tools=tuple(sorted(tools)),
    )


def enrich_fingerprint(fingerprint: BuildFingerprint,
                       provenance: dict[str, object]) -> BuildFingerprint:
    sdk_build = provenance.get("sdk_build")
    xcode_build = provenance.get("xcode_build")
    return replace(
        fingerprint,
        sdk_build=str(sdk_build) if sdk_build else None,
        xcode_build=str(xcode_build) if xcode_build else None,
    )


def _read_bounded(stream, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(64 * 1024, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("metadata resource exceeds safety limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_source(source: str, *, allow_network: bool, limit: int) -> tuple[bytes, str | None]:
    parsed = urlparse(source)
    if parsed.scheme in ("http", "https"):
        if parsed.scheme != "https":
            raise ValueError("metadata network sources must use HTTPS")
        if not allow_network:
            raise ValueError("metadata network access is disabled")
        request = Request(source, headers={"User-Agent": "MosaicToolchain/1"})
        with urlopen(request, timeout=20) as response:
            if urlparse(response.geturl()).scheme != "https":
                raise ValueError("metadata HTTPS request redirected to an unsafe scheme")
            length = response.headers.get("Content-Length")
            if length is not None and int(length) > limit:
                raise ValueError("metadata resource exceeds advertised safety limit")
            return _read_bounded(response, limit), source
    if parsed.scheme:
        raise ValueError("unsupported metadata source scheme")
    path = Path(source).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(path)
    if path.stat().st_size > limit:
        raise ValueError("metadata resource exceeds safety limit")
    return path.read_bytes(), path.as_uri()


def _parse_tools(value: object) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    if not isinstance(value, dict):
        raise ValueError("metadata pack tools must be an object")
    result: list[tuple[str, str]] = []
    for name, version in value.items():
        if not SAFE_ID_RE.fullmatch(str(name)) or not isinstance(version, str):
            raise ValueError("metadata pack tool constraint is invalid")
        result.append((str(name), version))
    return tuple(sorted(result))
def load_index(source: str, *, allow_network: bool = False) -> tuple[list[PackDescriptor], str | None]:
    raw, base = _read_source(source, allow_network=allow_network, limit=MAX_INDEX_BYTES)
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("schemaVersion") != 1:
        raise ValueError("metadata index has an unsupported schema")
    packs = payload.get("packs")
    if not isinstance(packs, list) or len(packs) > MAX_PACKS:
        raise ValueError("metadata index pack list is invalid")
    result: list[PackDescriptor] = []
    seen: set[str] = set()
    for item in packs:
        if not isinstance(item, dict):
            raise ValueError("metadata pack descriptor must be an object")
        identifier = str(item.get("id", ""))
        kind = str(item.get("kind", ""))
        platform = str(item.get("platform", ""))
        if not platform or len(platform) > 64:
            raise ValueError("metadata pack platform is invalid")
        if not SAFE_ID_RE.fullmatch(identifier) or not SAFE_ID_RE.fullmatch(kind):
            raise ValueError("metadata pack id/kind is invalid")
        if identifier in seen:
            raise ValueError(f"duplicate metadata pack id: {identifier}")
        seen.add(identifier)
        architectures = item.get("architectures", [])
        if not isinstance(architectures, list) or not architectures:
            raise ValueError("metadata pack architectures must be non-empty")
        architecture_values = tuple(str(value) for value in architectures)
        if any(not SAFE_ID_RE.fullmatch(value) for value in architecture_values):
            raise ValueError("metadata pack architecture is invalid")
        sdk = item.get("sdk")
        if sdk is not None and not isinstance(sdk, str):
            raise ValueError("metadata pack sdk must be a string")
        url = str(item.get("url", ""))
        digest = str(item.get("sha256", "")).lower()
        size = item.get("size")
        if not url or not SHA256_RE.fullmatch(digest):
            raise ValueError("metadata pack URL or SHA-256 is invalid")
        if not isinstance(size, int) or size < 0 or size > MAX_PACK_BYTES:
            raise ValueError("metadata pack size exceeds safety limit")
        sdk_build = item.get("sdkBuild")
        xcode_build = item.get("xcodeBuild")
        if sdk_build is not None and not isinstance(sdk_build, str):
            raise ValueError("metadata pack sdkBuild must be a string")
        if xcode_build is not None and not isinstance(xcode_build, str):
            raise ValueError("metadata pack xcodeBuild must be a string")
        result.append(PackDescriptor(
            identifier=identifier,
            kind=kind,
            platform=platform,
            architectures=architecture_values,
            sdk=sdk,
            tools=_parse_tools(item.get("tools")),
            url=url,
            sha256=digest,
            size=size,
            sdk_build=sdk_build,
            xcode_build=xcode_build,
        ))
    return result, base


def select_packs(index: list[PackDescriptor], fingerprint: BuildFingerprint) -> list[PackDescriptor]:
    tools = dict(fingerprint.tools)
    matches: list[PackDescriptor] = []
    for pack in index:
        if pack.platform != fingerprint.platform:
            continue
        if fingerprint.architecture not in pack.architectures and "any" not in pack.architectures:
            continue
        if pack.sdk is not None and pack.sdk != fingerprint.sdk:
            continue
        if pack.sdk_build is not None and pack.sdk_build != fingerprint.sdk_build:
            continue
        if pack.xcode_build is not None and pack.xcode_build != fingerprint.xcode_build:
            continue
        if any(tools.get(name) != version for name, version in pack.tools):
            continue
        matches.append(pack)
    return sorted(matches, key=lambda value: (value.kind, value.identifier))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_pack_source(pack: PackDescriptor, index_base: str | None) -> str:
    parsed = urlparse(pack.url)
    if parsed.scheme:
        return pack.url
    if index_base is None:
        return pack.url
    base = urlparse(index_base)
    if base.scheme == "file":
        index_path = Path(base.path)
        return str((index_path.parent / pack.url).resolve())
    return urljoin(index_base, pack.url)


def fetch_pack(pack: PackDescriptor, *, index_base: str | None,
               cache: Path, allow_network: bool = False) -> ResolvedPack:
    cache.mkdir(parents=True, exist_ok=True)
    destination = cache / pack.sha256
    if destination.is_symlink():
        destination.unlink()
    if destination.is_file():
        data = destination.read_bytes()
        if len(data) == pack.size and _sha256(data) == pack.sha256:
            return ResolvedPack(pack, destination, True)
        destination.unlink()

    source = _resolve_pack_source(pack, index_base)
    data, _ = _read_source(source, allow_network=allow_network, limit=MAX_PACK_BYTES)
    if len(data) != pack.size:
        raise ValueError(f"metadata pack size mismatch: {pack.identifier}")
    if _sha256(data) != pack.sha256:
        raise ValueError(f"metadata pack SHA-256 mismatch: {pack.identifier}")

    fd, temporary_name = tempfile.mkstemp(prefix=".mosaic-metadata-", dir=cache)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, destination)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    return ResolvedPack(pack, destination, False)


def resolve_packs(report: dict[str, object], index_source: str, cache: Path,
                  *, allow_network: bool = False) -> tuple[BuildFingerprint, list[ResolvedPack]]:
    images = report.get("images")
    if not isinstance(images, list) or not images or not isinstance(images[0], dict):
        raise ValueError("Dependency Engine report contains no root image")
    fingerprint = fingerprint_from_image(images[0])
    index, base = load_index(index_source, allow_network=allow_network)
    selected = select_packs(index, fingerprint)
    resolved = [fetch_pack(pack, index_base=base, cache=cache,
                           allow_network=allow_network)
                for pack in selected]
    return fingerprint, resolved
