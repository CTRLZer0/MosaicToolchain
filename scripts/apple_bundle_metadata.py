"""Read bounded Apple bundle build provenance without changing engine semantics."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import plistlib

MAX_INFO_PLIST_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class AppleBuildProvenance:
    xcode_version: str | None = None
    xcode_build: str | None = None
    sdk_name: str | None = None
    sdk_build: str | None = None
    compiler: str | None = None
    platform_version: str | None = None
    platform_build: str | None = None
    build_machine_os: str | None = None
    minimum_os: str | None = None

    def as_dict(self) -> dict[str, str | None]:
        return asdict(self)


def decode_dtxcode(value: str) -> str | None:
    if not value.isdigit() or len(value) < 3:
        return None
    encoded = int(value)
    major = encoded // 100
    minor = (encoded // 10) % 10
    patch = encoded % 10
    return f"{major}.{minor}.{patch}"


def _string(payload: dict[object, object], key: str) -> str | None:
    value = payload.get(key)
    return value if isinstance(value, str) and value else None


def _info_plist(bundle: Path) -> Path:
    candidates = (bundle / "Info.plist", bundle / "Contents/Info.plist")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"Apple bundle has no Info.plist: {bundle}")


def read_provenance(bundle: Path) -> AppleBuildProvenance:
    path = _info_plist(bundle.resolve())
    size = path.stat().st_size
    if size > MAX_INFO_PLIST_BYTES:
        raise ValueError("Apple Info.plist exceeds safety limit")
    payload = plistlib.loads(path.read_bytes())
    if not isinstance(payload, dict):
        raise ValueError("Apple Info.plist root is not a dictionary")
    raw_xcode = _string(payload, "DTXcode")
    return AppleBuildProvenance(
        xcode_version=decode_dtxcode(raw_xcode) if raw_xcode else None,
        xcode_build=_string(payload, "DTXcodeBuild"),
        sdk_name=_string(payload, "DTSDKName"),
        sdk_build=_string(payload, "DTSDKBuild"),
        compiler=_string(payload, "DTCompiler"),
        platform_version=_string(payload, "DTPlatformVersion"),
        platform_build=_string(payload, "DTPlatformBuild"),
        build_machine_os=_string(payload, "BuildMachineOSBuild"),
        minimum_os=_string(payload, "MinimumOSVersion"),
    )
