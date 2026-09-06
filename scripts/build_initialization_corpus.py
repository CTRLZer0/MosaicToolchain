#!/usr/bin/env python3
"""Build Mosaic's initialization-model corpus from installed apps in place.

The script never copies application bundles. Each bundle is probed in its own
mosaic-run process, stopped before LC_MAIN, then its compatibility trace is
merged incrementally into the InitializationModel database.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict
from typing import Any

DEFAULT_OUTPUT = Path.home() / "Library/Application Support/Mosaic/InitializationCorpus"


def discover_apps(roots: list[Path]) -> list[Path]:
    found: dict[str, Path] = {}
    for root in roots:
        if not root.is_dir():
            continue
        stack = [root]
        while stack:
            directory = stack.pop()
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                try:
                    if not entry.is_dir(follow_symlinks=True):
                        continue
                except OSError:
                    continue
                path = Path(entry.path)
                if path.name.endswith(".app"):
                    try:
                        resolved = path.resolve(strict=True)
                    except OSError:
                        continue
                    found.setdefault(str(resolved), resolved)
                    continue  # Never descend into an application bundle.
                stack.append(path)
    return sorted(found.values(), key=lambda value: str(value).lower())


def bundle_metadata(app: Path) -> dict[str, str]:
    info = app / "Contents/Info.plist"
    values: dict[str, Any] = {}
    try:
        with info.open("rb") as stream:
            loaded = plistlib.load(stream)
            if isinstance(loaded, dict):
                values = loaded
    except (OSError, plistlib.InvalidFileException, ValueError):
        pass
    executable = str(values.get("CFBundleExecutable") or "")
    identifier = str(values.get("CFBundleIdentifier") or "")
    version = str(values.get("CFBundleShortVersionString") or values.get("CFBundleVersion") or "")
    if not identifier:
        identifier = "path." + hashlib.sha256(str(app).encode()).hexdigest()[:20]
    return {"bundleId": identifier, "version": version or "unknown", "executable": executable}


def app_fingerprint(app: Path, meta: dict[str, str]) -> str:
    executable = app / "Contents/MacOS" / meta["executable"] if meta["executable"] else None
    payload = [meta["bundleId"], meta["version"]]
    if executable is not None:
        try:
            stat = executable.stat()
            payload.extend([str(stat.st_size), str(stat.st_mtime_ns)])
        except OSError:
            payload.append(str(executable))
    else:
        payload.append(str(app))
    return hashlib.sha256("\0".join(payload).encode()).hexdigest()


def safe_stem(meta: dict[str, str], app: Path) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", meta["bundleId"]).strip("._-") or "app"
    digest = hashlib.sha256(str(app).encode()).hexdigest()[:10]
    return f"{base}-{digest}"


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
        if isinstance(value, dict) and value.get("schemaVersion") == 1:
            return value
    except (OSError, json.JSONDecodeError):
        pass
    return {"schemaVersion": 1, "results": []}


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def default_shim_root() -> Path | None:
    repo = Path(__file__).resolve().parents[1]
    for relative in ("ios/MosaicAOT/.build/sym/Debug-iphoneos",
                     "ios/MosaicAOT/.build/sym/Release-iphoneos"):
        candidate = repo / relative
        if candidate.is_dir():
            return candidate
    return None


def packaged_exports(shim_root: Path | None) -> set[str]:
    if shim_root is None or not shim_root.is_dir():
        return set()
    exports: set[str] = set()
    for framework in sorted(shim_root.glob("*.framework")):
        binary = framework / framework.stem
        if not binary.is_file():
            continue
        try:
            completed = subprocess.run(["xcrun", "nm", "-gU", str(binary)],
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       text=True, errors="replace", timeout=20, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if completed.returncode != 0:
            continue
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields:
                exports.add(fields[-1])
    return exports


def exported_symbol_name(symbol: str) -> str:
    # Mach-O import spelling retains the leading C underscore for Swift symbols,
    # while `nm` prints the actual `$s...` symbol name.
    return symbol[1:] if symbol.startswith("_$s") else symbol


def annotate_blocker_scope(blocker: dict[str, Any], exports: set[str], bundle_id: str = "") -> dict[str, Any]:
    blocker = dict(blocker)
    key = str(blocker.get("key") or "")
    blocker["scope"] = "product-candidate"
    blocker["productBlocker"] = True
    if key in {"missing-info-plist", "external-bundle-executable", "missing-cfbundle-executable",
               "script-bundle-executable"}:
        blocker["scope"] = "corpus-noncanonical-bundle"
        blocker["productBlocker"] = False
        blocker["action"] = "probe:bundle-discovery"
    elif key == "materialized-image-safety-limit" and bundle_id.startswith("com.codeweavers.CrossOverHelper."):
        blocker["scope"] = "corpus-non-native-wrapper"
        blocker["productBlocker"] = False
        blocker["action"] = "probe:non-native-wrapper"
    elif key == "arm64e-auth-signer":
        # This is known to be a limitation of the arm64 macOS corpus process:
        # ptrauth intrinsics are unavailable there. It is not evidence that the
        # iOS runtime/package lacks the corresponding capability.
        blocker["scope"] = "probe-host"
        blocker["productBlocker"] = False
        blocker["action"] = "probe:arm64e-fidelity"
    elif key.startswith("missing-symbol:"):
        symbol = key.split(":", 1)[1]
        if exported_symbol_name(symbol) in exports:
            blocker["scope"] = "probe-host-covered-by-package"
            blocker["productBlocker"] = False
            blocker["action"] = "probe:host-fidelity"
    return blocker


def bundle_executable_is_script(app: Path | None) -> bool:
    if app is None:
        return False
    meta = bundle_metadata(app)
    executable = str(meta.get("executable") or "")
    if not executable:
        return False
    path = app / "Contents/MacOS" / executable
    try:
        with path.open("rb") as stream:
            return stream.read(2) == b"#!"
    except OSError:
        return False


def classify_blocker(stderr: str, app: Path | None = None) -> dict[str, Any]:
    """Normalize one probe stop into a stable, generic work-queue key."""
    message = ""
    for line in reversed(stderr.splitlines()):
        pos = line.find("mosaic-run:")
        if pos >= 0:
            message = line[pos + len("mosaic-run:"):].strip()
            break
    if not message:
        return {"key": "", "action": "", "message": "", "generic": False}

    rules: list[tuple[str, str, str]] = [
        ("authenticated ARM64e fixup requires a location-aware pointer signer",
         "arm64e-auth-signer", "runtime:pointer-auth-signer"),
        ("legacy dyld fixup address overflows",
         "legacy-dyld-overflow", "loader:legacy-dyld-fixups"),
        ("legacy rebase opcode stream is unterminated",
         "legacy-rebase-unterminated", "loader:legacy-dyld-fixups"),
        ("legacy bind opcode stream is unterminated",
         "legacy-bind-unterminated", "loader:legacy-dyld-fixups"),
        ("Mach-O image has no embedded code signature",
         "missing-code-signature", "loader:signature-policy"),
        ("bundle executable resolves outside the application bundle",
         "external-bundle-executable", "process:bundle-inspection"),
        ("application preparation did not reach executable state",
         "preparation-incomplete", "runtime:preparation"),
        ("CodeDirectory page hash mismatch",
         "code-signature-page-mismatch", "loader:signature-verification"),
    ]
    for needle, key, action in rules:
        if needle in message:
            return {"key": key, "action": action, "message": message, "generic": True}

    missing = re.search(r"unable to resolve required symbol:\s*(\S+)", message)
    if missing:
        symbol = missing.group(1)
        return {"key": f"missing-symbol:{symbol}", "action": f"compat-provider:{symbol}",
                "message": message, "generic": True}
    if "bundle has no Info.plist:" in message:
        return {"key": "missing-info-plist", "action": "process:bundle-inspection",
                "message": message, "generic": True}
    if "Info.plist is missing CFBundleExecutable" in message:
        return {"key": "missing-cfbundle-executable", "action": "process:bundle-inspection",
                "message": message, "generic": True}
    if "materialized image exceeds the" in message and "safety limit" in message:
        return {"key": "materialized-image-safety-limit", "action": "loader:image-layout",
                "message": re.sub(r"\b\d+\s+GiB\b", "N GiB", message), "generic": True}
    if "only little-endian 64-bit Mach-O images are supported" in message and \
            bundle_executable_is_script(app):
        return {"key": "script-bundle-executable", "action": "process:bundle-inspection",
                "message": message, "generic": True}

    normalized = message
    if app is not None:
        normalized = normalized.replace(str(app), "<APP>")
    normalized = re.sub(r"\b(?:slot|offset|address)\s+\d+\b", lambda m: m.group(0).split()[0] + " N", normalized)
    digest = hashlib.sha256(normalized.encode()).hexdigest()[:12]
    return {"key": f"other:{digest}", "action": "investigate:generic-runtime",
            "message": normalized, "generic": False}


def latest_records(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    latest: dict[str, dict[str, Any]] = {}
    for item in manifest.get("results", []):
        if isinstance(item, dict) and item.get("fingerprint"):
            latest[str(item["fingerprint"])] = item
    return latest


def enrich_blockers(manifest: dict[str, Any], exports: set[str]) -> bool:
    changed = False
    for item in manifest.get("results", []):
        if not isinstance(item, dict) or item.get("initializationReady"):
            continue
        trace = Path(str(item.get("traceLog") or ""))
        try:
            stderr = trace.read_text(errors="replace")
        except OSError:
            stderr = ""
        blocker = annotate_blocker_scope(
            classify_blocker(stderr, Path(str(item.get("application") or ""))), exports,
            str(item.get("bundleId") or ""))
        updates = {
            "blockerKey": blocker["key"], "blockerAction": blocker["action"],
            "blockerMessage": blocker["message"], "genericBlocker": blocker["generic"],
            "blockerScope": blocker["scope"], "productBlocker": blocker["productBlocker"],
        }
        if any(item.get(key) != value for key, value in updates.items()):
            item.update(updates)
            changed = True
    return changed


def work_queue(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for record in latest_records(manifest).values():
        key = str(record.get("blockerKey") or "")
        if not key or record.get("initializationReady"):
            continue
        group = groups.setdefault(key, {
            "blockerKey": key,
            "action": str(record.get("blockerAction") or ""),
            "message": str(record.get("blockerMessage") or ""),
            "generic": bool(record.get("genericBlocker")),
            "scope": str(record.get("blockerScope") or "product-candidate"),
            "productBlocker": bool(record.get("productBlocker", True)),
            "fingerprints": set(), "bundleIds": set(), "applications": [],
            "traceEventsTotal": 0, "traceEventsMax": 0,
        })
        group["fingerprints"].add(str(record.get("fingerprint") or ""))
        group["bundleIds"].add(str(record.get("bundleId") or ""))
        if len(group["applications"]) < 25:
            group["applications"].append(str(record.get("application") or ""))
        events = int(record.get("traceEvents") or 0)
        group["traceEventsTotal"] += events
        group["traceEventsMax"] = max(group["traceEventsMax"], events)

    result = []
    for group in groups.values():
        impact = len(group.pop("fingerprints"))
        bundle_ids = sorted(value for value in group.pop("bundleIds") if value)
        group["impact"] = impact
        group["uniqueBundleIds"] = len(bundle_ids)
        group["bundleIds"] = bundle_ids[:50]
        group["meanTraceEvents"] = round(group.pop("traceEventsTotal") / max(1, impact), 2)
        # Generic blockers with broad impact should dominate the engineering queue.
        group["priorityScore"] = impact * (1.0 if group["generic"] else 0.5)
        result.append(group)
    result.sort(key=lambda item: (-float(item["priorityScore"]), -int(item["impact"]), item["blockerKey"]))
    return result


def action_queue(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for item in items:
        action = str(item.get("action") or "investigate:generic-runtime")
        group = grouped.setdefault(action, {"action": action, "blockers": [], "applications": set(),
                                            "bundleIds": set(), "impact": 0})
        group["blockers"].append(item["blockerKey"])
        group["applications"].update(item.get("applications", []))
        group["bundleIds"].update(item.get("bundleIds", []))
        group["impact"] += int(item.get("impact") or 0)
    result = []
    for group in grouped.values():
        applications = sorted(group.pop("applications"))
        bundle_ids = sorted(group.pop("bundleIds"))
        group["applications"] = applications[:50]
        group["bundleIds"] = bundle_ids[:100]
        group["blockers"] = sorted(set(group["blockers"]))
        result.append(group)
    result.sort(key=lambda item: (-int(item["impact"]), item["action"]))
    return result


def write_work_queue(output: Path, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    all_items = work_queue(manifest)
    product = [item for item in all_items if item.get("productBlocker")]
    probe = [item for item in all_items if not item.get("productBlocker")]
    atomic_json(output / "work-queue.json", {"schemaVersion": 2, "items": product})
    actions = action_queue(product)
    atomic_json(output / "action-queue.json", {"schemaVersion": 1, "items": actions})
    atomic_json(output / "probe-limitations.json", {"schemaVersion": 1, "items": probe})
    lines = ["# Mosaic initialization implementation work queue", "",
             "Only likely product/runtime blockers are ranked here. Host-probe limitations and symbols already exported by the iOS package are excluded.", "",
             "| Rank | Impact | Blocker | Engineering action | Mean trace depth |", "| ---: | ---: | --- | --- | ---: |"]
    for index, item in enumerate(product, 1):
        lines.append(f"| {index} | {item['impact']} | `{item['blockerKey']}` | `{item['action']}` | {item['meanTraceEvents']} |")
    lines += ["", "Use `--retry-blocker <key>` after a generic fix to re-probe only the affected apps.",
              "See `probe-limitations.json` for host-only corpus limitations that must not be mistaken for missing Mosaic implementations.", ""]
    (output / "WORK_QUEUE.md").write_text("\n".join(lines))
    action_lines = ["# Mosaic generic engineering action queue", "",
                    "Ranks reusable implementation work by the total current installed-app impact across related blocker signatures.", "",
                    "| Rank | Impact | Action | Blockers |", "| ---: | ---: | --- | --- |"]
    for index, item in enumerate(actions, 1):
        action_lines.append(f"| {index} | {item['impact']} | `{item['action']}` | {', '.join(f'`{x}`' for x in item['blockers'])} |")
    action_lines.append("")
    (output / "ACTION_QUEUE.md").write_text("\n".join(action_lines))
    return product


def run_probe(tool: Path, app: Path, timeout: float) -> tuple[str, int | None, str, str, float]:
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [str(tool), "--initialization-probe", str(app)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            cwd="/tmp",
        )
        return "completed", completed.returncode, completed.stdout, completed.stderr, time.monotonic() - started
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout.decode(errors="replace") if isinstance(error.stdout, bytes) else (error.stdout or "")
        stderr = error.stderr.decode(errors="replace") if isinstance(error.stderr, bytes) else (error.stderr or "")
        return "timeout", None, stdout, stderr, time.monotonic() - started
    except OSError as error:
        return "spawn-error", None, "", str(error) + "\n", time.monotonic() - started


def learn_trace(tool: Path, log: Path, models: Path, meta: dict[str, str], successful_probe: bool) -> tuple[bool, str]:
    command = [
        str(tool), "init-model", "learn", str(log), "--models", str(models),
        "--headless", "--app-id", meta["bundleId"],
    ]
    if not successful_probe:
        command += ["--outcome", "unknown"]
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace", check=False)
    return completed.returncode == 0, completed.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", action="append", type=Path, dest="roots",
                        help="application root to scan (repeatable)")
    parser.add_argument("--app", action="append", type=Path, dest="apps",
                        help="probe exactly this .app bundle (repeatable; bypass root discovery)")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--models", type=Path)
    parser.add_argument("--mosaic-run", type=Path, required=True)
    parser.add_argument("--mosaic-compat", type=Path, required=True)
    parser.add_argument("--shim-root", type=Path, help="built iOS facade directory used to filter host-probe-only missing symbols")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--limit", type=int, default=0, help="probe at most N apps (0 = all)")
    parser.add_argument("--force", action="store_true", help="re-probe fingerprints already in the manifest")
    parser.add_argument("--retry-blocker", help="re-probe only fingerprints currently stopped by this blocker key")
    parser.add_argument("--retry-action", help="re-probe only fingerprints currently assigned to this engineering action")
    parser.add_argument("--report-only", action="store_true", help="refresh blocker classification/work queue without probing")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    roots = args.roots or [
        Path("/Applications"), Path.home() / "Applications", Path("/System/Applications"),
        Path("/System/Library/CoreServices"),
    ]
    output = args.output_dir.expanduser()
    logs = output / "logs"
    output.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    models = (args.models or output / "initialization-models.db").expanduser()
    manifest_path = output / "manifest.json"
    manifest = load_manifest(manifest_path)
    shim_root = (args.shim_root.expanduser() if args.shim_root else default_shim_root())
    package_exports = packaged_exports(shim_root)
    blockers_changed = enrich_blockers(manifest, package_exports)
    previous_latest = latest_records(manifest)
    previous = set(previous_latest)
    if blockers_changed:
        atomic_json(manifest_path, manifest)
    queue = write_work_queue(output, manifest)
    if args.report_only:
        print(f"runs={len(previous_latest)} blockers={len(queue)}")
        for item in queue[:20]:
            print(f"{item['impact']}\t{item['blockerKey']}\t{item['action']}")
        print(f"work-queue={output / 'work-queue.json'}")
        return 0

    if args.apps:
        selected: dict[str, Path] = {}
        for candidate in args.apps:
            expanded = candidate.expanduser()
            try:
                resolved = expanded.resolve(strict=True)
            except OSError:
                parser.error(f"application bundle not found: {expanded}")
            if not resolved.is_dir() or not resolved.name.endswith(".app"):
                parser.error(f"--app must reference an application bundle: {resolved}")
            selected.setdefault(str(resolved), resolved)
        apps = sorted(selected.values(), key=lambda value: str(value).lower())
    else:
        apps = discover_apps([root.expanduser() for root in roots])
    if args.limit > 0:
        apps = apps[: args.limit]
    print(f"discovered={len(apps)} roots={','.join(str(root) for root in roots)}", flush=True)
    if args.dry_run:
        for app in apps:
            meta = bundle_metadata(app)
            print(f"{meta['bundleId']}\t{meta['version']}\t{app}")
        return 0

    run_seen: set[str] = set()
    counters = {"probed": 0, "learned": 0, "ready": 0, "unknown": 0,
                "timeout": 0, "duplicate": 0, "resume": 0, "noEvidence": 0,
                "unchanged": 0, "progressed": 0}
    for index, app in enumerate(apps, 1):
        meta = bundle_metadata(app)
        fingerprint = app_fingerprint(app, meta)
        if fingerprint in run_seen:
            counters["duplicate"] += 1
            print(f"[{index}/{len(apps)}] duplicate {meta['bundleId']} {app}", flush=True)
            continue
        run_seen.add(fingerprint)
        prior = previous_latest.get(fingerprint)
        if args.retry_blocker or args.retry_action:
            if prior is None:
                continue
            if args.retry_blocker and str(prior.get("blockerKey") or "") != args.retry_blocker:
                continue
            if args.retry_action and str(prior.get("blockerAction") or "") != args.retry_action:
                continue
        elif fingerprint in previous and not args.force:
            counters["resume"] += 1
            print(f"[{index}/{len(apps)}] resume-skip {meta['bundleId']} {app}", flush=True)
            continue

        stem = safe_stem(meta, app)
        stdout_path = logs / f"{stem}.stdout.log"
        trace_path = logs / f"{stem}.trace.log"
        state, returncode, stdout, stderr, elapsed = run_probe(args.mosaic_run, app, max(0.5, args.timeout))
        stdout_path.write_text(stdout)
        trace_path.write_text(stderr)
        counters["probed"] += 1
        if state == "timeout":
            counters["timeout"] += 1
        trace_events = sum(stderr.count(marker) for marker in
                           ("[MosaicInit]", "[MosaicDynamicLoad]", "[MosaicSemantic]", "[MosaicGeneratedFallback]"))
        successful = state == "completed" and returncode == 0 and "event=probe-complete" in stderr
        blocker = ({"key": "", "action": "", "message": "", "generic": False,
                    "scope": "none", "productBlocker": False} if successful else
                   annotate_blocker_scope(classify_blocker(stderr, app), package_exports,
                                           str(meta.get("bundleId") or "")))
        prior_events = int(prior.get("traceEvents") or 0) if prior else -1
        prior_key = str(prior.get("blockerKey") or "") if prior else ""
        progressed = bool(prior) and (successful and not bool(prior.get("initializationReady")) or
                                     trace_events > prior_events or blocker["key"] != prior_key)
        unchanged = bool(prior) and not progressed
        meaningful_model_update = prior is None or progressed
        learned = False
        learn_output = ""
        if trace_events >= 2 and meaningful_model_update:
            learned, learn_output = learn_trace(args.mosaic_compat, trace_path, models, meta, successful)
        if learned:
            counters["learned"] += 1
            counters["ready" if successful else "unknown"] += 1
        elif unchanged:
            counters["unchanged"] += 1
        else:
            counters["noEvidence"] += 1
        if progressed:
            counters["progressed"] += 1

        record = {
            "application": str(app), "bundleId": meta["bundleId"], "version": meta["version"],
            "fingerprint": fingerprint, "probeState": state, "returnCode": returncode,
            "durationSeconds": round(elapsed, 6), "traceEvents": trace_events,
            "initializationReady": successful, "learned": learned,
            "blockerKey": blocker["key"], "blockerAction": blocker["action"],
            "blockerMessage": blocker["message"], "genericBlocker": blocker["generic"],
            "blockerScope": blocker["scope"], "productBlocker": blocker["productBlocker"],
            "previousBlockerKey": prior_key, "progressed": progressed, "unchanged": unchanged,
            "traceLog": str(trace_path), "stdoutLog": str(stdout_path),
            "learnOutput": learn_output,
        }
        manifest.setdefault("results", []).append(record)
        manifest["updatedAt"] = datetime.now(timezone.utc).isoformat()
        manifest["models"] = str(models)
        manifest["roots"] = [str(root) for root in roots]
        manifest["lastCounters"] = counters.copy()
        atomic_json(manifest_path, manifest)
        write_work_queue(output, manifest)
        outcome = "ready" if successful else state
        print(f"[{index}/{len(apps)}] {outcome} learned={int(learned)} events={trace_events} "
              f"{elapsed:.2f}s {meta['bundleId']} :: {app}", flush=True)

    print("summary " + " ".join(f"{key}={value}" for key, value in counters.items()), flush=True)
    print(f"models={models}", flush=True)
    queue = write_work_queue(output, manifest)
    if queue:
        top = queue[0]
        print(f"top-blocker={top['blockerKey']} impact={top['impact']} action={top['action']}", flush=True)
    print(f"manifest={manifest_path}", flush=True)
    print(f"work-queue={output / 'work-queue.json'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
