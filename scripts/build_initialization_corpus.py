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
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--models", type=Path)
    parser.add_argument("--mosaic-run", type=Path, required=True)
    parser.add_argument("--mosaic-compat", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--limit", type=int, default=0, help="probe at most N apps (0 = all)")
    parser.add_argument("--force", action="store_true", help="re-probe fingerprints already in the manifest")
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
    previous = {str(item.get("fingerprint")) for item in manifest.get("results", []) if isinstance(item, dict)}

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
                "timeout": 0, "duplicate": 0, "resume": 0, "noEvidence": 0}
    for index, app in enumerate(apps, 1):
        meta = bundle_metadata(app)
        fingerprint = app_fingerprint(app, meta)
        if fingerprint in run_seen:
            counters["duplicate"] += 1
            print(f"[{index}/{len(apps)}] duplicate {meta['bundleId']} {app}", flush=True)
            continue
        run_seen.add(fingerprint)
        if fingerprint in previous and not args.force:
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
        learned = False
        learn_output = ""
        if trace_events >= 2:
            learned, learn_output = learn_trace(args.mosaic_compat, trace_path, models, meta, successful)
        if learned:
            counters["learned"] += 1
            counters["ready" if successful else "unknown"] += 1
        else:
            counters["noEvidence"] += 1

        record = {
            "application": str(app), "bundleId": meta["bundleId"], "version": meta["version"],
            "fingerprint": fingerprint, "probeState": state, "returnCode": returncode,
            "durationSeconds": round(elapsed, 6), "traceEvents": trace_events,
            "initializationReady": successful, "learned": learned,
            "traceLog": str(trace_path), "stdoutLog": str(stdout_path),
            "learnOutput": learn_output,
        }
        manifest.setdefault("results", []).append(record)
        manifest["updatedAt"] = datetime.now(timezone.utc).isoformat()
        manifest["models"] = str(models)
        manifest["roots"] = [str(root) for root in roots]
        manifest["lastCounters"] = counters.copy()
        atomic_json(manifest_path, manifest)
        outcome = "ready" if successful else state
        print(f"[{index}/{len(apps)}] {outcome} learned={int(learned)} events={trace_events} "
              f"{elapsed:.2f}s {meta['bundleId']} :: {app}", flush=True)

    print("summary " + " ".join(f"{key}={value}" for key, value in counters.items()), flush=True)
    print(f"models={models}", flush=True)
    print(f"manifest={manifest_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
