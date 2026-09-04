#!/usr/bin/env python3
"""Audit an app corpus and rank shared provider work before device launches.

Reads a JSON manifest with an `apps` array. Each app has `id`, `guest`, and
optionally `dependencyMap`, `runtimeLog`, `bundleId`, `version`, `build`.
Paths are relative to the manifest. Outputs are new, isolated review artifacts;
this command never modifies guests, packages, installs, or launches apps.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import plistlib
import re
import subprocess
import sys

import audit_guest_compatibility as audit

ROOT = pathlib.Path(__file__).resolve().parents[1]


def write_json(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def fingerprint(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def runtime_evidence(path: pathlib.Path | None, guest_images: set[str] | None = None) -> dict:
    if path is None:
        return {"phase": "unobserved", "uiVerified": False}
    text = path.read_text(errors="replace")
    run_ids = sorted(set(re.findall(r"\brun-id=([a-fA-F0-9-]+)", text)))
    if len(run_ids) > 1:
        raise ValueError(f"use one run-scoped log, not merged log history: {path}")
    lines = text.splitlines()
    evidence = [
        {"line": number, "text": line}
        for number, line in enumerate(lines, 1)
        if re.search(r"\[MosaicFaultIn\] failed|dlopen failed|Symbol not found:|"
                     r"Library not loaded:|Terminating app due|guest fatal signal|"
                     r"guest fault signal|preparation failed|planner.*failed|"
                     r"host.*(?:freeze|crash)|UI/render/input failure", line, re.I)
    ]
    # `runner-running` is emitted before entry invocation. A guest main frame
    # provides stronger evidence; neither milestone proves working UI.
    guest_main = any(
        (frame := re.match(r"\s*\d+\s+(.+?)\s+0x[0-9a-fA-F]+\s+main \+ \d+", line))
        and frame[1] in (guest_images or set()) for line in lines
    )
    crash = bool(re.search(r"guest fatal signal|guest fault signal|Terminating app due", text))
    if guest_main and crash:
        phase = "guest-runtime-crash"
    elif re.search(r"Symbol not found:|Library not loaded:", text):
        phase = "guest-dyld-failure"
    elif re.search(r"preparation failed|planner.*failed", text, re.I):
        phase = "launch-preparation-failure"
    elif re.search(r"host.*(?:freeze|crash)", text, re.I):
        phase = "host-failure"
    elif re.search(r"UI/render/input failure", text, re.I):
        phase = "guest-ui-failure"
    elif crash:
        phase = "crash-entry-unverified"
    else:
        phase = "inconclusive"
    graph = re.search(r"static graph header-only:\s*(\d+) Mach-O", text)
    return {
        "phase": phase, "path": str(path), "sha256": fingerprint(path),
        "runId": run_ids[0] if run_ids else None,
        "guestMainObserved": guest_main, "uiVerified": False,
        "runtimeGraphImages": int(graph[1]) if graph else None,
        "firstDiagnostic": evidence[0] if evidence else None,
        "evidence": evidence,
    }


def aggregate(apps: list[dict]) -> dict:
    """Keep shared symbols once, retaining their app and binary impact."""
    merged: dict[tuple, dict] = {}
    groups: dict[str, dict] = {}
    for app in apps:
        for record in app["audit"]["imports"]:
            if record["status"] != "required-missing":
                continue
            provider = record.get("runtimeProvider")
            key = (provider, record["provider"], record["symbol"])
            if key not in merged:
                merged[key] = {**record, "apps": [], "binaries": []}
            combined = merged[key]
            if record["kind"] != combined["kind"]:
                combined["kind"] = "function-or-unknown"
            combined["apps"].append(app["id"])
            combined["binaries"].extend(f"{app['id']}:{binary}" for binary in record["binaries"])
            group_id = provider or "unrouted:" + record["provider"]
            group = groups.setdefault(group_id, {
                "runtimeProvider": provider, "providers": set(), "apps": set(),
                "symbols": set(), "typedSymbols": set(),
            })
            group["providers"].add(record["provider"])
            group["apps"].add(app["id"])
            group["symbols"].add(record["symbol"])
            if record["kind"] not in {"objc-class", "objc-metaclass", "data-or-constant"}:
                group["typedSymbols"].add(record["symbol"])
    priorities = []
    for group in groups.values():
        priorities.append({
            "runtimeProvider": group["runtimeProvider"],
            "providers": sorted(group["providers"]), "apps": sorted(group["apps"]),
            "affectedApps": len(group["apps"]), "requiredSymbols": len(group["symbols"]),
            "typedSymbols": len(group["typedSymbols"]),
        })
    priorities.sort(key=lambda row: (-row["affectedApps"], -row["requiredSymbols"],
                                    row["runtimeProvider"] or ""))
    return {
        "schemaVersion": 1,
        "imports": sorted(merged.values(), key=lambda row: (row.get("runtimeProvider") or "",
                                                             row["provider"], row["symbol"])),
        "priorities": priorities,
    }


def missing_keys(report: dict) -> set[tuple]:
    return {(row.get("runtimeProvider"), row["provider"], row["symbol"])
            for row in report["imports"] if row["status"] == "required-missing"}


def compare(current: dict, previous: dict) -> dict:
    before, after = missing_keys(previous), missing_keys(current)
    same_scope = (set(current["binaries"]) == set(previous["binaries"]) and
                  current.get("closureCoverage", {}).get("cacheKey") ==
                  previous.get("closureCoverage", {}).get("cacheKey"))
    return {
        "before": len(before), "after": len(after), "reduction": len(before) - len(after),
        "resolved": len(before - after), "introduced": len(after - before),
        "comparable": bool(same_scope and current["scanComplete"] and previous["scanComplete"]),
        "note": "Counts are observations; incomplete or changed scopes do not prove remediation.",
    }


def load_apps(manifest: pathlib.Path) -> list[dict]:
    data = json.loads(manifest.read_text())
    entries = data.get("apps") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise ValueError("manifest needs a non-empty apps array")
    seen: set[str] = set()
    result = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each app must be an object")
        identifier = entry.get("id", "")
        if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", identifier):
            raise ValueError("app id must be a filesystem-safe identifier")
        if identifier in seen:
            raise ValueError(f"duplicate app id: {identifier}")
        seen.add(identifier)
        app = dict(entry)
        for key in ("guest", "dependencyMap", "runtimeLog"):
            value = app.get(key)
            if key == "guest" and not value:
                raise ValueError(f"missing guest path: {identifier}")
            if value is not None:
                if not isinstance(value, str) or not value:
                    raise ValueError(f"invalid {key}: {identifier}")
                app[key] = (manifest.parent / value).resolve()
                if not app[key].exists():
                    raise ValueError(f"missing {key}: {app[key]}")
        result.append(app)
    return result


def render_summary(report: dict) -> str:
    lines = ["# Compatibility workflow", "",
             "Static audit coverage is not a claim of runtime or UI support.", "",
             "| App | Graph present | Strong missing | Scan complete | Runtime evidence |",
             "| --- | --- | --- | --- | --- |"]
    for app in report["apps"]:
        scan = app["audit"]
        coverage = scan["closureCoverage"]
        count = (f"{coverage['presentImages']}/{coverage['expectedImages']}"
                 if coverage["verified"] else "unverified")
        lines.append(f"| {app['id']} | {count} | {scan['requiredMissing']} | "
                     f"{scan['scanComplete']} | {app['runtime']['phase']} |")
    lines.extend(["", "## Shared provider priorities", "",
                  "Fixes are ranked by affected apps, then unique strong symbols. "
                  "This is potential reach, not a promise that a fix makes an app work.", ""])
    for row in report["priorities"]:
        label = row["runtimeProvider"] or "UNROUTED (" + ", ".join(row["providers"]) + ")"
        lines.append(f"- {label}: {row['affectedApps']} apps, "
                     f"{row['requiredSymbols']} strong symbols, {row['typedSymbols']} typed/unknown.")
    lines.extend(["", "## Validation details", ""])
    for app in report["apps"]:
        lines.append(f"### {app['id']}")
        lines.append("")
        if app.get("delta"):
            delta = app["delta"]
            lines.append(f"Strong gaps: {delta['before']} → {delta['after']}; "
                         f"comparable complete scans: {delta['comparable']}.")
        first = app["runtime"].get("firstDiagnostic")
        if first:
            lines.extend(["", f"First diagnostic (log line {first['line']}):", "",
                          "```text", first["text"], "```"])
        if app["signedRunners"]:
            lines.extend(["", "| Runner | Signature valid | Strong missing | Scan complete |",
                          "| --- | --- | --- | --- |"])
            for runner in app["signedRunners"]:
                lines.append(f"| {pathlib.Path(runner['path']).name} | {runner['signatureValid']} | "
                             f"{runner['requiredMissing']} | {runner['scanComplete']} |")
        else:
            lines.extend(["", "Signed package verification not requested."])
        lines.extend(["", "Device/UI validation remains separate.", ""])
    lines.extend(["", "## Next gates", "",
                  "1. Recover missing graph images and resolve import scan errors.",
                  "2. Review candidate generated exports and typed work by canonical provider.",
                  "3. Rebuild/package and re-run with --baseline and --packaged-host.",
                  "4. Test guests sequentially on device; retain the run-scoped log and UI/input evidence.",
                  "5. Feed the first runtime discrepancy back into the engine before another workaround.", ""])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path, help="New artifact directory")
    parser.add_argument("--shim-root", required=True, type=pathlib.Path)
    parser.add_argument("--compat-bin", type=pathlib.Path,
                        default=ROOT / "build-host-tools/tools/mosaic-compat/mosaic-compat")
    parser.add_argument("--baseline", type=pathlib.Path, help="Previous workflow.json")
    parser.add_argument("--packaged-host", type=pathlib.Path, help="Verify each signed runner separately")
    parser.add_argument("--generate", action="store_true", help="Generate isolated candidate shims")
    args = parser.parse_args()
    try:
        apps = load_apps(args.manifest.resolve())
        baseline = json.loads(args.baseline.read_text()) if args.baseline else {"apps": []}
        previous = {app["id"]: app["audit"] for app in baseline["apps"]}
        # Never overwrite a previous baseline, source directory, or generator output.
        args.output.mkdir(parents=True, exist_ok=False)
        registry_path = args.output / "registry.json"
        registry_path.write_text(audit.run([str(args.compat_bin), "registry", "--json"]))
        if not audit.load_registry(registry_path):
            raise ValueError("Dependency Engine exported an empty registry")
        sdk = pathlib.Path(audit.run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]).strip())
        macos = pathlib.Path(audit.run(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip())
        runners = []
        if args.packaged_host:
            for slot in range(4):
                runner = args.packaged_host / "PlugIns" / f"MosaicAOTSlot{slot}.appex"
                verification = subprocess.run(["codesign", "--verify", "--deep", "--strict", str(runner)],
                                              capture_output=True, text=True)
                runners.append((runner, verification.returncode == 0,
                                verification.stderr.strip()))
        completed = []
        for app in apps:
            print(f"Auditing {app['id']}…", flush=True)
            folder = args.output / app["id"]
            folder.mkdir()
            scan = audit.audit(app["guest"], args.shim_root, sdk, macos, registry_path,
                               app.get("dependencyMap"))
            entry_directory = app["guest"] / "Contents/MacOS"
            guest_images = ({path.name for path in entry_directory.iterdir() if path.is_file()}
                            if entry_directory.is_dir() else {app["guest"].name})
            runtime = runtime_evidence(app.get("runtimeLog"), guest_images)
            write_json(folder / "audit.json", scan)
            write_json(folder / "missing-images.json", scan["closureCoverage"]["missingImages"])
            write_json(folder / "runtime.json", runtime)
            identity = {key: app.get(key) for key in ("bundleId", "version", "build")}
            for plist in (app["guest"] / "Contents/Info.plist", app["guest"] / "Info.plist"):
                if plist.is_file():
                    data = plistlib.loads(plist.read_bytes())
                    identity.update({"bundleId": data.get("CFBundleIdentifier"),
                                     "version": data.get("CFBundleShortVersionString"),
                                     "build": data.get("CFBundleVersion"),
                                     "infoPlistSHA256": fingerprint(plist)})
                    break
            entry = {"id": app["id"], "identity": identity, "audit": scan, "runtime": runtime,
                     "signedRunners": [], "deviceValidation": "not-performed-by-this-command"}
            if app.get("dependencyMap"):
                entry["dependencyMapSHA256"] = fingerprint(app["dependencyMap"])
            if app["id"] in previous:
                entry["delta"] = compare(scan, previous[app["id"]])
            for runner, signed, diagnostic in runners:
                print(f"  Checking {runner.name} independently…", flush=True)
                runner_scan = None
                if (runner / "Frameworks").is_dir():
                    runner_scan = audit.audit(app["guest"], runner / "Frameworks", sdk, macos,
                                              registry_path, app.get("dependencyMap"))
                    write_json(folder / f"{runner.stem}-audit.json", runner_scan)
                entry["signedRunners"].append({
                    "path": str(runner), "signatureValid": signed, "diagnostic": diagnostic,
                    "requiredMissing": runner_scan["requiredMissing"] if runner_scan else None,
                    "scanComplete": runner_scan["scanComplete"] if runner_scan else False,
                })
            completed.append(entry)
        merged = aggregate(completed)
        write_json(args.output / "required-symbols.json", merged)
        report = {"schemaVersion": 1, "apps": completed, "priorities": merged["priorities"],
                  "registrySHA256": fingerprint(registry_path),
                  "engineSHA256": fingerprint(args.compat_bin),
                  "manifestSHA256": fingerprint(args.manifest),
                  "limitations": ["Unenumerated dynamic loads and deferred subtrees remain unverified.",
                                  "Native-forwarded routes retain the existing auditor's assumptions.",
                                  "Candidate data/class exports still require semantic review."]}
        write_json(args.output / "workflow.json", report)
        (args.output / "SUMMARY.md").write_text(render_summary(report))
        if args.generate:
            subprocess.run([sys.executable, str(ROOT / "tools/shimgen/shimgen.py"),
                            "--diff", str(args.output / "required-symbols.json"),
                            "--out-dir", str(args.output / "candidate-shims"),
                            "--existing-source", str(ROOT / "src/compatibility/shims/ios")], check=True)
        print(f"Report: {args.output / 'SUMMARY.md'}")
        if any(not app["audit"]["scanComplete"] or
               not app["audit"]["closureCoverage"]["verified"] for app in completed):
            return 2
        return int(any(app["audit"]["requiredMissing"] or
                       any(not runner["signatureValid"] or not runner["scanComplete"] or
                           runner["requiredMissing"] for runner in app["signedRunners"])
                       for app in completed))
    except (OSError, RuntimeError, ValueError, plistlib.InvalidFileException,
            subprocess.CalledProcessError) as error:
        print(f"compatibility_workflow: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
