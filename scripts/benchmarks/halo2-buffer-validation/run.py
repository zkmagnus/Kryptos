#!/usr/bin/env python3
"""Build and compare isolated Halo2 backends using offline synthetic fixtures.

Linux/macOS only: peak RSS comes from wait4 for each proof process. Builds and
proofs run serially; all generated sources, locks, logs and artifacts stay in a
new work directory. The application and sibling vendor checkout are read only.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load_helper(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_vendor(package: Path) -> None:
    """Check the entire crate against its vendor file manifest before building."""
    checksums = json.loads((package / ".cargo-checksum.json").read_text())["files"]
    for name, expected in checksums.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name:
            raise RuntimeError(f"Invalid vendor checksum path: {name!r}")
        target = package / name
        if not target.is_file() or sha256(target) != expected:
            raise RuntimeError(f"Vendor checksum mismatch: {target}")
    actual = {
        str(path.relative_to(package).as_posix())
        for path in package.rglob("*") if path.is_file()
    }
    if actual != set(checksums) | {".cargo-checksum.json"}:
        raise RuntimeError(f"Unmanifested or missing vendor files: {package}")
    if any(path.is_symlink() for path in package.rglob("*")):
        raise RuntimeError(f"Symlinked vendor sources are unsupported: {package}")


def stage_sources(work: Path, dependency: Path, setup) -> dict[str, Path]:
    """Accept either exact installed state and reconstruct both in scratch trees."""
    patch = ROOT / "patches" / f"{setup.HALO2_OVERLAY}.patch"
    metadata = json.loads(patch.with_suffix(".json").read_text())
    if sha256(patch) != metadata["patch_sha256"]:
        raise RuntimeError("Overlay payload checksum mismatch")
    states = set()
    for name, hashes in metadata["files"].items():
        current = sha256(dependency / name)
        if current == hashes["before_sha256"]:
            states.add("before")
        elif current == hashes["after_sha256"]:
            states.add("after")
        else:
            raise RuntimeError(f"Unrecognized vendor overlay state: {name}")
    if len(states) != 1:
        raise RuntimeError("Vendor overlay is partially applied")
    source = dependency / "registry" / "halo2_proofs"
    if setup.package_identity(source) != setup.HALO2_PACKAGE:
        raise RuntimeError("Unexpected Halo2 package identity")
    verify_vendor(source)
    staged = {}
    for backend in ("baseline", "optimized"):
        tree = work / "sources" / backend
        package = tree / "registry" / "halo2_proofs"
        shutil.copytree(source, package, symlinks=True)
        # Avoid inheriting a parent repository if --work-dir is inside Kryptos.
        setup.git("init", "--quiet", str(tree))
        if backend == "baseline" and states == {"after"}:
            setup.git("apply", "--reverse", "--check", str(patch), cwd=tree)
            setup.git("apply", "--reverse", str(patch), cwd=tree)
        if backend == "optimized":
            setup.apply_halo2_overlay(ROOT, tree, {setup.HALO2_PACKAGE}, check=False)
        expected_state = "before_sha256" if backend == "baseline" else "after_sha256"
        for name, hashes in metadata["files"].items():
            if sha256(tree / name) != hashes[expected_state]:
                raise RuntimeError(f"Staged {backend} checksum mismatch: {name}")
        verify_vendor(package)
        staged[backend] = package
    return staged


def build(work: Path, backend: str, package: Path, environment: dict[str, str]) -> Path:
    harness = work / "harness" / backend
    harness.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(HERE / name, harness / name)
    shutil.copytree(HERE / "src", harness / "src")
    target = work / "target" / backend
    patch_setting = "patch.crates-io.halo2_proofs.path=" + json.dumps(str(package))
    command = [
        "cargo", "build", "--offline", "--manifest-path", str(harness / "Cargo.toml"),
        "--target-dir", str(target), "--config", patch_setting,
    ]
    print(f"Building {backend} (offline)", flush=True)
    log = work / f"build-{backend}.log"
    with log.open("w") as stream:
        result = subprocess.run(command, cwd=ROOT, env=environment,
                                stdout=stream, stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise RuntimeError(f"{backend} build failed; see {log}")
    return target / "debug" / "kryptos-halo2-buffer-validation"


def measure(binary: Path, output: Path, k: int, mode: str,
            environment: dict[str, str]) -> dict[str, object]:
    log = output.with_suffix(".log")
    print(f"Running {output.name}: K={k}, mode={mode}", flush=True)
    started = time.monotonic()
    with log.open("w") as stream:
        process = subprocess.Popen([str(binary), str(output), str(k), mode],
                                   stdout=stream, stderr=subprocess.STDOUT,
                                   env=environment, cwd=ROOT)
        try:
            _, status, usage = os.wait4(process.pid, 0)
        except BaseException:
            process.kill()
            process.wait()
            raise
        process.returncode = os.waitstatus_to_exitcode(status)
    result = {
        "artifacts": output.name, "mode": mode, "k": k,
        "exit_code": process.returncode,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "peak_rss_kib": round(usage.ru_maxrss / 1024) if sys.platform == "darwin"
                        else usage.ru_maxrss,
        "user_seconds": round(usage.ru_utime, 3),
        "system_seconds": round(usage.ru_stime, 3),
    }
    if process.returncode:
        raise RuntimeError(f"Proof harness failed ({process.returncode}); see {log}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True,
                        help="New directory for isolated builds and results; must not exist.")
    parser.add_argument("--dependency", type=Path, default=ROOT.parent / "dependency")
    parser.add_argument("--stress-k", type=int, choices=range(5, 15), default=13)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--repeats", type=int, choices=range(1, 11), default=1)
    options = parser.parse_args()
    if options.threads < 1:
        parser.error("--threads must be positive")
    if not hasattr(os, "wait4") or sys.platform not in ("linux", "darwin"):
        parser.error("Per-process RSS measurement requires Linux or macOS wait4")
    setup = load_helper("dependency_setup", ROOT / "scripts" / "setup_dependencies.py")
    work = options.work_dir.resolve()
    dependency = options.dependency.resolve()
    if work.exists():
        parser.error("--work-dir already exists; choose a new directory")
    if work.is_relative_to(dependency):
        parser.error("--work-dir must be outside the dependency checkout")
    # Resolve the local pin without running setup against the real checkout.
    pin = setup.read_pin(ROOT)
    if setup.git("rev-parse", "HEAD", cwd=dependency) != pin:
        parser.error("Dependency checkout does not match DEPENDENCY_REV")
    work.mkdir(parents=True)
    environment = os.environ.copy()
    environment["RAYON_NUM_THREADS"] = str(options.threads)
    environment["CARGO_BUILD_JOBS"] = "2"
    # The runner selects each isolated target dir explicitly, including the host.
    environment.pop("CARGO_BUILD_TARGET", None)
    environment.pop("CARGO_TARGET_DIR", None)
    report = {
        "status": "incomplete", "started_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(), "machine": platform.machine(),
        "rustc": subprocess.check_output(["rustc", "--version"], cwd=ROOT, text=True).strip(),
        "dependency_revision": pin, "rayon_threads": options.threads,
        "patch_sha256": sha256(ROOT / "patches" / f"{setup.HALO2_OVERLAY}.patch"),
        "harness_sha256": sha256(HERE / "src" / "main.rs"),
        "measurements": [],
    }
    report_path = work / "results.json"

    def save() -> None:
        report_path.write_text(json.dumps(report, indent=2) + "\n")

    save()
    try:
        packages = stage_sources(work, dependency, setup)
        binaries = {backend: build(work, backend, package, environment)
                    for backend, package in packages.items()}
        for mode, k, repeat in [("basic", 9, 0)] + [
            ("stress", options.stress_k, repeat) for repeat in range(options.repeats)
        ]:
            order = ("baseline", "optimized") if repeat % 2 == 0 else ("optimized", "baseline")
            outputs = {}
            for backend in order:
                output = work / f"{backend}-{mode}-k{k}-{repeat}"
                result = measure(binaries[backend], output, k, mode, environment)
                result["backend"] = backend
                result["repeat"] = repeat
                report["measurements"].append(result)
                outputs[backend] = output
                save()
            # Invoke the comparator CLI so it uses the same validation path as
            # a manual comparison, and retain its diagnostics in the run log.
            subprocess.run([sys.executable, str(HERE / "compare.py"),
                            str(outputs["baseline"]), str(outputs["optimized"])], check=True)
        report["status"] = "all_checks_passed"
        save()
    except (OSError, ValueError, KeyError, RuntimeError, setup.SetupError,
            subprocess.CalledProcessError) as error:
        report["error"] = str(error)
        save()
        print(f"Validation failed: {error}", file=sys.stderr)
        return 1
    print(f"All comparisons passed; resources and provenance: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
