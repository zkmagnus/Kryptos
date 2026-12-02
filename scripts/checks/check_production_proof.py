#!/usr/bin/env python3
"""Check Linux runner memory and optionally run the exact two-action production proof test.

The source-derived buffer count is a lower bound, not an RSS prediction. Swap
does not satisfy readiness. No proving key is built during the preflight.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import time

try:
    import resource
except ImportError:  # The preflight reports unsupported hosts without proving.
    resource = None


ROOT = Path(__file__).resolve().parents[2]
MODEL = Path(__file__).with_name("production-proof-memory-model.json")
VENDOR_VERIFIER = Path(__file__).resolve().parents[1] / "benchmarks" / "halo2-buffer-validation" / "run.py"
GIB = 1 << 30
RESERVE = 2 * GIB
TEST = "two_action_proof_roundtrips_and_rejects_wrong_inputs"
MARKER = "two_action_semantic_checks=passed"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_snapshot(root: Path) -> dict[str, str]:
    paths = [path for crate in ("circuit", "crypto", "proof-types")
             for path in (root / "crates" / crate / "src").rglob("*.rs")]
    return {path.relative_to(root).as_posix(): sha256(path) for path in sorted(paths)}


def retained_buffers(shape: dict[str, int]) -> dict[str, object]:
    """Count owned field-element buffers; borrowed evaluator leaves add zero."""
    k, degree = shape["k"], shape["degree"]
    n, a, f, i, p, l = (shape[name] for name in
                         ("actions", "advice", "fixed", "instance", "permutation", "lookups"))
    sets = n * math.ceil(p / (degree - 2))
    components = {
        "proving_key": (2 * (f + p), f + p + 3),
        "advice": (2 * n * a, n * a),
        "instance": (2 * n * i, n * i),
        "lookups": (7 * n * l, 3 * n * l),
        "permutation_products": (sets, sets),
        "vanishing_random": (1, 0),
        "permutation_coefficient_clones": (sets, 0),
    }
    # The extended domain rounds (degree - 1) to the next power of two.
    base_bytes = (1 << k) * 32
    extended_bytes = base_bytes * (1 << (degree - 2).bit_length())
    base = sum(pair[0] for pair in components.values())
    extended = sum(pair[1] for pair in components.values())
    return {
        "components": {name: {"base": pair[0], "extended": pair[1]}
                       for name, pair in components.items()},
        "base_polynomials": base, "extended_polynomials": extended,
        "base_polynomial_bytes": base_bytes, "extended_polynomial_bytes": extended_bytes,
        "retained_lower_bound_bytes": base * base_bytes + extended * extended_bytes,
    }


def meminfo(path: Path = Path("/proc/meminfo")) -> dict[str, int]:
    values = {}
    for line in path.read_text().splitlines():
        name, _, value = line.partition(":")
        parts = value.split()
        if len(parts) == 2 and parts[1] == "kB":
            values[name] = int(parts[0]) * 1024
    for required in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
        if required not in values:
            raise ValueError(f"Missing {required} in {path}")
    return values


def memory_capacity(proc: Path = Path("/proc"),
                    cgroup_root: Path = Path("/sys/fs/cgroup")) -> dict[str, object]:
    values = meminfo(proc / "meminfo")
    available = values["MemAvailable"]
    limits = []
    membership = (proc / "self" / "cgroup").read_text().splitlines()
    unified = [line[3:] for line in membership if line.startswith("0::")]
    if len(unified) != 1:
        raise ValueError("A readable cgroup v2 hierarchy is required for guarded execution")
    relative = Path(unified[0].lstrip("/"))
    if ".." in relative.parts:
        raise ValueError("Invalid cgroup membership path")
    group = cgroup_root / relative
    if not group.is_dir():
        raise ValueError("Current cgroup is not visible in the mounted hierarchy")
    while True:
        limit_path, used_path = group / "memory.max", group / "memory.current"
        if limit_path.exists():
            text = limit_path.read_text().strip()
            if text != "max":
                maximum, used = int(text), int(used_path.read_text().strip())
                headroom = max(0, maximum - used)
                available = min(available, headroom)
                limits.append({"group": str(group.relative_to(cgroup_root)),
                               "limit_bytes": maximum, "used_bytes": used,
                               "headroom_bytes": headroom})
        if group == cgroup_root:
            break
        group = group.parent
    return {
        "physical_total_bytes": values["MemTotal"],
        "physical_available_bytes": values["MemAvailable"],
        "swap_total_bytes": values["SwapTotal"], "swap_free_bytes": values["SwapFree"],
        "cgroup_limits": limits, "effective_available_bytes": available,
    }


def verify_sources(root: Path, model: dict[str, object]) -> None:
    if source_snapshot(root) != model["circuit_sources_sha256"]:
        raise ValueError("Circuit source changed; review the memory model before running")
    patch = root / "patches" / "halo2-proofs-borrowed-evaluator.patch"
    if sha256(patch) != model["overlay_sha256"]:
        raise ValueError("Backend overlay changed; review the memory model before running")
    if sha256(patch.with_suffix(".json")) != model["overlay_metadata_sha256"]:
        raise ValueError("Backend overlay metadata changed; review the memory model before running")
    for name, expected in model["critical_files_sha256"].items():
        if sha256(root / name) != expected:
            raise ValueError(f"Validation inputs changed; review the memory model before running: {name}")
    metadata = json.loads(patch.with_suffix(".json").read_text())
    dependency = root.parent / "dependency"
    for name, hashes in metadata["files"].items():
        if sha256(dependency / name) != hashes["after_sha256"]:
            raise ValueError(f"Installed Halo2 overlay mismatch: {name}")
    spec = importlib.util.spec_from_file_location("halo2_vendor_verifier", VENDOR_VERIFIER)
    if spec is None or spec.loader is None:
        raise ValueError("Cannot load the complete Halo2 vendor verifier")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verifier.verify_vendor(dependency / "registry" / "halo2_proofs")


def preflight(budget_gib: int) -> dict[str, object]:
    model = json.loads(MODEL.read_text())
    buffers = retained_buffers(model["shape"])
    budget = budget_gib * GIB
    minimum_budget = math.ceil(buffers["retained_lower_bound_bytes"] * 1.25 / GIB) * GIB
    blockers = []
    try:
        verify_sources(ROOT, model)
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        blockers.append(str(error))
    capacity = None
    if sys.platform != "linux" or resource is None:
        blockers.append("Guarded production validation currently requires Linux")
    else:
        try:
            capacity = memory_capacity()
        except (OSError, ValueError) as error:
            blockers.append(str(error))
    if budget < minimum_budget:
        blockers.append(f"Memory budget needs at least {minimum_budget // GIB} GiB (lower bound plus 25%)")
    address_space_limit = None
    if resource is not None:
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY:
            address_space_limit = hard
            if hard < budget:
                blockers.append("Inherited hard address-space limit is below the requested process budget")
    if capacity is not None and capacity["effective_available_bytes"] < budget + RESERVE:
        blockers.append("Insufficient available physical/cgroup memory; swap is not credited")
    return {
        "schema_version": 1, "observed_utc": datetime.now(timezone.utc).isoformat(),
        "status": "ready" if not blockers else "not_ready", "blockers": blockers,
        "platform": platform.platform(), "shape": model["shape"], "buffers": buffers,
        "memory_budget_bytes": budget, "reserve_bytes": RESERVE,
        "required_available_bytes": budget + RESERVE,
        "address_space_hard_limit_bytes": address_space_limit,
        "capacity": capacity, "model_sha256": sha256(MODEL),
        "runner_sha256": sha256(Path(__file__)),
        "overlay_sha256": model["overlay_sha256"],
        "limits": "Source-derived lower bound plus policy margin; not a measured peak or guarantee",
    }


def compile_test(work: Path) -> Path:
    environment = os.environ.copy()
    environment["CARGO_BUILD_JOBS"] = "2"
    environment.pop("CARGO_BUILD_TARGET", None)
    environment.pop("CARGO_TARGET_DIR", None)
    # Registry packages are normally immutable. Fresh target AND intermediate
    # build directories prevent reuse of pre-overlay registry artifacts.
    build_directory = "build.build-dir=" + json.dumps(str(work / "build"))
    command = ["cargo", "test", "-p", "circuit", "--test", "prove", "--locked",
               "--offline", "--no-run", "--message-format=json", "--target-dir",
               str(work / "target"), "--config", build_directory]
    with (work / "build.log").open("w") as errors:
        result = subprocess.run(command, cwd=ROOT, env=environment, stdout=subprocess.PIPE,
                                stderr=errors, text=True, check=False)
    (work / "build-artifacts.jsonl").write_text(result.stdout)
    if result.returncode:
        raise RuntimeError("Production test build failed; see build.log")
    executables = set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if (event.get("reason") == "compiler-artifact" and event.get("executable")
                and event.get("target", {}).get("name") == "prove"
                and event.get("profile", {}).get("test")):
            executables.add(event["executable"])
    if len(executables) != 1:
        raise RuntimeError("Expected exactly one circuit prove test executable")
    binary = Path(executables.pop())
    if not any(binary.resolve().is_relative_to((work / directory).resolve())
               for directory in ("target", "build")):
        raise RuntimeError("Test executable is outside the isolated Cargo directories")
    return binary


def run_proof(binary: Path, work: Path, budget: int, threads: int,
              timeout_seconds: int) -> dict[str, object]:
    def set_limit() -> None:
        _, hard = resource.getrlimit(resource.RLIMIT_AS)
        limit = budget if hard == resource.RLIM_INFINITY else min(hard, budget)
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    environment = os.environ.copy()
    environment["RAYON_NUM_THREADS"] = str(threads)
    started = time.monotonic()
    peak = 0
    stop_reason = None
    log = work / "proof.log"
    with log.open("w") as stream:
        process = subprocess.Popen(
            [str(binary), "--exact", TEST, "--nocapture", "--test-threads=1"],
            cwd=ROOT, env=environment, stdout=stream, stderr=subprocess.STDOUT,
            start_new_session=True, preexec_fn=set_limit,
        )
        try:
            while process.poll() is None:
                if time.monotonic() - started > timeout_seconds:
                    stop_reason = "timeout"
                try:
                    status = Path(f"/proc/{process.pid}/status").read_text().splitlines()
                    for line in status:
                        if line.startswith(("VmHWM:", "VmRSS:")):
                            peak = max(peak, int(line.split()[1]) * 1024)
                    if memory_capacity()["effective_available_bytes"] < RESERVE:
                        stop_reason = "host_or_cgroup_memory_reserve"
                except FileNotFoundError:
                    if process.poll() is not None:
                        break
                    raise
                if stop_reason:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                    break
                time.sleep(1)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
    lines = log.read_text(errors="replace").splitlines()
    semantic = MARKER in lines
    candidates = {}
    for prefix, name in (("verifying key vector: ", "vk"), ("proof vector: ", "proof")):
        values = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
        if len(values) == 1 and len(values[0]) == 64 and all(c in "0123456789abcdef" for c in values[0]):
            candidates[name] = values[0]
    summary = any(re.fullmatch(
        r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in .+",
        line,
    ) for line in lines)
    exactly_one = "running 1 test" in lines
    complete = semantic and exactly_one and set(candidates) == {"vk", "proof"}
    passed = process.returncode == 0 and complete and summary and stop_reason is None
    return {
        "exit_code": process.returncode, "semantic_checks_passed": complete,
        "semantic_marker_seen": semantic,
        "candidate_digests": candidates, "stop_reason": stop_reason,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "sampled_peak_rss_bytes": peak, "rayon_threads": threads,
        "status": "passed" if passed else
                  "semantic_checks_passed_but_test_failed" if complete and process.returncode != 0
                  and stop_reason is None else "failed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="Build and run only if preflight succeeds")
    parser.add_argument("--work-dir", type=Path, help="New directory for evidence; required with --run")
    parser.add_argument("--memory-budget-gib", type=int, default=4)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--timeout-minutes", type=int, default=180)
    options = parser.parse_args()
    if options.threads < 1 or options.timeout_minutes < 1 or options.memory_budget_gib < 1:
        parser.error("Thread count, timeout and memory budget must be positive")
    if options.run and options.work_dir is None:
        parser.error("--run requires a new --work-dir for evidence")
    work = options.work_dir.resolve() if options.work_dir is not None else None
    if work is not None:
        if work.exists() or work.is_relative_to((ROOT.parent / "dependency").resolve()):
            parser.error("--work-dir must be new and outside the dependency checkout")
        work.mkdir(parents=True)
    report = preflight(options.memory_budget_gib)

    def save() -> None:
        if work is not None:
            (work / "validation.json").write_text(json.dumps(report, indent=2) + "\n")

    save()
    if options.run and report["status"] == "ready":
        try:
            binary = compile_test(work)
            refreshed = preflight(options.memory_budget_gib)
            report["pre_run_check"] = refreshed
            if refreshed["status"] != "ready":
                report["status"] = "not_ready_after_build"
            else:
                report["proof"] = run_proof(binary, work, options.memory_budget_gib * GIB,
                                            options.threads, options.timeout_minutes * 60)
                report["status"] = report["proof"]["status"]
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            report["status"] = "failed"
            report["error"] = str(error)
        save()
    print(json.dumps(report, indent=2))
    return 0 if report["status"] in ("ready", "passed") else 2 if report["status"].startswith("not_ready") else 1


if __name__ == "__main__":
    raise SystemExit(main())
