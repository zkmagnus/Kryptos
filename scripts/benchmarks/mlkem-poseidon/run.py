#!/usr/bin/env python3
"""Run isolated native keygen, expansion, sampler, and linked-proof measurements.

Expansion-only proofs exclude keygen; the 39-proof chain covers a bounded
candidate seed-to-key relation with public intermediates. Per-process RSS
excludes builds. Only public synthetic fixtures are used. No wallet, TLS, or
consensus is invoked.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROTECTED = [
    ROOT / "Cargo.toml",
    ROOT / "Cargo.lock",
    ROOT / "crates/crypto/src/encryption.rs",
    ROOT / "crates/crypto/src/poseidon.rs",
    ROOT / "crates/circuit/src/action.rs",
    ROOT / "vendor/registry/ml-kem/src/crypto.rs",
    ROOT / "vendor/registry/ml-kem/src/algebra.rs",
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpu_model() -> str:
    cpu_info = Path("/proc/cpuinfo")
    if cpu_info.is_file():
        for line in cpu_info.read_text().splitlines():
            if line.startswith("model name"):
                return line.partition(":")[2].strip()
    return platform.processor()


def source_hashes() -> dict[str, str]:
    paths = [
        *[path for path in HERE.rglob("*.rs") if "target" not in path.parts],
        HERE / "Cargo.toml", HERE / "Cargo.lock", HERE / "run.py",
        ROOT / ".cargo/config.toml",
        *list((ROOT / "vendor/registry/ml-kem/src").glob("*.rs")),
        *list((ROOT / "vendor/registry/halo2_poseidon/src").glob("*.rs")),
        *list((ROOT / "vendor/registry/halo2_proofs/src").rglob("*.rs")),
        ROOT / "vendor/registry/halo2_proofs/Cargo.toml",
        ROOT / "vendor/registry/halo2_gadgets/src/poseidon.rs",
        ROOT / "vendor/registry/halo2_gadgets/src/poseidon/pow5.rs",
        ROOT / "vendor/registry/ml-kem/Cargo.toml",
    ]
    return {str(path.relative_to(ROOT)): digest(path) for path in sorted(paths)}


def measure(binary: Path, arguments: list[str], environment: dict[str, str],
            timeout: int, memory_mib: int) -> dict[str, object]:
    def limits() -> None:
        memory_bytes = memory_mib * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (timeout, timeout + 1))

    started = time.monotonic()
    with tempfile.TemporaryFile(mode="w+") as output:
        process = subprocess.Popen(
            [str(binary), *arguments], cwd=ROOT, env=environment,
            stdout=output, stderr=output, start_new_session=True,
            preexec_fn=limits,
        )
        timed_out = False
        try:
            while True:
                pid, status, usage = os.wait4(process.pid, os.WNOHANG)
                if pid:
                    break
                if time.monotonic() - started >= timeout:
                    timed_out = True
                    os.killpg(process.pid, signal.SIGKILL)
                    _, status, usage = os.wait4(process.pid, 0)
                    break
                time.sleep(0.05)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
        process.returncode = os.waitstatus_to_exitcode(status)
        output.seek(0)
        captured = output.read()
    record: dict[str, object] = {
        "command": arguments,
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 6),
        "peak_rss_kib": usage.ru_maxrss // 1024 if sys.platform == "darwin"
                        else usage.ru_maxrss,
        "user_seconds": usage.ru_utime,
        "system_seconds": usage.ru_stime,
    }
    if process.returncode:
        record["error"] = captured[-8000:]
    else:
        try:
            record["result"] = json.loads(captured)
        except json.JSONDecodeError as error:
            record["error"] = f"Invalid JSON: {error}; output: {captured[-8000:]}"
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="New JSON report; existing files are never overwritten.")
    parser.add_argument("--iterations", type=int, default=32)
    parser.add_argument("--blocks", type=int, default=8)
    parser.add_argument("--trace-seeds", type=int, default=32,
                        help="synthetic seeds for the bounded SampleNTT trace measurement")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--memory-mib", type=int, default=4096)
    parser.add_argument("--proof", action="store_true",
                        help="Generate/verify an expansion proof and reject altered outputs.")
    parser.add_argument("--shake-baseline", action="store_true",
                        help="Also measure the constrained SHAKE256 eta-2 PRF baseline.")
    parser.add_argument("--proofs-only", action="store_true",
                        help="Resume proof stages without repeating native measurements.")
    parser.add_argument("--shake-proof-only", action="store_true",
                        help="Resume only a failed SHAKE proof, preserving completed stages.")
    parser.add_argument("--trace-only", action="store_true",
                        help="Run only the bounded SampleNTT trace and decoder-layout stages.")
    parser.add_argument("--cbd-only", action="store_true",
                        help="Run only the eta-2 CBD circuit layout measurement.")
    parser.add_argument("--cbd-proof", action="store_true",
                        help="Generate/verify the candidate G-to-eta2-CBD component proof chain.")
    parser.add_argument("--keygen-arithmetic", action="store_true",
                        help="Check all 39 bounded keygen components and measure NTT/matvec/U12 layouts.")
    parser.add_argument("--lattice-proof", action="store_true",
                        help="With --keygen-arithmetic, generate eight linked real arithmetic-tail proofs.")
    parser.add_argument("--keygen-proof", action="store_true",
                        help="Generate/verify all 39 linked real bounded candidate seed-to-key proofs.")
    options = parser.parse_args()
    if options.keygen_proof and (options.keygen_arithmetic or options.lattice_proof
                                or options.cbd_only or options.cbd_proof or options.trace_only
                                or options.proofs_only or options.proof or options.shake_baseline
                                or options.shake_proof_only):
        parser.error("--keygen-proof cannot be combined with other measurement stages")
    if options.lattice_proof and not options.keygen_arithmetic:
        parser.error("--lattice-proof requires --keygen-arithmetic")
    if options.keygen_arithmetic and (options.cbd_only or options.cbd_proof or options.trace_only
                                      or options.proofs_only or options.proof or options.shake_baseline):
        parser.error("--keygen-arithmetic cannot be combined with other measurement stages")
    if not hasattr(os, "wait4") or sys.platform not in ("linux", "darwin"):
        parser.error("Per-process RSS requires Linux or macOS wait4")
    if not 1 <= options.iterations <= 100_000 or not 1 <= options.blocks <= 64:
        parser.error("iterations must be 1..100000 and blocks 1..64")
    if not 1 <= options.trace_seeds <= 256:
        parser.error("trace-seeds must be 1..256")
    if options.shake_baseline and options.blocks != 8:
        parser.error("--shake-baseline requires --blocks 8 for equal 128-byte PRF outputs")
    if options.proofs_only and not options.proof:
        parser.error("--proofs-only requires --proof")
    if options.shake_proof_only and not (options.proofs_only and options.shake_baseline):
        parser.error("--shake-proof-only requires --proofs-only --proof --shake-baseline")
    if options.trace_only and (options.proofs_only or options.proof or options.shake_baseline):
        parser.error("--trace-only cannot be combined with proof-stage options")
    if options.cbd_only and (options.cbd_proof or options.trace_only or options.proofs_only
                             or options.proof or options.shake_baseline):
        parser.error("--cbd-only cannot be combined with other measurement stages")
    if options.cbd_proof and (options.cbd_only or options.trace_only or options.proofs_only
                              or options.proof or options.shake_baseline):
        parser.error("--cbd-proof cannot be combined with other measurement stages")
    if not 1 <= options.repeats <= 10 or not 1 <= options.threads <= 16:
        parser.error("repeats must be 1..10 and threads 1..16")
    if options.timeout < 1 or options.memory_mib < 256:
        parser.error("timeout must be positive and memory-mib at least 256")
    report_path = options.output.resolve()
    if report_path.exists():
        parser.error("--output already exists; choose a new report path")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    before = {str(path.relative_to(ROOT)): digest(path) for path in PROTECTED}
    environment = os.environ.copy()
    environment["CARGO_BUILD_JOBS"] = "2"
    environment["RAYON_NUM_THREADS"] = str(options.threads)
    environment.pop("CARGO_BUILD_TARGET", None)
    environment.pop("CARGO_TARGET_DIR", None)
    target = HERE / "target"
    report: dict[str, object] = {
        "status": "building", "started_utc": datetime.now(timezone.utc).isoformat(),
        "scope": ("39 linked real component proofs of bounded candidate seed-to-key relation with public intermediates"
                  if options.keygen_proof else
                  "bounded all-polynomial candidate keygen MockProver composition and arithmetic-tail components"
                  if options.keygen_arithmetic else
                  "native keygen, symmetric expansion, bounded SampleNTT trace/decode, eta2 CBD components ONLY"),
        "production_ready": False, "full_keygen_proof": False,
        "keygen_proof": options.keygen_proof,
        "keygen_arithmetic": options.keygen_arithmetic,
        "lattice_proof": options.lattice_proof,
        "proofs_only": options.proofs_only,
        "shake_proof_only": options.shake_proof_only,
        "platform": platform.platform(), "machine": platform.machine(),
        "cpu_model": cpu_model(), "logical_cpus": os.cpu_count(),
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "git_revision": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "rayon_threads": options.threads,
        "rustflags_environment": environment.get("RUSTFLAGS"),
        "cargo_encoded_rustflags_environment": environment.get("CARGO_ENCODED_RUSTFLAGS"),
        "repository_cargo_config": (ROOT / ".cargo/config.toml").read_text(),
        "timeout_seconds_per_process": options.timeout,
        "cpu_time_limit_seconds_per_process": options.timeout,
        "address_space_limit_mib": options.memory_mib,
        "protected_files_before": before,
        "source_sha256": source_hashes(),
        "measurements": [],
    }

    def save() -> None:
        report_path.write_text(json.dumps(report, indent=2) + "\n")

    save()
    print("Building isolated research crate (offline, release)", flush=True)
    build_command = [
        "cargo", "build", "--release", "--locked", "--offline",
        "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", str(target),
    ]
    report["build_command"] = build_command
    build = subprocess.run(build_command, cwd=ROOT, env=environment, check=False)
    if build.returncode:
        report["status"] = "build_failed"
        save()
        return 1
    binary = target / "release" / "kryptos-mlkem-poseidon-research"
    try:
        commands = []
        if options.keygen_proof:
            commands = [["keygen-proof-chain"]]
        elif options.keygen_arithmetic:
            commands = [["keygen-chain-check"], ["lattice-layout"]]
            if options.lattice_proof:
                commands.append(["lattice-proof-chain"])
        elif options.cbd_proof:
            commands = [["cbd-proof-chain"]]
        elif options.cbd_only:
            commands = [["cbd-layout"]]
        elif options.trace_only:
            commands = [["sample-ntt-trace", str(options.trace_seeds)],
                        ["sample-ntt-decode-layout"]]
        elif not options.proofs_only:
            commands = [["native", str(options.iterations), str(repeat % 3)]
                        for repeat in range(options.repeats)]
            commands.append(["layout", str(options.blocks), "2", "512"])
            commands.append(["sample-ntt-trace", str(options.trace_seeds)])
            commands.append(["sample-ntt-decode-layout"])
        if options.proof and not options.shake_proof_only:
            commands.append(["proof", str(options.blocks), "2", "512"])
        if options.shake_baseline:
            if not options.shake_proof_only:
                commands.append(["shake-layout", "0"])
            if options.proof:
                commands.append(["shake-proof", "0"])
        report["status"] = "running"
        for command in commands:
            print("Measuring " + " ".join(command), flush=True)
            record = measure(binary, command, environment, options.timeout, options.memory_mib)
            report["measurements"].append(record)
            save()
            if record.get("error") or record["exit_code"]:
                raise RuntimeError("Measurement failed; see JSON report")
        report["status"] = "complete"
    except Exception as error:
        report["status"] = "failed"
        report["error"] = str(error)
    finally:
        after = {str(path.relative_to(ROOT)): digest(path) for path in PROTECTED}
        report["protected_files_after"] = after
        report["protected_files_unchanged"] = after == before
        report["source_sha256_after"] = source_hashes()
        report["experiment_sources_unchanged"] = (
            report["source_sha256_after"] == report["source_sha256"])
        if after != before:
            report["status"] = "failed"
            report["error"] = "Protected baseline files changed during measurements"
        if not report["experiment_sources_unchanged"]:
            report["status"] = "failed"
            report["error"] = "Experiment sources changed during measurements"
        save()
    print(f"Report: {report_path} ({report['status']})", flush=True)
    return 0 if report["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
