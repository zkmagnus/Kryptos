"""Exercise production-proof readiness and runner guards without a production proof."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "checks" / "check_production_proof.py"
SPEC = importlib.util.spec_from_file_location("production_proof_preflight", SCRIPT)
check = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(check)
SHAPE = {"k": 18, "degree": 9, "actions": 2, "advice": 48, "fixed": 32,
         "instance": 1, "permutation": 52, "lookups": 41}


class ProductionProofPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kryptos-proof-readiness-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    def model(self):
        path = self.base / "model.json"
        path.write_text(json.dumps({"shape": SHAPE, "overlay_sha256": "a" * 64}))
        return path

    @staticmethod
    def ample_capacity():
        return {"effective_available_bytes": 64 * check.GIB,
                "physical_total_bytes": 64 * check.GIB,
                "physical_available_bytes": 64 * check.GIB,
                "swap_total_bytes": 128 * check.GIB, "swap_free_bytes": 128 * check.GIB,
                "cgroup_limits": []}

    def proc_fixture(self, available_gib=60):
        proc, cgroups = self.base / "proc", self.base / "cgroups"
        (proc / "self").mkdir(parents=True)
        (proc / "meminfo").write_text(
            f"MemTotal: {64 * 1024**2} kB\nMemAvailable: {available_gib * 1024**2} kB\n"
            f"SwapTotal: {128 * 1024**2} kB\nSwapFree: {128 * 1024**2} kB\n"
            "HugePages_Total: 0\n",
        )
        (proc / "self" / "cgroup").write_text("0::/parent/leaf\n")
        for group, maximum, used in ((cgroups, "max", 0),
                                     (cgroups / "parent", str(50 * check.GIB), 10 * check.GIB),
                                     (cgroups / "parent/leaf", str(48 * check.GIB), 2 * check.GIB)):
            group.mkdir(parents=True, exist_ok=True)
            (group / "memory.max").write_text(maximum)
            (group / "memory.current").write_text(str(used))
        return proc, cgroups

    def call_main(self, arguments, reports, proof=None):
        output = io.StringIO()
        with mock.patch.object(sys, "argv", [str(SCRIPT), *arguments]), \
                mock.patch.object(check, "preflight", side_effect=reports), \
                mock.patch.object(check, "compile_test", return_value=self.base / "proof-test") as build, \
                mock.patch.object(check, "run_proof", return_value=proof) as run, \
                redirect_stdout(output):
            result = check.main()
        return result, json.loads(output.getvalue()), build, run

    def test_exact_reviewed_polynomial_lower_bound(self):
        buffers = check.retained_buffers(SHAPE)
        self.assertEqual(buffers["base_polynomials"], 971)
        self.assertEqual(buffers["extended_polynomials"], 447)
        self.assertEqual(buffers["base_polynomial_bytes"], 8 * 1024**2)
        self.assertEqual(buffers["extended_polynomial_bytes"], 64 * 1024**2)
        self.assertEqual(buffers["retained_lower_bound_bytes"], 38_143_000_576)
        self.assertEqual(buffers["retained_lower_bound_bytes"] / check.GIB, 35.5234375)
        self.assertEqual(buffers["components"]["permutation_products"], {"base": 16, "extended": 16})
        self.assertEqual(buffers["components"]["permutation_coefficient_clones"],
                         {"base": 16, "extended": 0})

    def test_active_model_uses_restored_pallas_shape(self):
        model = json.loads(check.MODEL.read_text())
        self.assertEqual(model["shape"], {
            "k": 12, "degree": 9, "actions": 2, "advice": 22, "fixed": 25,
            "instance": 1, "permutation": 25, "lookups": 1,
        })
        buffers = check.retained_buffers(model["shape"])
        self.assertEqual(buffers["base_polynomials"], 223)
        self.assertEqual(buffers["extended_polynomials"], 113)
        self.assertEqual(buffers["retained_lower_bound_bytes"], 147_718_144)

    def test_meminfo_requires_every_memory_and_swap_field(self):
        proc, _ = self.proc_fixture()
        values = check.meminfo(proc / "meminfo")
        self.assertEqual(values["MemAvailable"], 60 * check.GIB)
        path = proc / "meminfo"
        original = path.read_text()
        for name in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            with self.subTest(name=name):
                path.write_text("\n".join(line for line in original.splitlines()
                                          if not line.startswith(name + ":")))
                with self.assertRaisesRegex(ValueError, "Missing " + name):
                    check.meminfo(path)

    def test_cgroup_ancestor_limits_override_more_generous_leaf(self):
        proc, cgroups = self.proc_fixture()
        capacity = check.memory_capacity(proc, cgroups)
        self.assertEqual(capacity["effective_available_bytes"], 40 * check.GIB)
        self.assertEqual(len(capacity["cgroup_limits"]), 2)
        self.assertEqual(capacity["swap_free_bytes"], 128 * check.GIB)

    def test_physical_available_memory_can_be_lower_than_cgroups(self):
        proc, cgroups = self.proc_fixture(available_gib=30)
        self.assertEqual(check.memory_capacity(proc, cgroups)["effective_available_bytes"],
                         30 * check.GIB)
        (cgroups / "parent/memory.current").write_text(str(51 * check.GIB))
        self.assertEqual(check.memory_capacity(proc, cgroups)["effective_available_bytes"], 0)

    def test_cgroup_membership_must_be_visible_unified_and_without_traversal(self):
        proc, cgroups = self.proc_fixture()
        for membership in ("1:memory:/parent/leaf\n", "0::/parent/leaf\n0::/\n",
                           "0::/../escape\n", "0::/not-visible\n"):
            with self.subTest(membership=membership):
                (proc / "self/cgroup").write_text(membership)
                with self.assertRaises(ValueError):
                    check.memory_capacity(proc, cgroups)

    def test_preflight_requires_policy_budget_and_physical_reserve(self):
        capacity = self.ample_capacity()
        with mock.patch.object(check, "MODEL", self.model()), \
                mock.patch.object(check, "verify_sources"), \
                mock.patch.object(check.sys, "platform", "linux"), \
                mock.patch.object(check, "memory_capacity", return_value=capacity):
            self.assertEqual(check.preflight(44)["status"], "not_ready")
            self.assertEqual(check.preflight(45)["status"], "ready")
            report = check.preflight(46)
            self.assertEqual(report["required_available_bytes"], 48 * check.GIB)
            capacity["effective_available_bytes"] = 48 * check.GIB - 1
            blocked = check.preflight(46)
            self.assertEqual(blocked["status"], "not_ready")
            self.assertTrue(any("swap is not credited" in reason for reason in blocked["blockers"]))

    def test_source_and_cgroup_errors_are_reported_as_blockers(self):
        with mock.patch.object(check, "MODEL", self.model()), \
                mock.patch.object(check.sys, "platform", "linux"), \
                mock.patch.object(check, "verify_sources", side_effect=ValueError("source drift")), \
                mock.patch.object(check, "memory_capacity", side_effect=ValueError("hidden cgroup")):
            report = check.preflight(46)
        self.assertEqual(report["status"], "not_ready")
        self.assertIn("source drift", report["blockers"])
        self.assertIn("hidden cgroup", report["blockers"])

    def test_inherited_hard_address_space_limit_blocks_an_ample_memory_host(self):
        with mock.patch.object(check, "MODEL", self.model()), \
                mock.patch.object(check, "verify_sources"), \
                mock.patch.object(check.sys, "platform", "linux"), \
                mock.patch.object(check, "memory_capacity", return_value=self.ample_capacity()), \
                mock.patch.object(check.resource, "getrlimit", return_value=
                                  (32 * check.GIB, 32 * check.GIB)) as limits:
            report = check.preflight(46)
            self.assertEqual(report["status"], "not_ready")
            self.assertEqual(report["address_space_hard_limit_bytes"], 32 * check.GIB)
            self.assertEqual(len(report["blockers"]), 1)
            self.assertIn("Inherited hard address-space limit", report["blockers"][0])
            limits.return_value = (46 * check.GIB, 46 * check.GIB)
            self.assertEqual(check.preflight(46)["status"], "ready")
            self.assertEqual(report["runner_sha256"], check.sha256(SCRIPT))

    def test_vendor_verifier_runtime_error_is_a_readiness_blocker(self):
        with mock.patch.object(check, "MODEL", self.model()), \
                mock.patch.object(check.sys, "platform", "linux"), \
                mock.patch.object(check, "verify_sources", side_effect=RuntimeError("vendor drift")), \
                mock.patch.object(check, "memory_capacity", return_value=self.ample_capacity()):
            report = check.preflight(46)
        self.assertEqual(report["status"], "not_ready")
        self.assertIn("vendor drift", report["blockers"])

    def test_non_linux_preflight_cannot_approve_execution(self):
        with mock.patch.object(check, "MODEL", self.model()), \
                mock.patch.object(check.sys, "platform", "darwin"), \
                mock.patch.object(check, "verify_sources"), \
                mock.patch.object(check, "memory_capacity") as capacity:
            report = check.preflight(46)
        self.assertEqual(report["status"], "not_ready")
        capacity.assert_not_called()

    def test_low_memory_run_never_builds_or_starts_proof(self):
        work = self.base / "blocked"
        result, report, build, run = self.call_main(
            ["--run", "--work-dir", str(work)],
            [{"status": "not_ready", "blockers": ["insufficient memory"]}],
        )
        self.assertEqual(result, 2)
        self.assertEqual(report["status"], "not_ready")
        self.assertEqual(json.loads((work / "validation.json").read_text()), report)
        build.assert_not_called()
        run.assert_not_called()
        self.assertFalse((work / "build.log").exists())

    def test_ready_dry_run_does_not_build_and_returns_zero(self):
        result, report, build, run = self.call_main([], [{"status": "ready"}])
        self.assertEqual(result, 0)
        self.assertEqual(report["status"], "ready")
        build.assert_not_called()
        run.assert_not_called()

    def test_memory_is_checked_again_after_compilation(self):
        result, report, build, run = self.call_main(
            ["--run", "--work-dir", str(self.base / "became-busy")],
            [{"status": "ready"}, {"status": "not_ready"}],
        )
        self.assertEqual(result, 2)
        self.assertEqual(report["status"], "not_ready_after_build")
        build.assert_called_once()
        run.assert_not_called()

    def test_completed_runs_return_exit_code_matching_result(self):
        for index, (status, code) in enumerate((("passed", 0), ("failed", 1),
                ("semantic_checks_passed_but_test_failed", 1))):
            with self.subTest(status=status):
                result, report, build, run = self.call_main(
                    ["--run", "--work-dir", str(self.base / f"completed-{index}")],
                    [{"status": "ready"}, {"status": "ready"}], {"status": status},
                )
                self.assertEqual(result, code)
                self.assertEqual(report["status"], status)
                build.assert_called_once()
                run.assert_called_once()

    def test_cli_refuses_existing_and_dependency_work_directories(self):
        for path in (self.base, ROOT.parent / "dependency/production-proof-output"):
            with self.subTest(path=path), \
                    mock.patch.object(sys, "argv", [str(SCRIPT), "--work-dir", str(path)]), \
                    mock.patch.object(check, "preflight") as run, redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    check.main()
                self.assertEqual(error.exception.code, 2)
                run.assert_not_called()

    @staticmethod
    def artifact(executable, name="prove", test=True):
        return {"reason": "compiler-artifact", "executable": executable,
                "target": {"name": name}, "profile": {"test": test}}

    def test_compile_selects_exactly_one_test_artifact_and_isolates_target(self):
        expected = self.base / "target/debug/prove"
        events = [self.artifact(None), self.artifact("/not-a-test", test=False),
                  self.artifact("/other-target", name="unrelated"),
                  self.artifact(str(expected)), {"reason": "build-finished", "success": True}]
        output = "\n".join(map(json.dumps, events))
        with mock.patch.object(check.subprocess, "run", return_value=
                               subprocess.CompletedProcess([], 0, output)) as build:
            binary = check.compile_test(self.base)
        self.assertEqual(binary, expected)
        command = build.call_args.args[0]
        self.assertIn("--no-run", command)
        self.assertIn("--locked", command)
        self.assertIn("--offline", command)
        self.assertEqual(command[command.index("--target-dir") + 1], str(self.base / "target"))
        self.assertEqual(build.call_args.kwargs["env"]["CARGO_BUILD_JOBS"], "2")
        self.assertEqual((self.base / "build-artifacts.jsonl").read_text(), output)

    def test_compile_rejects_missing_ambiguous_and_failed_artifacts(self):
        for events, code in (([], 0), ([self.artifact("/one"), self.artifact("/two")], 0),
                             ([self.artifact("/one")], 101), ([self.artifact("/outside")], 0)):
            with self.subTest(events=events, code=code), \
                    mock.patch.object(check.subprocess, "run", return_value=
                        subprocess.CompletedProcess([], code, "\n".join(map(json.dumps, events)))):
                with self.assertRaises(RuntimeError):
                    check.compile_test(self.base)

    def test_compile_accepts_an_isolated_intermediate_build_artifact(self):
        expected = self.base / "build/debug/build/circuit/hash/out/prove-hash"
        output = json.dumps(self.artifact(str(expected)))
        with mock.patch.object(check.subprocess, "run", return_value=
                               subprocess.CompletedProcess([], 0, output)):
            self.assertEqual(check.compile_test(self.base), expected)


class ProductionProofSourceBindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kryptos-proof-source-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "Kryptos"
        self.model = json.loads(check.MODEL.read_text())
        source = ROOT.parent / "dependency/registry/halo2_proofs"
        if not source.is_dir():
            self.skipTest("The pinned sibling Halo2 package is unavailable")
        for crate in ("circuit", "crypto", "proof-types"):
            shutil.copytree(ROOT / f"crates/{crate}/src", self.root / f"crates/{crate}/src")
        for name in self.model.get("critical_files_sha256", {}):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        patch = "patches/halo2-proofs-borrowed-evaluator"
        for suffix in (".patch", ".json"):
            target = self.root / (patch + suffix)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / (patch + suffix), target)
        helper = "scripts/benchmarks/halo2-buffer-validation/run.py"
        target = self.root / helper
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / helper, target)
        self.vendor = self.base / "dependency/registry/halo2_proofs"
        shutil.copytree(source, self.vendor, symlinks=True)

    def test_accepts_exact_sources_without_writes(self):
        before = {path: (path.read_bytes(), path.stat().st_mtime_ns)
                  for path in self.base.rglob("*") if path.is_file()}
        check.verify_sources(self.root, self.model)
        after = {path: (path.read_bytes(), path.stat().st_mtime_ns)
                 for path in self.base.rglob("*") if path.is_file()}
        self.assertEqual(before, after)

    def test_circuit_crypto_or_proof_type_source_drift_blocks_execution(self):
        for crate in ("circuit", "crypto", "proof-types"):
            path = self.root / f"crates/{crate}/src/lib.rs"
            before = path.read_bytes()
            with self.subTest(crate=crate):
                path.write_bytes(before + b"\n// changed source fixture\n")
                with self.assertRaises((ValueError, RuntimeError)):
                    check.verify_sources(self.root, self.model)
            path.write_bytes(before)

    def test_validation_fixture_and_manifest_drift_blocks_execution(self):
        for name in ("crates/circuit/tests/prove.rs", "Cargo.lock", "DEPENDENCY_REV"):
            path = self.root / name
            before = path.read_bytes()
            with self.subTest(name=name):
                path.write_bytes(before + b"\nchanged fixture\n")
                with self.assertRaises((ValueError, RuntimeError)):
                    check.verify_sources(self.root, self.model)
            path.write_bytes(before)

    def test_missing_or_modified_installed_overlay_is_rejected(self):
        path = self.vendor / "src/poly/evaluator.rs"
        path.unlink()
        with self.assertRaises((OSError, ValueError, RuntimeError)):
            check.verify_sources(self.root, self.model)

    def test_metadata_cannot_disable_installed_overlay_checks(self):
        path = self.root / "patches/halo2-proofs-borrowed-evaluator.json"
        metadata = json.loads(path.read_text())
        metadata["files"] = {}
        path.write_text(json.dumps(metadata))
        with self.assertRaises((ValueError, RuntimeError)):
            check.verify_sources(self.root, self.model)

    def test_unpatched_vendor_sources_are_bound_too(self):
        path = self.vendor / "src/poly/domain.rs"
        path.write_bytes(path.read_bytes() + b"\n// changed domain fixture\n")
        with self.assertRaises((ValueError, RuntimeError)):
            check.verify_sources(self.root, self.model)


@unittest.skipUnless(sys.platform == "linux", "Guarded process fixtures use Linux /proc")
class ProductionProofProcessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kryptos-proof-process-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)

    @staticmethod
    def success_output():
        return (f"running 1 test\nverifying key vector: {'1' * 64}\n"
                f"proof vector: {'2' * 64}\n{check.MARKER}\n"
                f"test {check.TEST} ... ok\n\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n")

    def run_dummy(self, output, exit_code=0):
        index = len(list(self.base.glob("run-*")))
        work = self.base / f"run-{index}"
        work.mkdir()
        binary = work / "synthetic-test"
        binary.write_text(f"#!{sys.executable}\nimport os,resource,sys\n"
                          f"assert sys.argv[1:] == ['--exact',{check.TEST!r},'--nocapture','--test-threads=1']\n"
                          "assert os.environ['RAYON_NUM_THREADS'] == '2'\n"
                          f"assert 0 < resource.getrlimit(resource.RLIMIT_AS)[0] <= {check.GIB}\n"
                          f"sys.stdout.write({output!r})\nsys.exit({exit_code})\n")
        binary.chmod(0o755)
        pause = time.sleep
        with mock.patch.object(check, "memory_capacity", return_value=
                               {"effective_available_bytes": 64 * check.GIB}), \
                mock.patch.object(check.time, "sleep", side_effect=lambda _: pause(0.01)):
            return check.run_proof(binary, work, check.GIB, 2, 20)

    def test_success_requires_exact_execution_evidence_and_candidates(self):
        result = self.run_dummy(self.success_output())
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["semantic_checks_passed"])
        self.assertEqual(result["candidate_digests"], {"vk": "1" * 64, "proof": "2" * 64})
        self.assertIsNone(result["stop_reason"])

    def test_marker_only_zero_tests_and_incomplete_evidence_cannot_pass(self):
        success = self.success_output()
        outputs = [check.MARKER + "\n", success.replace("running 1 test", "running 0 tests"),
                   success.replace("1 passed; 0 failed", "0 passed; 0 failed"),
                   success.replace(check.MARKER + "\n", ""),
                   success.replace("proof vector: " + "2" * 64 + "\n", ""),
                   success.replace("verifying key vector: " + "1" * 64 + "\n", ""),
                   success.replace("proof vector: " + "2" * 64, "proof vector: invalid")]
        for output in outputs:
            with self.subTest(output=output):
                self.assertNotEqual(self.run_dummy(output)["status"], "passed")

    def test_semantic_completion_does_not_hide_pin_test_failure(self):
        output = self.success_output().replace("... ok", "... FAILED").replace(
            "test result: ok. 1 passed; 0 failed", "test result: FAILED. 0 passed; 1 failed")
        result = self.run_dummy(output, 101)
        self.assertEqual(result["status"], "semantic_checks_passed_but_test_failed")
        self.assertEqual(result["exit_code"], 101)
        self.assertTrue(result["semantic_checks_passed"])

    def test_timeout_and_memory_reserve_stop_the_harmless_child(self):
        for reason, timeout, available in (("timeout", 0, 64 * check.GIB),
                ("host_or_cgroup_memory_reserve", 20, 0)):
            with self.subTest(reason=reason):
                work = self.base / reason
                work.mkdir()
                binary = work / "sleep-fixture"
                binary.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(10)\n")
                binary.chmod(0o755)
                with mock.patch.object(check, "memory_capacity", return_value=
                                       {"effective_available_bytes": available}):
                    result = check.run_proof(binary, work, check.GIB, 2, timeout)
                self.assertEqual(result["status"], "failed")
                self.assertEqual(result["stop_reason"], reason)
                self.assertNotEqual(result["exit_code"], 0)
                self.assertFalse(result["semantic_checks_passed"])


if __name__ == "__main__":
    unittest.main()
