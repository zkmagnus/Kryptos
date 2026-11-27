"""Check isolated backend reconstruction without compiling or running proofs."""

from __future__ import annotations

import difflib
from contextlib import redirect_stderr
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "benchmarks" / "halo2-buffer-validation" / "run.py"
SPEC = importlib.util.spec_from_file_location("halo2_buffer_runner", SCRIPT)
runner = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(runner)
setup = runner.load_helper("halo2_runner_dependency_setup", ROOT / "scripts" / "setup_dependencies.py")


class Halo2BufferRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kryptos-halo2-runner-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "Kryptos"
        self.root.mkdir()
        self.dependency = self.base / "dependency"
        self.source = self.dependency / "registry" / "halo2_proofs"
        self.source.mkdir(parents=True)
        self.root_patch = mock.patch.object(runner, "ROOT", self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    @staticmethod
    def snapshot(directory):
        return {
            str(path.relative_to(directory)): (
                path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns,
            )
            for path in directory.rglob("*") if path.is_file()
        }

    def fixture(self):
        manifest = b'[package]\nname = "halo2_proofs"\nversion = "0.3.5"\n'
        source_name = "registry/halo2_proofs/src/lib.rs"
        checksum_name = "registry/halo2_proofs/.cargo-checksum.json"
        before_source = b"pub fn storage_mode() -> bool { false }\n"
        after_source = b"pub fn storage_mode() -> bool { true }\n"

        def checksum(source):
            return (json.dumps({"files": {
                "Cargo.toml": hashlib.sha256(manifest).hexdigest(),
                "src/lib.rs": hashlib.sha256(source).hexdigest(),
            }, "package": "synthetic fixture"}, sort_keys=True) + "\n").encode("ascii")

        before = {source_name: before_source, checksum_name: checksum(before_source)}
        after = {source_name: after_source, checksum_name: checksum(after_source)}
        (self.source / "Cargo.toml").write_bytes(manifest)
        for name, content in before.items():
            path = self.dependency / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        payload = "".join(
            "".join(difflib.unified_diff(
                before[name].decode("ascii").splitlines(keepends=True),
                after[name].decode("ascii").splitlines(keepends=True),
                fromfile=f"a/{name}", tofile=f"b/{name}",
            ))
            for name in before
        ).encode("ascii")
        patch = self.root / "patches" / f"{setup.HALO2_OVERLAY}.patch"
        patch.parent.mkdir()
        patch.write_bytes(payload)
        metadata = {"package": {"name": "halo2_proofs", "version": "0.3.5"},
                    "patch_sha256": hashlib.sha256(payload).hexdigest(), "files": {
                        name: {"before_sha256": hashlib.sha256(before[name]).hexdigest(),
                               "after_sha256": hashlib.sha256(after[name]).hexdigest()}
                        for name in before
                    }}
        patch.with_suffix(".json").write_text(json.dumps(metadata), encoding="ascii")
        return before, after

    def assert_reconstruction(self, work):
        before = self.snapshot(self.dependency)
        packages = runner.stage_sources(work, self.dependency, setup)
        self.assertEqual(set(packages), {"baseline", "optimized"})
        metadata_path = self.root / "patches" / f"{setup.HALO2_OVERLAY}.json"
        metadata = json.loads(metadata_path.read_text(encoding="ascii"))
        for backend, package in packages.items():
            runner.verify_vendor(package)
            state = "before_sha256" if backend == "baseline" else "after_sha256"
            for name, hashes in metadata["files"].items():
                self.assertEqual(runner.sha256(work / "sources" / backend / name), hashes[state])
        self.assertEqual(self.snapshot(self.dependency), before)
        return packages

    def test_reconstructs_both_backends_from_each_installed_state_without_source_writes(self):
        self.fixture()
        self.assert_reconstruction(self.base / "baseline-installed")
        self.assertTrue(setup.apply_halo2_overlay(
            self.root, self.dependency, {setup.HALO2_PACKAGE}, check=False,
        ))
        self.assert_reconstruction(self.base / "optimized-installed")

    def test_actual_repository_patch_reconstructs_both_installed_states(self):
        actual_source = ROOT.parent / "dependency" / "registry" / "halo2_proofs"
        if not actual_source.is_dir():
            self.skipTest("The pinned sibling Halo2 package is not available")
        shutil.copytree(actual_source, self.source, dirs_exist_ok=True, symlinks=True)
        (self.root / "patches").mkdir()
        for suffix in ("patch", "json"):
            name = f"{setup.HALO2_OVERLAY}.{suffix}"
            shutil.copy2(ROOT / "patches" / name, self.root / "patches" / name)
        metadata_path = self.root / "patches" / f"{setup.HALO2_OVERLAY}.json"
        metadata = json.loads(metadata_path.read_text(encoding="ascii"))
        checksum_name = "registry/halo2_proofs/.cargo-checksum.json"
        checksum_hash = runner.sha256(self.dependency / checksum_name)
        if checksum_hash == metadata["files"][checksum_name]["after_sha256"]:
            setup.git("init", "--quiet", str(self.dependency))
            setup.git("apply", "--reverse", str(metadata_path.with_suffix(".patch")), cwd=self.dependency)
        self.assert_reconstruction(self.base / "actual-baseline-installed")
        self.assertTrue(setup.apply_halo2_overlay(
            self.root, self.dependency, {setup.HALO2_PACKAGE}, check=False,
        ))
        self.assert_reconstruction(self.base / "actual-optimized-installed")

    def test_rejects_mixed_and_unknown_states_before_staging(self):
        _, after = self.fixture()
        source_name = "registry/halo2_proofs/src/lib.rs"
        source = self.dependency / source_name
        for content, message in ((after[source_name], "partially applied"),
                                 (b"// unknown source\n", "Unrecognized vendor overlay state")):
            with self.subTest(content=content):
                source.write_bytes(content)
                before = self.snapshot(self.dependency)
                work = self.base / "rejected"
                with self.assertRaisesRegex(RuntimeError, message):
                    runner.stage_sources(work, self.dependency, setup)
                self.assertFalse(work.exists())
                self.assertEqual(self.snapshot(self.dependency), before)

    def test_rejects_invalid_payload_and_unrelated_modified_vendor_files(self):
        self.fixture()
        patch = self.root / "patches" / f"{setup.HALO2_OVERLAY}.patch"
        original = patch.read_bytes()
        patch.write_bytes(original + b"\nunknown payload\n")
        with self.assertRaisesRegex(RuntimeError, "payload checksum mismatch"):
            runner.stage_sources(self.base / "rejected", self.dependency, setup)
        patch.write_bytes(original)
        with (self.source / "Cargo.toml").open("ab") as stream:
            stream.write(b"\n# unreviewed change\n")
        with self.assertRaisesRegex(RuntimeError, "Vendor checksum mismatch"):
            runner.stage_sources(self.base / "rejected", self.dependency, setup)
        self.assertFalse((self.base / "rejected").exists())

    def test_vendor_verifier_rejects_extra_files_and_symlinks(self):
        self.fixture()
        runner.verify_vendor(self.source)
        extra = self.source / "unmanifested.txt"
        extra.write_bytes(b"extra\n")
        with self.assertRaisesRegex(RuntimeError, "Unmanifested or missing"):
            runner.verify_vendor(self.source)
        extra.unlink()
        source = self.source / "src" / "lib.rs"
        external = self.base / "external.rs"
        external.write_bytes(source.read_bytes())
        source.unlink()
        try:
            source.symlink_to(external)
        except (NotImplementedError, OSError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        with self.assertRaisesRegex(RuntimeError, "Symlinked vendor sources"):
            runner.verify_vendor(self.source)

    def test_vendor_verifier_rejects_traversal_paths(self):
        self.fixture()
        checksum_path = self.source / ".cargo-checksum.json"
        checksums = json.loads(checksum_path.read_text(encoding="ascii"))
        checksums["files"]["../outside.rs"] = "0" * 64
        checksum_path.write_text(json.dumps(checksums), encoding="ascii")
        with self.assertRaisesRegex(RuntimeError, "Invalid vendor checksum path"):
            runner.verify_vendor(self.source)

    def test_cli_refuses_work_directory_inside_dependency_before_writes(self):
        self.fixture()
        work = self.source / "validation-output"
        before = self.snapshot(self.dependency)
        errors = io.StringIO()
        with mock.patch.object(sys, "argv", [
            str(SCRIPT), "--work-dir", str(work), "--dependency", str(self.dependency),
        ]), mock.patch.object(runner, "load_helper", return_value=setup), \
                mock.patch.object(setup, "read_pin", side_effect=AssertionError("Must reject before reading pin")), \
                redirect_stderr(errors):
            with self.assertRaises(SystemExit) as error:
                runner.main()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("must be outside the dependency checkout", errors.getvalue())
        self.assertFalse(work.exists())
        self.assertEqual(self.snapshot(self.dependency), before)


if __name__ == "__main__":
    unittest.main()
