"""Exercise checkout safety and layout preparation using local fixture repos."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "setup_dependencies.py"
SPEC = importlib.util.spec_from_file_location("setup_dependencies", SCRIPT)
setup = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(setup)


class SetupDependenciesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kryptos-dependency-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "Kryptos"
        self.root.mkdir()
        self.dependency = self.base / "dependency"
        self.environment = mock.patch.dict(
            os.environ, {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.hooks = self.base / "empty-hooks"
        self.hooks.mkdir()
        (self.root / "Cargo.lock").write_text(
            'version = 4\n\n'
            '[[package]]\nname = "alpha"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "alpha"\nversion = "2.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "beta"\nversion = "3.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
            '[[package]]\nname = "randomx-bindings-sys"\nversion = "0.1.5"\n',
            encoding="utf-8",
        )

    def git(self, directory, *arguments):
        result = subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={self.hooks}",
             "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-C", str(directory), *arguments],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        return result.stdout.strip()

    def package(self, directory, name, version):
        (directory / "src").mkdir(parents=True)
        (directory / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "{version}"\n', encoding="utf-8",
        )
        source = b"pub fn fixture() {}\n"
        (directory / "src" / "lib.rs").write_bytes(source)
        (directory / "LICENSE").write_text("Fixture license\n", encoding="utf-8")
        (directory / ".cargo-checksum.json").write_text(
            json.dumps({"files": {"src/lib.rs": hashlib.sha256(source).hexdigest()}, "package": "0" * 64}),
            encoding="utf-8",
        )

    def make_legacy(self, directory=None):
        directory = directory or self.dependency
        directory.mkdir()
        self.git(directory, "init", "--initial-branch=main")
        self.package(directory / "alpha", "alpha", "1.0.0")
        self.package(directory / "alpha-2.0.0", "alpha", "2.0.0")
        self.package(directory / "beta", "beta", "3.0.0")
        self.package(directory / "randomx-bindings-sys", "randomx-bindings-sys", "0.1.5")
        (directory / "README.md").write_text("Fixture snapshot\n", encoding="utf-8")
        self.git(directory, "add", "-A")
        self.git(directory, "commit", "-m", "Fixture snapshot")
        revision = self.git(directory, "rev-parse", "HEAD")
        (self.root / "DEPENDENCY_REV").write_text(revision + "\n", encoding="ascii")
        return revision

    def prepare(self, **kwargs):
        return setup.prepare(root=self.root, dependency=self.dependency, **kwargs)

    @staticmethod
    def snapshot(directory):
        return {
            str(path.relative_to(directory)): (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
            for path in directory.rglob("*") if path.is_file()
        }

    def test_fresh_local_clone_checks_out_pin_on_named_branch_and_normalizes(self):
        origin = self.base / "origin"
        revision = self.make_legacy(origin)
        result = self.prepare(origin=str(origin))
        self.assertTrue(result["cloned"])
        self.assertTrue(result["normalized"])
        self.assertEqual(result["registry_packages"], 3)
        self.assertEqual(self.git(self.dependency, "rev-parse", "HEAD"), revision)
        self.assertEqual(self.git(self.dependency, "branch", "--show-current"), "kryptos-snapshot")
        self.assertEqual(self.git(self.dependency, "config", "--get", "core.autocrlf"), "false")
        self.assertEqual(self.git(self.dependency, "config", "--get", "core.eol"), "lf")
        self.assertTrue((self.dependency / ".git").is_dir())
        self.assertTrue((self.dependency / "patches/randomx-bindings-sys/Cargo.toml").is_file())

    def test_legacy_move_retains_every_package_file_and_local_edit(self):
        revision = self.make_legacy()
        edited = self.dependency / "alpha/src/lib.rs"
        edited.write_text("pub fn locally_changed() {}\n", encoding="utf-8")
        edited.chmod(0o755)
        (self.dependency / "beta/local-note.txt").write_text("Keep local work\n", encoding="utf-8")
        before = self.snapshot(self.dependency)
        result = self.prepare()
        self.assertTrue(result["normalized"])
        self.assertEqual(self.git(self.dependency, "rev-parse", "HEAD"), revision)
        for name, data in before.items():
            if name.startswith(".git/") or name == "README.md":
                continue
            group = "patches" if name.startswith("randomx-bindings-sys/") else "registry"
            moved = self.dependency / group / name
            self.assertEqual((moved.read_bytes(), moved.stat().st_mode, moved.stat().st_mtime_ns), data)

    def test_grouped_dirty_checkout_is_left_completely_untouched(self):
        self.make_legacy()
        self.prepare()
        (self.dependency / "registry/alpha/src/lib.rs").write_text("// local edit\n", encoding="utf-8")
        (self.dependency / "untracked-note.txt").write_text("local note\n", encoding="utf-8")
        before = self.snapshot(self.dependency)
        result = self.prepare()
        self.assertFalse(result["normalized"])
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_check_is_offline_and_read_only_for_prepared_checkout(self):
        self.make_legacy()
        self.prepare()
        before = self.snapshot(self.dependency)
        real_git = setup.git
        with mock.patch.object(setup, "git", wraps=real_git) as calls:
            result = self.prepare(check=True)
        self.assertEqual(result["registry_packages"], 3)
        self.assertEqual(self.snapshot(self.dependency), before)
        for call in calls.call_args_list:
            self.assertNotIn(call.args[0], {"clone", "fetch", "switch", "checkout", "reset", "add", "commit"})

    def test_check_rejects_legacy_layout_without_mutation(self):
        self.make_legacy()
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "legacy flat layout"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "registry").exists())

    def test_check_missing_checkout_never_clones(self):
        origin = self.base / "origin"
        self.make_legacy(origin)
        with mock.patch.object(setup, "git", side_effect=AssertionError("No Git command needed")):
            with self.assertRaisesRegex(setup.SetupError, "checkout is missing"):
                self.prepare(check=True)
        self.assertFalse(self.dependency.exists())

    def test_mismatched_revision_rejected_without_mutation(self):
        self.make_legacy()
        (self.dependency / "README.md").write_text("Second snapshot\n", encoding="utf-8")
        self.git(self.dependency, "add", "README.md")
        self.git(self.dependency, "commit", "-m", "Second snapshot")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "DEPENDENCY_REV requires"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_update_refuses_dirty_checkout(self):
        self.make_legacy()
        (self.dependency / "README.md").write_text("Second snapshot\n", encoding="utf-8")
        self.git(self.dependency, "add", "README.md")
        self.git(self.dependency, "commit", "-m", "Second snapshot")
        (self.dependency / "alpha/src/lib.rs").write_text("// uncommitted\n", encoding="utf-8")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "will not overwrite"):
            self.prepare(update=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_update_switches_clean_checkout_without_resetting_existing_branch(self):
        required = self.make_legacy()
        (self.dependency / "README.md").write_text("Second snapshot\n", encoding="utf-8")
        self.git(self.dependency, "add", "README.md")
        self.git(self.dependency, "commit", "-m", "Second snapshot")
        second = self.git(self.dependency, "rev-parse", "main")
        result = self.prepare(update=True)
        self.assertTrue(result["updated"])
        self.assertEqual(self.git(self.dependency, "rev-parse", "HEAD"), required)
        self.assertEqual(self.git(self.dependency, "rev-parse", "main"), second)

    def test_mixed_layout_fails_before_mutation(self):
        self.make_legacy()
        (self.dependency / "registry").mkdir()
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "Ambiguous dependency layout"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_package_version_mismatch_fails_before_relocation(self):
        self.make_legacy()
        (self.dependency / "alpha/Cargo.toml").write_text(
            '[package]\nname = "alpha"\nversion = "9.0.0"\n', encoding="utf-8",
        )
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "do not match Cargo.lock"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "registry").exists())

    def test_duplicate_identity_fails_before_relocation(self):
        self.make_legacy()
        shutil.copytree(self.dependency / "alpha", self.dependency / "duplicate-alpha")
        with self.assertRaisesRegex(setup.SetupError, "Duplicate registry package"):
            self.prepare()
        self.assertFalse((self.dependency / "registry").exists())

    def test_missing_checksum_metadata_fails_before_relocation(self):
        self.make_legacy()
        (self.dependency / "alpha/.cargo-checksum.json").unlink()
        with self.assertRaisesRegex(setup.SetupError, "Missing Cargo vendor checksum"):
            self.prepare()
        self.assertFalse((self.dependency / "registry").exists())

    def test_cli_check_detects_root_and_sibling_from_script_location(self):
        self.make_legacy()
        self.prepare()
        scripts = self.root / "scripts"
        scripts.mkdir()
        shutil.copy2(SCRIPT, scripts / "setup_dependencies.py")
        before = self.snapshot(self.dependency)
        result = subprocess.run(
            [sys.executable, str(scripts / "setup_dependencies.py"), "--check"],
            cwd=self.base, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3 registry packages and 1 local patch", result.stdout)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_malformed_pin_rejected_before_any_git_action(self):
        (self.root / "DEPENDENCY_REV").write_text("main\n", encoding="ascii")
        with mock.patch.object(setup, "git", side_effect=AssertionError("No Git command needed")):
            with self.assertRaisesRegex(setup.SetupError, "40-character"):
                self.prepare()
        self.assertFalse(self.dependency.exists())


if __name__ == "__main__":
    unittest.main()
