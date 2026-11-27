"""Exercise checkout safety and layout preparation using local fixture repos."""

from __future__ import annotations

import difflib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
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

    def make_registry_addition(self, *, name="gamma", version="1.2.3", extra=(), identity=None):
        """Create a locally served crate and matching supplementary/lock pins."""
        prefix = f"{name}-{version}"
        archive = io.BytesIO()
        actual_name, actual_version = identity or (name, version)
        files = [
            (f"{prefix}/Cargo.toml", f'[package]\nname = "{actual_name}"\nversion = "{actual_version}"\n'.encode()),
            (f"{prefix}/src/lib.rs", b"pub fn downloaded_fixture() {}\n"),
            (f"{prefix}/LICENSE", b"Fixture archive license\n"),
        ]
        with tarfile.open(fileobj=archive, mode="w:gz") as stream:
            for path, payload in files:
                member = tarfile.TarInfo(path)
                member.size, member.mode = len(payload), 0o644
                stream.addfile(member, io.BytesIO(payload))
            for path, kind in extra:
                member = tarfile.TarInfo(path)
                member.type, member.linkname = kind, "../../outside"
                stream.addfile(member, io.BytesIO())
        payload = archive.getvalue()
        checksum = hashlib.sha256(payload).hexdigest()
        with (self.root / "Cargo.lock").open("a", encoding="utf-8") as stream:
            stream.write(
                f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                f'source = "{setup.CRATES_IO_SOURCE}"\nchecksum = "{checksum}"\n',
            )
        path = self.root / "patches" / setup.REGISTRY_ADDITIONS
        path.parent.mkdir(exist_ok=True)
        metadata = json.loads(path.read_text()) if path.exists() else {"version": 1, "packages": []}
        metadata["packages"].append({"name": name, "version": version, "archive_sha256": checksum})
        path.write_text(json.dumps(metadata), encoding="utf-8")
        return payload

    def make_halo2_overlay(self):
        self.make_legacy()
        with (self.root / "Cargo.lock").open("a", encoding="utf-8") as stream:
            stream.write(
                '\n[[package]]\nname = "halo2_proofs"\nversion = "0.3.5"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
            )
        self.package(self.dependency / "halo2_proofs", "halo2_proofs", "0.3.5")
        self.git(self.dependency, "add", "-A")
        self.git(self.dependency, "commit", "-m", "Fixture Halo2 package")
        revision = self.git(self.dependency, "rev-parse", "HEAD")
        (self.root / "DEPENDENCY_REV").write_text(revision + "\n", encoding="ascii")
        expected_registry, expected_patch = setup.expected_packages(self.root)
        setup.validate_layout(self.dependency, expected_registry, expected_patch, check=False)

        source_name = "registry/halo2_proofs/src/lib.rs"
        checksum_name = "registry/halo2_proofs/.cargo-checksum.json"
        source = self.dependency / source_name
        checksum = self.dependency / checksum_name
        before = {source_name: source.read_bytes(), checksum_name: checksum.read_bytes()}
        changed_source = b"pub fn fixture() { let _borrowed = true; }\n"
        changed_checksum = json.loads(before[checksum_name])
        changed_checksum["files"]["src/lib.rs"] = hashlib.sha256(changed_source).hexdigest()
        after = {
            source_name: changed_source,
            checksum_name: json.dumps(changed_checksum).encode("utf-8"),
        }
        # Real vendor checksum metadata need not end in a newline. Use explicit
        # no-newline markers so this fixture also exercises that patch format.
        hunks = []
        for name in before:
            changes = difflib.unified_diff(
                before[name].decode().splitlines(keepends=True),
                after[name].decode().splitlines(keepends=True),
                fromfile=f"a/{name}", tofile=f"b/{name}",
            )
            for line in changes:
                hunks.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
        patch = self.root / "patches" / f"{setup.HALO2_OVERLAY}.patch"
        patch.parent.mkdir()
        patch.write_text("".join(hunks), encoding="utf-8")
        metadata = {
            "package": {"name": "halo2_proofs", "version": "0.3.5"},
            "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
            "files": {
                name: {
                    "before_sha256": hashlib.sha256(before[name]).hexdigest(),
                    "after_sha256": hashlib.sha256(after[name]).hexdigest(),
                }
                for name in before
            },
        }
        metadata_path = patch.with_suffix(".json")
        metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
        return {
            "source": source, "checksum": checksum, "patch": patch,
            "metadata": metadata_path, "before": before, "after": after,
        }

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

    def test_halo2_overlay_applies_complete_reviewed_patch_and_keeps_pins(self):
        overlay = self.make_halo2_overlay()
        pins = {name: (self.root / name).read_bytes() for name in ("DEPENDENCY_REV", "Cargo.lock")}
        result = self.prepare()
        self.assertTrue(result["overlay_applied"])
        self.assertEqual(result["source_overlays"], 1)
        for name, data in overlay["after"].items():
            self.assertEqual((self.dependency / name).read_bytes(), data)
        for name, data in pins.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        before_check = self.snapshot(self.dependency)
        self.assertFalse(self.prepare(check=True)["overlay_applied"])
        self.assertEqual(self.snapshot(self.dependency), before_check)

    def test_halo2_overlay_prepared_checkout_is_idempotent(self):
        self.make_halo2_overlay()
        self.prepare()
        before = self.snapshot(self.dependency)
        self.assertFalse(self.prepare()["overlay_applied"])
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_check_rejects_unapplied_patch_without_writes(self):
        self.make_halo2_overlay()
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "overlay is not applied"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_refuses_unrecognized_local_modifications(self):
        overlay = self.make_halo2_overlay()
        overlay["source"].write_bytes(b"// Keep this local change\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "unrecognized local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_refuses_mixed_states_without_writes(self):
        overlay = self.make_halo2_overlay()
        overlay["source"].write_bytes(overlay["after"]["registry/halo2_proofs/src/lib.rs"])
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "partially applied"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_rejects_altered_payload_before_writes(self):
        overlay = self.make_halo2_overlay()
        with overlay["patch"].open("ab") as stream:
            stream.write(b"\nAltered payload\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "payload checksum"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_rejects_incorrect_output_hash_before_writes(self):
        overlay = self.make_halo2_overlay()
        metadata = json.loads(overlay["metadata"].read_text(encoding="utf-8"))
        metadata["files"]["registry/halo2_proofs/src/lib.rs"]["after_sha256"] = "0" * 64
        overlay["metadata"].write_text(json.dumps(metadata), encoding="utf-8")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "preflight checksum mismatch"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_scratch_inside_checkout_is_isolated_and_removed(self):
        overlay = self.make_halo2_overlay()
        original_temporary_directory = tempfile.TemporaryDirectory
        with mock.patch.object(
            setup.tempfile, "TemporaryDirectory",
            side_effect=lambda **kwargs: original_temporary_directory(dir=self.dependency, **kwargs),
        ):
            self.assertTrue(self.prepare()["overlay_applied"])
        for name, data in overlay["after"].items():
            self.assertEqual((self.dependency / name).read_bytes(), data)
        self.assertFalse(list(self.dependency.glob("kryptos-halo2-overlay-*")))

    def test_halo2_overlay_preserves_unrelated_edits_and_untracked_files(self):
        self.make_halo2_overlay()
        unrelated = [
            self.dependency / "registry/halo2_proofs/LICENSE",
            self.dependency / "registry/alpha/src/lib.rs",
            self.dependency / "local-notes.txt",
        ]
        for path in unrelated:
            path.write_text("Local work must survive\n", encoding="utf-8")
        before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in unrelated}
        self.prepare()
        for path, data in before.items():
            self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), data)

    def test_halo2_overlay_rejects_escaping_metadata_paths_without_writes(self):
        overlay = self.make_halo2_overlay()
        metadata = json.loads(overlay["metadata"].read_text(encoding="utf-8"))
        hashes = metadata["files"].pop("registry/halo2_proofs/src/lib.rs")
        metadata["files"]["registry/halo2_proofs/../alpha/src/lib.rs"] = hashes
        overlay["metadata"].write_text(json.dumps(metadata), encoding="utf-8")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "invalid file path"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_halo2_overlay_rejects_symlinked_target_without_writes(self):
        overlay = self.make_halo2_overlay()
        outside = self.base / "outside-source.rs"
        outside.write_bytes(overlay["source"].read_bytes())
        overlay["source"].unlink()
        try:
            overlay["source"].symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "symlinked target"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertEqual(outside.read_bytes(), overlay["before"]["registry/halo2_proofs/src/lib.rs"])

    def test_halo2_overlay_rejects_undeclared_patch_targets_without_writes(self):
        overlay = self.make_halo2_overlay()
        extra = (
            "--- a/registry/alpha/src/lib.rs\n"
            "+++ b/registry/alpha/src/lib.rs\n"
            "@@ -1 +1 @@\n"
            "-pub fn fixture() {}\n"
            "+pub fn unrelated() {}\n"
        )
        with overlay["patch"].open("a", encoding="utf-8") as stream:
            stream.write(extra)
        metadata = json.loads(overlay["metadata"].read_text(encoding="utf-8"))
        metadata["patch_sha256"] = hashlib.sha256(overlay["patch"].read_bytes()).hexdigest()
        overlay["metadata"].write_text(json.dumps(metadata), encoding="utf-8")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "patch file list"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_registry_installs_into_flat_snapshot_before_normalizing(self):
        revision = self.make_legacy()
        payload = self.make_registry_addition()
        pins = {name: (self.root / name).read_bytes() for name in ("DEPENDENCY_REV", "Cargo.lock")}
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)) as download:
            result = self.prepare()
        download.assert_called_once_with(
            "https://static.crates.io/crates/gamma/gamma-1.2.3.crate", timeout=60,
        )
        self.assertTrue(result["normalized"])
        self.assertEqual(result["registry_added"], 1)
        self.assertEqual(result["registry_packages"], 4)
        self.assertEqual(self.git(self.dependency, "rev-parse", "HEAD"), revision)
        directory = self.dependency / "registry/gamma-1.2.3"
        checksums = json.loads((directory / ".cargo-checksum.json").read_text())
        self.assertEqual(checksums["package"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(set(checksums["files"]), {"Cargo.toml", "src/lib.rs", "LICENSE"})
        for path, checksum in checksums["files"].items():
            self.assertEqual(checksum, hashlib.sha256((directory / path).read_bytes()).hexdigest())
        for name, before in pins.items():
            self.assertEqual((self.root / name).read_bytes(), before)

    def test_wallet_registry_manifest_installs_without_tls_manifest(self):
        self.make_legacy()
        payload = self.make_registry_addition()
        manifest = self.root / "patches" / setup.REGISTRY_ADDITIONS
        manifest.rename(manifest.with_name(setup.WALLET_REGISTRY_ADDITIONS))
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            self.assertEqual(self.prepare()["registry_added"], 1)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare(check=True)["registry_added"], 0)

    def test_duplicate_registry_package_across_manifests_is_rejected_before_network(self):
        self.make_legacy()
        self.make_registry_addition()
        manifest = self.root / "patches" / setup.REGISTRY_ADDITIONS
        manifest.with_name(setup.WALLET_REGISTRY_ADDITIONS).write_bytes(manifest.read_bytes())
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "Duplicate supplementary"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_registry_grouped_install_and_repeated_runs_keep_local_edits(self):
        self.make_legacy()
        self.prepare()
        original = self.snapshot(self.dependency)
        payload = self.make_registry_addition()
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            self.assertEqual(self.prepare()["registry_added"], 1)
        for path, before in original.items():
            current = self.dependency / path
            self.assertEqual((current.read_bytes(), current.stat().st_mode, current.stat().st_mtime_ns), before)
        source = self.dependency / "registry/gamma-1.2.3/src/lib.rs"
        source.write_text("// Keep this local source change\n")
        (source.parent / "local-note.txt").write_text("Untracked local work\n")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare()["registry_added"], 0)
            self.assertEqual(self.prepare(check=True)["registry_added"], 0)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_registry_check_missing_is_offline_and_read_only(self):
        self.make_legacy()
        self.prepare()
        self.make_registry_addition()
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "packages are missing"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse(list(self.base.glob("kryptos-registry-additions-*")))

    def test_supplementary_registry_check_flat_missing_does_not_normalize(self):
        self.make_legacy()
        self.make_registry_addition()
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "packages are missing"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "registry").exists())

    def test_supplementary_archive_checksum_failure_precedes_extraction(self):
        self.make_legacy()
        payload = self.make_registry_addition()
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload + b"changed")):
            with self.assertRaisesRegex(setup.SetupError, "archive checksum mismatch"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse(list(self.base.glob("kryptos-registry-additions-*")))

    def test_supplementary_archive_rejects_unsafe_members_before_writes(self):
        self.make_legacy()
        baseline_lock = (self.root / "Cargo.lock").read_bytes()
        manifest = self.root / "patches" / setup.REGISTRY_ADDITIONS
        bad_members = [
            ("gamma-1.2.3/../../escaped", tarfile.REGTYPE),
            ("/absolute-escape", tarfile.REGTYPE),
            ("gamma-1.2.3/src\\escape", tarfile.REGTYPE),
            ("gamma-1.2.3/src/link", tarfile.SYMTYPE),
            ("gamma-1.2.3/src/hard-link", tarfile.LNKTYPE),
            ("gamma-1.2.3/src/fifo", tarfile.FIFOTYPE),
            ("gamma-1.2.3/src/lib.rs", tarfile.REGTYPE),
            ("gamma-1.2.3/.cargo-checksum.json", tarfile.REGTYPE),
        ]
        for member in bad_members:
            with self.subTest(member=member):
                (self.root / "Cargo.lock").write_bytes(baseline_lock)
                if manifest.exists():
                    manifest.unlink()
                payload = self.make_registry_addition(extra=[member])
                before = self.snapshot(self.dependency)
                with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
                    with self.assertRaisesRegex(setup.SetupError, "Unsafe|Duplicate or reserved"):
                        self.prepare()
                self.assertEqual(self.snapshot(self.dependency), before)
                self.assertFalse((self.base / "escaped").exists())

    def test_supplementary_manifest_must_match_cargo_lock_before_network(self):
        self.make_legacy()
        self.make_registry_addition()
        path = self.root / "patches" / setup.REGISTRY_ADDITIONS
        metadata = json.loads(path.read_text())
        metadata["packages"][0]["archive_sha256"] = "0" * 64
        path.write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "does not match Cargo.lock"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_archive_identity_must_match_pin(self):
        self.make_legacy()
        payload = self.make_registry_addition(identity=("gamma", "9.0.0"))
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            with self.assertRaisesRegex(setup.SetupError, "identity does not match"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_packages_are_all_validated_before_first_install(self):
        self.make_legacy()
        first = self.make_registry_addition()
        second = self.make_registry_addition(name="delta")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=[io.BytesIO(first), io.BytesIO(second + b"changed")]):
            with self.assertRaisesRegex(setup.SetupError, "archive checksum mismatch"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_package_never_overwrites_an_existing_path(self):
        self.make_legacy()
        self.prepare()
        self.make_registry_addition()
        reserved = self.dependency / "registry/gamma-1.2.3"
        reserved.mkdir()
        (reserved / "local-note.txt").write_text("Preserve this directory\n")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaises(setup.SetupError):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_supplementary_package_refuses_dangling_symlink_destination(self):
        self.make_legacy()
        self.prepare()
        self.make_registry_addition()
        reserved = self.dependency / "registry/gamma-1.2.3"
        outside = self.base / "must-not-be-created"
        try:
            reserved.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "Refusing to overwrite"):
                self.prepare()
        self.assertTrue(reserved.is_symlink())
        self.assertFalse(outside.exists())

    def test_supplementary_package_refuses_unknown_vendor_checksum(self):
        self.make_legacy()
        payload = self.make_registry_addition()
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            self.prepare()
        checksum = self.dependency / "registry/gamma-1.2.3/.cargo-checksum.json"
        checksum.write_text(json.dumps({"files": {}, "package": "0" * 64}))
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "Unrecognized supplementary vendor checksum"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)


if __name__ == "__main__":
    unittest.main()
