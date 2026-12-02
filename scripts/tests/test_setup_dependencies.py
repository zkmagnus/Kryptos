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

    def make_arti_compat_overlay(self, *, versioned=False, add_fixture=False):
        """Build complete authenticated fixture packages and a multi-package patch."""
        self.make_legacy()
        packages, before, after, sources = [], {}, {}, {}
        for name, version in (("tor-dirmgr", "0.48.0"), ("tor-llcrypto", "0.48.0")):
            with (self.root / "Cargo.lock").open("a", encoding="utf-8") as stream:
                stream.write(
                    f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                    f'source = "{setup.CRATES_IO_SOURCE}"\nchecksum = "{"0" * 64}"\n',
                )
            path = self.dependency / (f"{name}-{version}" if versioned else name)
            self.package(path, name, version)
            checksums = {
                "files": {file.relative_to(path).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
                          for file in path.rglob("*") if file.is_file() and file.name != ".cargo-checksum.json"},
                "package": "0" * 64,
            }
            (path / ".cargo-checksum.json").write_text(json.dumps(checksums))
            source_name = f"registry/{name}/src/lib.rs"
            checksum_name = f"registry/{name}/.cargo-checksum.json"
            before[source_name] = (path / "src/lib.rs").read_bytes()
            before[checksum_name] = (path / ".cargo-checksum.json").read_bytes()
            after[source_name] = b"pub fn fixture() { let _compatibility = true; }\n"
            checksums["files"]["src/lib.rs"] = hashlib.sha256(after[source_name]).hexdigest()
            if add_fixture and name == "tor-dirmgr":
                fixture_name = f"registry/{name}/testdata/legacy-database.json"
                before[fixture_name] = None
                after[fixture_name] = b'{"sqlite_version": "3.46.1", "fixture": true}\n'
                checksums["files"]["testdata/legacy-database.json"] = hashlib.sha256(after[fixture_name]).hexdigest()
            after[checksum_name] = json.dumps(checksums).encode()
            packages.append({"name": name, "version": version, "archive_sha256": "0" * 64})
            sources[name] = path
        self.git(self.dependency, "add", "-A")
        self.git(self.dependency, "commit", "-m", "Fixture Arti packages")
        revision = self.git(self.dependency, "rev-parse", "HEAD")
        (self.root / "DEPENDENCY_REV").write_text(revision + "\n")
        expected, patch_identity = setup.expected_packages(self.root)
        setup.validate_layout(self.dependency, expected, patch_identity, check=False)
        sources = {name: self.dependency / "registry" / path.name for name, path in sources.items()}
        hunks = []
        for name in before:
            for line in difflib.unified_diff(
                (before[name] or b"").decode().splitlines(keepends=True),
                after[name].decode().splitlines(keepends=True),
                fromfile=f"a/{name}" if before[name] is not None else "/dev/null", tofile=f"b/{name}",
            ):
                hunks.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
        patch = self.root / "patches" / f"{setup.ARTI_COMPAT_OVERLAY}.patch"
        patch.parent.mkdir(exist_ok=True)
        patch.write_text("".join(hunks))
        metadata = {
            "version": 1, "packages": packages,
            "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
            "files": {name: {"before_sha256": hashlib.sha256(before[name]).hexdigest() if before[name] is not None else None,
                             "after_sha256": hashlib.sha256(after[name]).hexdigest()}
                      for name in before},
        }
        manifest = patch.with_suffix(".json")
        manifest.write_text(json.dumps(metadata))
        return {"patch": patch, "metadata": manifest, "before": before, "after": after,
                "sources": sources}

    def make_maintenance_overlay(self):
        """Declare a second, overlapping stage while retaining pristine inputs."""
        first = self.make_arti_compat_overlay()
        setup.apply_arti_compat_overlay(
            self.root, self.dependency, setup.expected_packages(self.root)[0], check=False,
        )
        directory = first["sources"]["tor-dirmgr"]
        before = {f"registry/tor-dirmgr/{relative}": (directory / relative).read_bytes()
                  for relative in ("src/lib.rs", ".cargo-checksum.json")}
        after = dict(before)
        after["registry/tor-dirmgr/src/lib.rs"] = b"pub fn fixture() { let _maintained = true; }\n"
        checksums = json.loads(before["registry/tor-dirmgr/.cargo-checksum.json"])
        checksums["files"]["src/lib.rs"] = hashlib.sha256(after["registry/tor-dirmgr/src/lib.rs"]).hexdigest()
        after["registry/tor-dirmgr/.cargo-checksum.json"] = json.dumps(checksums).encode()
        hunks = []
        for name in before:
            for line in difflib.unified_diff(
                before[name].decode().splitlines(keepends=True),
                after[name].decode().splitlines(keepends=True),
                fromfile=f"a/{name}", tofile=f"b/{name}",
            ):
                hunks.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
        patch = self.root / "patches" / f"{setup.MAINTENANCE_COMPAT_OVERLAY}.patch"
        patch.write_text("".join(hunks))
        metadata = {
            "version": 1,
            "packages": [{"name": "tor-dirmgr", "version": "0.48.0", "archive_sha256": "0" * 64}],
            "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
            "files": {name: {"before_sha256": hashlib.sha256(before[name]).hexdigest(),
                             "after_sha256": hashlib.sha256(after[name]).hexdigest()}
                      for name in before},
        }
        manifest = patch.with_suffix(".json")
        manifest.write_text(json.dumps(metadata))
        for name, content in first["before"].items():
            (self.dependency / name).write_bytes(content)
        return {"first": first, "patch": patch, "metadata": manifest, "before": before, "after": after}

    def make_local_patch(self):
        with (self.root / "Cargo.lock").open("a", encoding="utf-8") as stream:
            stream.write('\n[[package]]\nname = "kryptos-time-compat"\nversion = "0.1.0"\n')
        directory = self.root / "vendor/patches/kryptos-time-compat"
        self.package(directory, *setup.TIME_COMPAT_PACKAGE)
        (directory / ".cargo-checksum.json").unlink()
        pin = {"name": "kryptos-time-compat", "version": "0.1.0", "files": {
            path.relative_to(directory).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in directory.rglob("*") if path.is_file()
        }}
        manifest = self.root / "patches" / setup.LOCAL_PATCH_MANIFEST
        manifest.parent.mkdir(exist_ok=True)
        manifest.write_text(json.dumps({"version": 1, "packages": [pin]}))
        return directory, manifest

    def make_security_update(self, name="alpha", old_version="1.0.0", version="1.1.0"):
        """Pin a complete fixture baseline and a verified replacement archive."""
        parent = self.dependency / "registry" if (self.dependency / "registry").is_dir() else self.dependency
        source = next(path for path in parent.iterdir()
                      if path.is_dir() and (path / "Cargo.toml").is_file()
                      and setup.package_identity(path) == (name, old_version))
        checksums = {
            "files": {path.relative_to(source).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in source.rglob("*") if path.is_file() and path.name != ".cargo-checksum.json"},
            "package": "0" * 64,
        }
        baseline_checksum = source / ".cargo-checksum.json"
        baseline_checksum.write_text(json.dumps(checksums), encoding="utf-8")
        payload = self.make_registry_addition(name=name, version=version)
        additions = self.root / "patches" / setup.REGISTRY_ADDITIONS
        metadata = json.loads(additions.read_text())
        metadata["packages"] = [package for package in metadata["packages"]
                                if (package["name"], package["version"]) != (name, version)]
        if metadata["packages"]:
            additions.write_text(json.dumps(metadata))
        else:
            additions.unlink()
        lock = self.root / "Cargo.lock"
        entries = lock.read_text().split("\n[[package]]\n")
        lock.write_text("\n[[package]]\n".join(
            entry for entry in entries if f'name = "{name}"\nversion = "{old_version}"\n' not in entry
        ))
        pin = {"name": name, "version": version, "archive_sha256": hashlib.sha256(payload).hexdigest()}
        archive = self.base / f"{name}-{version}.crate"
        archive.write_bytes(payload)
        staged = self.base / f"{name}-{version}-source"
        setup.unpack_crate(archive, staged, pin)
        update = {
            "name": name,
            "before": {
                "version": old_version, "archive_sha256": "0" * 64,
                "vendor_checksum_sha256": hashlib.sha256(baseline_checksum.read_bytes()).hexdigest(),
            },
            "after": {
                "version": version, "archive_sha256": pin["archive_sha256"],
                "vendor_checksum_sha256": hashlib.sha256((staged / ".cargo-checksum.json").read_bytes()).hexdigest(),
            },
        }
        manifest = self.root / "patches" / setup.SECURITY_REGISTRY_UPDATES
        updates = json.loads(manifest.read_text()) if manifest.exists() else {"version": 1, "packages": []}
        updates["packages"].append(update)
        manifest.write_text(json.dumps(updates))
        return payload, source

    @staticmethod
    def snapshot(directory):
        return {
            str(path.relative_to(directory)): (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
            for path in directory.rglob("*") if path.is_file()
        }

    def make_registry_retirement(self):
        parent = self.dependency / "registry" if (self.dependency / "registry").is_dir() else self.dependency
        source = parent / "beta"
        checksum = source / ".cargo-checksum.json"
        metadata = {"files": {path.relative_to(source).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in source.rglob("*") if path.is_file() and path != checksum},
                    "package": "0" * 64}
        checksum.write_text(json.dumps(metadata))
        lock = self.root / "Cargo.lock"
        entries = lock.read_text().split("\n[[package]]\n")
        lock.write_text("\n[[package]]\n".join(
            entry for entry in entries if 'name = "beta"\nversion = "3.0.0"\n' not in entry
        ))
        manifest = self.root / "patches" / setup.SECURITY_REGISTRY_RETIREMENTS
        manifest.parent.mkdir(exist_ok=True)
        manifest.write_text(json.dumps({"version": 1, "packages": [{"name": "beta", "version": "3.0.0",
            "archive_sha256": "0" * 64,
            "vendor_checksum_sha256": hashlib.sha256(checksum.read_bytes()).hexdigest()}]}))
        return source, manifest

    def make_alternate_registry_retirement(self):
        source, manifest = self.make_registry_retirement()
        changed = source / "src/lib.rs"
        changed.write_text("pub fn reviewed_overlay_fixture() {}\n", encoding="utf-8")
        checksum = source / ".cargo-checksum.json"
        files = json.loads(checksum.read_text())
        files["files"]["src/lib.rs"] = hashlib.sha256(changed.read_bytes()).hexdigest()
        checksum.write_text(json.dumps(files))
        metadata = json.loads(manifest.read_text())
        metadata["packages"][0]["alternate_vendor_checksum_sha256"] = [
            hashlib.sha256(checksum.read_bytes()).hexdigest(),
        ]
        manifest.write_text(json.dumps(metadata))
        return source, manifest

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

    def test_wallet_registry_manifest_installs_without_primary_manifest(self):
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

    def test_security_updates_flat_snapshot_and_supplements_keep_unrelated_sources_and_pins(self):
        revision = self.make_legacy()
        supplementary = self.make_registry_addition()
        payload, source = self.make_security_update()
        original = self.snapshot(self.dependency)
        pins = {name: (self.root / name).read_bytes() for name in ("Cargo.lock", "DEPENDENCY_REV")}
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=[io.BytesIO(payload), io.BytesIO(supplementary)]):
            result = self.prepare()
        self.assertEqual(result["registry_updated"], 1)
        self.assertEqual(result["registry_added"], 1)
        self.assertTrue(result["normalized"])
        self.assertFalse(source.exists())
        self.assertEqual(self.git(self.dependency, "rev-parse", "HEAD"), revision)
        for path, before in original.items():
            if path.startswith((".git/", "alpha/")):
                continue
            moved = self.dependency / (path if path == "README.md" else
                                       ("patches/" if path.startswith("randomx-bindings-sys/") else "registry/") + path)
            self.assertEqual((moved.read_bytes(), moved.stat().st_mode, moved.stat().st_mtime_ns), before)
        for name, before in pins.items():
            self.assertEqual((self.root / name).read_bytes(), before)
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare()["registry_updated"], 0)
            self.assertEqual(self.prepare(check=True)["registry_updated"], 0)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_security_updates_grouped_snapshot_and_check_are_offline_and_read_only(self):
        self.make_legacy()
        self.prepare()
        payload, source = self.make_security_update()
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "updates are not installed"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            self.assertEqual(self.prepare()["registry_updated"], 1)
        self.assertFalse(source.exists())
        self.assertTrue((self.dependency / "registry/alpha-1.1.0/Cargo.toml").exists())

    def test_security_updates_flat_check_does_not_normalize_or_download(self):
        self.make_legacy()
        self.make_security_update()
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "updates are not installed"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "registry").exists())

    def test_security_updates_reject_local_source_modifications_before_network(self):
        self.make_legacy()
        _, source = self.make_security_update()
        (source / "src/lib.rs").write_text("// local work\n")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "local modifications"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_security_updates_authenticate_vendor_checksum_manifest_before_network(self):
        self.make_legacy()
        _, source = self.make_security_update()
        (source / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": "0" * 64}))
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "metadata has local modifications"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_security_updates_preserve_untracked_source_files(self):
        self.make_legacy()
        _, source = self.make_security_update()
        (source / "keep-local-work.txt").write_text("Keep this work\n")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "unrecognized local files"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_security_updates_validate_all_archives_before_first_replacement(self):
        self.make_legacy()
        first, _ = self.make_security_update()
        second, _ = self.make_security_update(name="beta", old_version="3.0.0", version="3.1.0")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=[io.BytesIO(first), io.BytesIO(second + b"changed")]):
            with self.assertRaisesRegex(setup.SetupError, "archive checksum mismatch"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse(list(self.base.glob("kryptos-registry-updates-*")))

    def test_security_updates_require_matching_lockfile_before_network(self):
        self.make_legacy()
        self.make_security_update()
        manifest = self.root / "patches" / setup.SECURITY_REGISTRY_UPDATES
        metadata = json.loads(manifest.read_text())
        metadata["packages"][0]["after"]["archive_sha256"] = "0" * 64
        manifest.write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "does not match Cargo.lock"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_security_updates_restore_all_baselines_after_install_failure(self):
        self.make_legacy()
        first, _ = self.make_security_update()
        second, _ = self.make_security_update(name="beta", old_version="3.0.0", version="3.1.0")
        before = self.snapshot(self.dependency)
        mkdir = Path.mkdir

        def fail_second_install(path, *args, **kwargs):
            if path.name == "beta-3.1.0":
                raise OSError("Fixture replacement failure")
            return mkdir(path, *args, **kwargs)

        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=[io.BytesIO(first), io.BytesIO(second)]):
            with mock.patch.object(Path, "mkdir", fail_second_install):
                with self.assertRaisesRegex(setup.SetupError, "restored baseline"):
                    self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "alpha-1.1.0").exists())
        self.assertFalse((self.dependency / "beta-3.1.0").exists())
        self.assertFalse(list(self.base.glob("kryptos-registry-updates-*")))

    def test_security_updates_recheck_local_work_saved_during_download(self):
        self.make_legacy()
        payload, source = self.make_security_update()
        note = source / "src/lib.rs"
        saved = b"// work saved while the archive downloads\n"

        def download(*_args, **_kwargs):
            note.write_bytes(saved)
            return io.BytesIO(payload)

        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=download):
            with self.assertRaisesRegex(setup.SetupError, "local modifications"):
                self.prepare()
        self.assertEqual(note.read_bytes(), saved)
        self.assertFalse((self.dependency / "alpha-1.1.0").exists())
        self.assertFalse(list(self.base.glob("kryptos-registry-updates-*")))

    def test_security_updates_preserve_destination_created_during_download(self):
        self.make_legacy()
        payload, source = self.make_security_update()
        baseline = self.snapshot(source)
        destination = self.dependency / "alpha-1.1.0"

        def download(*_args, **_kwargs):
            destination.mkdir()
            (destination / "saved-work.txt").write_text("External work\n")
            return io.BytesIO(payload)

        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=download):
            with self.assertRaisesRegex(setup.SetupError, "Refusing to overwrite"):
                self.prepare()
        self.assertEqual(self.snapshot(source), baseline)
        self.assertEqual((destination / "saved-work.txt").read_text(), "External work\n")

    def test_security_updates_exclusive_creation_preserves_late_destination_collision(self):
        self.make_legacy()
        payload, source = self.make_security_update()
        baseline = self.snapshot(source)
        destination = self.dependency / "alpha-1.1.0"
        rename = Path.rename

        def create_collision(path, target):
            result = rename(path, target)
            if path == source:
                destination.mkdir()
                (destination / "saved-work.txt").write_text("External work\n")
            return result

        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            with mock.patch.object(Path, "rename", create_collision):
                with self.assertRaisesRegex(setup.SetupError, "restored baseline"):
                    self.prepare()
        self.assertEqual(self.snapshot(source), baseline)
        self.assertEqual((destination / "saved-work.txt").read_text(), "External work\n")
        self.assertFalse(list(self.base.glob("kryptos-registry-updates-*")))

    def test_security_updates_recheck_moved_backups_before_cleanup(self):
        self.make_legacy()
        payload, source = self.make_security_update()
        copy_contents = setup.copy_registry_tree_contents
        saved = b"// work written through a handle to the moved baseline\n"

        def edit_backup_after_copy(original, destination):
            copy_contents(original, destination)
            if original.name == "0-source":
                (original.parent / "0-backup/src/lib.rs").write_bytes(saved)

        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            with mock.patch.object(setup, "copy_registry_tree_contents", edit_backup_after_copy):
                with self.assertRaisesRegex(setup.SetupError, "restored baseline"):
                    self.prepare()
        self.assertEqual((source / "src/lib.rs").read_bytes(), saved)
        self.assertFalse((self.dependency / "alpha-1.1.0").exists())
        self.assertFalse(list(self.base.glob("kryptos-registry-updates-*")))

    def test_security_updates_keep_all_originals_if_rollback_fails(self):
        self.make_legacy()
        first, source = self.make_security_update()
        second, other = self.make_security_update(name="beta", old_version="3.0.0", version="3.1.0")
        first_baseline, second_baseline = self.snapshot(source), self.snapshot(other)
        mkdir = Path.mkdir

        def fail_install_and_one_restore(path, *args, **kwargs):
            if path.name == "beta-3.1.0" or path == other:
                raise OSError("Fixture install/restore I/O failure")
            return mkdir(path, *args, **kwargs)

        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=[io.BytesIO(first), io.BytesIO(second)]):
            with mock.patch.object(Path, "mkdir", fail_install_and_one_restore):
                with self.assertRaisesRegex(setup.SetupError, "Recovery sources retained") as failure:
                    self.prepare()
        recovery = list(self.base.glob("kryptos-registry-updates-*"))
        self.assertEqual(len(recovery), 1)
        self.assertIn(str(recovery[0]), str(failure.exception))
        self.assertEqual(self.snapshot(source), first_baseline)
        self.assertEqual(self.snapshot(recovery[0] / "0-backup"), first_baseline)
        self.assertEqual(self.snapshot(recovery[0] / "1-backup"), second_baseline)

    def test_security_updates_never_overwrite_a_source_path_created_before_restore(self):
        self.make_legacy()
        payload, source = self.make_security_update()
        baseline = self.snapshot(source)
        copy_contents = setup.copy_registry_tree_contents

        def create_source_collision(original, destination):
            if original.name == "0-source":
                source.mkdir()
                (source / "external-work.txt").write_text("External work\n")
                raise OSError("Fixture copy failure")
            copy_contents(original, destination)

        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            with mock.patch.object(setup, "copy_registry_tree_contents", create_source_collision):
                with self.assertRaisesRegex(setup.SetupError, "Recovery sources retained"):
                    self.prepare()
        recovery = list(self.base.glob("kryptos-registry-updates-*"))
        self.assertEqual(len(recovery), 1)
        self.assertEqual((source / "external-work.txt").read_text(), "External work\n")
        self.assertEqual(self.snapshot(recovery[0] / "0-backup"), baseline)

    def test_security_updates_retain_a_source_replaced_with_a_file_during_commit(self):
        self.make_legacy()
        payload, source = self.make_security_update()
        rename = Path.rename
        saved = b"External replacement file\n"

        def replace_source_before_move(path, destination):
            if path == source:
                shutil.rmtree(source)
                source.write_bytes(saved)
            return rename(path, destination)

        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            with mock.patch.object(Path, "rename", replace_source_before_move):
                with self.assertRaisesRegex(setup.SetupError, "Recovery sources retained"):
                    self.prepare()
        recovery = list(self.base.glob("kryptos-registry-updates-*"))
        self.assertEqual(len(recovery), 1)
        self.assertEqual((recovery[0] / "0-backup").read_bytes(), saved)

    def test_security_updates_reject_changed_installed_source_on_check(self):
        self.make_legacy()
        payload, _ = self.make_security_update()
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            self.prepare()
        source = self.dependency / "registry/alpha-1.1.0/src/lib.rs"
        source.write_text("// local edit after installation\n")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "local modifications"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_security_updates_reject_symlinked_source_without_following_it(self):
        self.make_legacy()
        _, source = self.make_security_update()
        target = source / "src/lib.rs"
        outside = self.base / "outside.rs"
        outside.write_bytes(target.read_bytes())
        target.unlink()
        try:
            target.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "special files"):
                self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertTrue(target.is_symlink())


    def test_maintenance_overlay_runs_after_arti_and_repeated_checks_authenticate_final_sources(self):
        overlay = self.make_maintenance_overlay()
        before_pins = {name: (self.root / name).read_bytes() for name in ("Cargo.lock", "DEPENDENCY_REV")}
        result = self.prepare()
        self.assertTrue(result["arti_overlay_applied"])
        self.assertTrue(result["maintenance_overlay_applied"])
        for name, content in overlay["after"].items():
            self.assertEqual((self.dependency / name).read_bytes(), content)
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertFalse(self.prepare(check=True)["maintenance_overlay_applied"])
            self.assertFalse(self.prepare()["arti_overlay_applied"])
        self.assertEqual(self.snapshot(self.dependency), before)
        for name, content in before_pins.items():
            self.assertEqual((self.root / name).read_bytes(), content)

    def test_maintenance_overlay_rejects_broken_intermediate_checksum_chain(self):
        overlay = self.make_maintenance_overlay()
        metadata = json.loads(overlay["metadata"].read_text())
        metadata["files"]["registry/tor-dirmgr/.cargo-checksum.json"]["before_sha256"] = "f" * 64
        overlay["metadata"].write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "does not continue"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_maintenance_overlay_rejects_final_source_tamper_read_only(self):
        overlay = self.make_maintenance_overlay()
        self.prepare()
        (overlay["first"]["sources"]["tor-dirmgr"] / "src/lib.rs").write_text("// retained local work\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_maintenance_overlay_rejects_nonjoining_source_hashes_before_any_write(self):
        overlay = self.make_maintenance_overlay()
        metadata = json.loads(overlay["metadata"].read_text())
        metadata["files"]["registry/tor-dirmgr/src/lib.rs"]["before_sha256"] = "f" * 64
        overlay["metadata"].write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "source hashes do not join"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_maintenance_overlay_rejects_final_checksum_with_intermediate_source(self):
        overlay = self.make_maintenance_overlay()
        self.prepare()
        name = "registry/tor-dirmgr/src/lib.rs"
        (self.dependency / name).write_bytes(overlay["before"][name])
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_maintenance_overlay_authenticates_untouched_sources_in_final_package(self):
        overlay = self.make_maintenance_overlay()
        self.prepare()
        (overlay["first"]["sources"]["tor-dirmgr"] / "LICENSE").write_text("Unknown license edit\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_local_adapter_rejects_unknown_files_without_erasing_them(self):
        self.make_legacy()
        self.make_local_patch()
        self.prepare()
        target = self.dependency / "patches/kryptos-time-compat/notes.txt"
        target.write_text("Keep local notes\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "unrecognized or missing files"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertEqual(target.read_text(), "Keep local notes\n")

    def test_local_adapter_authenticates_cargo_lock_as_source(self):
        self.make_legacy()
        source, manifest = self.make_local_patch()
        (source / "Cargo.lock").write_text("version = 4\n")
        metadata = json.loads(manifest.read_text())
        metadata["packages"][0]["files"]["Cargo.lock"] = hashlib.sha256((source / "Cargo.lock").read_bytes()).hexdigest()
        manifest.write_text(json.dumps(metadata))
        self.prepare()
        target = self.dependency / "patches/kryptos-time-compat/Cargo.lock"
        target.write_text("version = 3\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_maintenance_addition_uses_authenticated_registry_flow(self):
        self.make_legacy()
        payload = self.make_registry_addition()
        manifest = self.root / "patches"
        (manifest / setup.REGISTRY_ADDITIONS).rename(manifest / setup.MAINTENANCE_REGISTRY_ADDITIONS)
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)) as download:
            self.assertEqual(self.prepare()["registry_added"], 1)
        self.assertEqual(download.call_count, 1)
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare(check=True)["registry_added"], 0)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_local_adapter_is_installed_once_with_exact_source_hashes(self):
        self.make_legacy()
        source, _ = self.make_local_patch()
        result = self.prepare()
        self.assertEqual(result["local_patches"], 2)
        self.assertTrue(result["local_patch_added"])
        destination = self.dependency / "patches/kryptos-time-compat"
        self.assertEqual(self.snapshot(source), self.snapshot(destination))
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertFalse(self.prepare(check=True)["local_patch_added"])
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_local_adapter_missing_check_is_read_only(self):
        self.make_legacy()
        registry, patch = setup.expected_packages(self.root)
        setup.validate_layout(self.dependency, registry, patch, check=False)
        self.make_local_patch()
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local patch is missing"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_local_adapter_rejects_modified_owned_source_before_snapshot_writes(self):
        self.make_legacy()
        source, _ = self.make_local_patch()
        (source / "src/lib.rs").write_text("// retained source edit\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_local_adapter_preserves_destination_edits(self):
        self.make_legacy()
        self.make_local_patch()
        self.prepare()
        target = self.dependency / "patches/kryptos-time-compat/src/lib.rs"
        target.write_text("// retained destination edit\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertEqual(target.read_text(), "// retained destination edit\n")

    def test_local_adapter_refuses_symlinked_destination(self):
        self.make_legacy()
        source, _ = self.make_local_patch()
        registry, patch = setup.expected_packages(self.root)
        setup.validate_layout(self.dependency, registry, patch, check=False)
        target = self.dependency / "patches/kryptos-time-compat"
        try:
            target.symlink_to(source, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "ordinary directory"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_local_adapter_rejects_unlocked_manifest(self):
        self.make_legacy()
        self.make_local_patch()
        lockfile = self.root / "Cargo.lock"
        lockfile.write_text(lockfile.read_text().replace(
            '\n[[package]]\nname = "kryptos-time-compat"\nversion = "0.1.0"\n', ""))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "does not match"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_applies_two_exact_packages_and_is_idempotent(self):
        overlay = self.make_arti_compat_overlay()
        pins = {name: (self.root / name).read_bytes() for name in ("DEPENDENCY_REV", "Cargo.lock")}
        untouched = self.dependency / "registry/alpha/src/lib.rs"
        untouched.write_text("// local work in unrelated package\n")
        result = self.prepare()
        self.assertTrue(result["arti_overlay_applied"])
        for name, data in overlay["after"].items():
            self.assertEqual((self.dependency / name).read_bytes(), data)
        self.assertEqual(untouched.read_text(), "// local work in unrelated package\n")
        for name, data in pins.items():
            self.assertEqual((self.root / name).read_bytes(), data)
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertFalse(self.prepare()["arti_overlay_applied"])
            self.assertFalse(self.prepare(check=True)["arti_overlay_applied"])
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_resolves_version_suffixed_directories_by_identity(self):
        overlay = self.make_arti_compat_overlay(versioned=True)
        self.assertTrue(self.prepare()["arti_overlay_applied"])
        for name, directory in overlay["sources"].items():
            for relative in ("src/lib.rs", ".cargo-checksum.json"):
                self.assertEqual((directory / relative).read_bytes(), overlay["after"][f"registry/{name}/{relative}"])
        self.assertFalse((self.dependency / "registry/tor-dirmgr").exists())

    def test_arti_overlay_installs_authenticated_new_text_fixture(self):
        overlay = self.make_arti_compat_overlay(add_fixture=True)
        self.assertTrue(self.prepare()["arti_overlay_applied"])
        fixture = "registry/tor-dirmgr/testdata/legacy-database.json"
        self.assertEqual((self.dependency / fixture).read_bytes(), overlay["after"][fixture])
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertFalse(self.prepare(check=True)["arti_overlay_applied"])
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_added_fixture_refuses_existing_local_file(self):
        overlay = self.make_arti_compat_overlay(add_fixture=True)
        fixture = overlay["sources"]["tor-dirmgr"] / "testdata/legacy-database.json"
        fixture.parent.mkdir()
        fixture.write_bytes(b"Keep this existing local fixture\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "unrecognized local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_added_fixture_rejects_partial_same_content(self):
        overlay = self.make_arti_compat_overlay(add_fixture=True)
        name = "registry/tor-dirmgr/testdata/legacy-database.json"
        fixture = self.dependency / name
        fixture.parent.mkdir()
        fixture.write_bytes(overlay["after"][name])
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "partially applied"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_added_fixture_refuses_symlinked_parent(self):
        overlay = self.make_arti_compat_overlay(add_fixture=True)
        outside = self.base / "outside-fixtures"
        outside.mkdir()
        parent = overlay["sources"]["tor-dirmgr"] / "testdata"
        try:
            parent.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "symlinked target"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertEqual(list(outside.iterdir()), [])

    def test_arti_overlay_check_is_offline_and_read_only(self):
        self.make_arti_compat_overlay()
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "overlay is not applied"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_refuses_partial_application_without_writes(self):
        overlay = self.make_arti_compat_overlay()
        name = "registry/tor-dirmgr/src/lib.rs"
        (self.dependency / name).write_bytes(overlay["after"][name])
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "partially applied"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_unknown_modified_files_in_its_packages(self):
        overlay = self.make_arti_compat_overlay()
        (overlay["sources"]["tor-dirmgr"] / "LICENSE").write_text("Local license edit\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_extra_local_files_without_deleting_them(self):
        overlay = self.make_arti_compat_overlay()
        (overlay["sources"]["tor-dirmgr"] / "local-work.txt").write_text("Keep this\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "unrecognized local files"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_wrong_patch_hash_before_any_write(self):
        overlay = self.make_arti_compat_overlay()
        with overlay["patch"].open("a") as stream:
            stream.write("\nUnexpected payload\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "payload checksum"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_incorrect_outputs_in_isolated_preflight(self):
        overlay = self.make_arti_compat_overlay()
        metadata = json.loads(overlay["metadata"].read_text())
        metadata["files"]["registry/tor-dirmgr/src/lib.rs"]["after_sha256"] = "0" * 64
        overlay["metadata"].write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "preflight checksum mismatch"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse(list(self.base.glob("kryptos-arti-compat-overlay-*")))

    def test_arti_overlay_rejects_unreviewed_package_identity(self):
        overlay = self.make_arti_compat_overlay()
        metadata = json.loads(overlay["metadata"].read_text())
        metadata["packages"][0]["version"] = "0.49.0"
        overlay["metadata"].write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "outside its reviewed scope"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_escaping_metadata_path(self):
        overlay = self.make_arti_compat_overlay()
        metadata = json.loads(overlay["metadata"].read_text())
        hashes = metadata["files"].pop("registry/tor-dirmgr/src/lib.rs")
        metadata["files"]["registry/tor-dirmgr/../alpha/src/lib.rs"] = hashes
        overlay["metadata"].write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "invalid file path"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_undeclared_patch_target(self):
        overlay = self.make_arti_compat_overlay()
        with overlay["patch"].open("a") as stream:
            stream.write("--- a/registry/alpha/src/lib.rs\n+++ b/registry/alpha/src/lib.rs\n"
                         "@@ -1 +1 @@\n-pub fn fixture() {}\n+pub fn fixture() { }\n")
        metadata = json.loads(overlay["metadata"].read_text())
        metadata["patch_sha256"] = hashlib.sha256(overlay["patch"].read_bytes()).hexdigest()
        overlay["metadata"].write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "file list does not match"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_arti_overlay_rejects_symlinked_source_without_following_it(self):
        overlay = self.make_arti_compat_overlay()
        source = overlay["sources"]["tor-dirmgr"] / "src/lib.rs"
        outside = self.base / "outside-source.rs"
        original = source.read_bytes()
        outside.write_bytes(original)
        source.unlink()
        try:
            source.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "symlinked target"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertEqual(outside.read_bytes(), original)

    def test_arti_overlay_rechecks_sources_after_preflight(self):
        overlay = self.make_arti_compat_overlay()
        source = overlay["sources"]["tor-dirmgr"] / "src/lib.rs"
        saved = b"// local work saved during patch preflight\n"
        git = setup.git

        def edit_source_after_staging(*args, **kwargs):
            result = git(*args, **kwargs)
            if args[:2] == ("apply", "--whitespace=error"):
                source.write_bytes(saved)
            return result

        with mock.patch.object(setup, "git", side_effect=edit_source_after_staging):
            with self.assertRaisesRegex(setup.SetupError, "local modifications"):
                self.prepare()
        self.assertEqual(source.read_bytes(), saved)
        self.assertFalse(list(self.base.glob("kryptos-arti-compat-overlay-*")))

    def test_arti_supplement_uses_same_authenticated_download_flow(self):
        self.make_legacy()
        payload = self.make_registry_addition()
        manifest = self.root / "patches"
        (manifest / setup.REGISTRY_ADDITIONS).rename(manifest / setup.ARTI_REGISTRY_ADDITIONS)
        with mock.patch.object(setup.urllib.request, "urlopen", return_value=io.BytesIO(payload)):
            self.assertEqual(self.prepare()["registry_added"], 1)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare(check=True)["registry_added"], 0)

    def test_arti_overlay_combines_security_replacements_and_new_dependencies(self):
        overlay = self.make_arti_compat_overlay(versioned=True)
        replacement, _ = self.make_security_update()
        self.make_registry_retirement()
        addition = self.make_registry_addition()
        manifest = self.root / "patches"
        (manifest / setup.REGISTRY_ADDITIONS).rename(manifest / setup.ARTI_REGISTRY_ADDITIONS)
        archives = {"alpha": replacement, "gamma": addition}

        def official_archive(url, **kwargs):
            name = url.split("/")[-2]
            return io.BytesIO(archives[name])

        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=official_archive):
            result = self.prepare()
        self.assertEqual(result["registry_updated"], 1)
        self.assertEqual(result["registry_added"], 1)
        self.assertEqual(result["registry_retired"], 1)
        self.assertTrue(result["arti_overlay_applied"])
        for name, directory in overlay["sources"].items():
            for relative in ("src/lib.rs", ".cargo-checksum.json"):
                self.assertEqual((directory / relative).read_bytes(), overlay["after"][f"registry/{name}/{relative}"])
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            result = self.prepare(check=True)
        self.assertEqual(result["registry_updated"], 0)
        self.assertEqual(result["registry_added"], 0)
        self.assertEqual(result["registry_retired"], 0)
        self.assertFalse(result["arti_overlay_applied"])
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_preserves_original_tree_and_checks_offline(self):
        self.make_legacy()
        source, _ = self.make_registry_retirement()
        original = self.snapshot(source)
        self.assertEqual(self.prepare()["registry_retired"], 1)
        self.assertFalse(source.exists())
        archived = self.dependency / "retired/beta-3.0.0"
        self.assertEqual(self.snapshot(archived), original)
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare(check=True)["registry_retired"], 0)
        self.assertEqual(self.snapshot(self.dependency), before)

    def exercise_alternate_registry_retirement(self, *, grouped):
        self.make_legacy()
        if grouped:
            self.prepare()
        source, _ = self.make_alternate_registry_retirement()
        original = self.snapshot(source)
        self.assertEqual(self.prepare()["registry_retired"], 1)
        self.assertFalse(source.exists())
        archived = self.dependency / "retired/beta-3.0.0"
        self.assertEqual(self.snapshot(archived), original)
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            self.assertEqual(self.prepare(check=True)["registry_retired"], 0)
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_preserves_reviewed_overlay_in_flat_checkout(self):
        self.exercise_alternate_registry_retirement(grouped=False)

    def test_registry_retirement_preserves_reviewed_overlay_in_grouped_checkout(self):
        self.exercise_alternate_registry_retirement(grouped=True)

    def test_registry_retirement_rejects_malformed_alternate_source_pins(self):
        self.make_legacy()
        _, manifest = self.make_registry_retirement()
        metadata = json.loads(manifest.read_text())
        original = metadata["packages"][0]["vendor_checksum_sha256"]
        for alternates in [None, "f" * 64, [], [False], ["unreviewed"], [original], ["f" * 64] * 2]:
            with self.subTest(alternates=alternates):
                metadata["packages"][0]["alternate_vendor_checksum_sha256"] = alternates
                manifest.write_text(json.dumps(metadata))
                before = self.snapshot(self.dependency)
                with self.assertRaisesRegex(setup.SetupError, "invalid alternate source pin"):
                    self.prepare()
                self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_alternate_state_authenticates_every_source_file(self):
        self.make_legacy()
        source, _ = self.make_alternate_registry_retirement()
        (source / "src/lib.rs").write_text("// retain unknown user work\n", encoding="utf-8")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "source has local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "retired").exists())

    def test_registry_retirement_rejects_unreviewed_recomputed_checksum_state(self):
        self.make_legacy()
        source, _ = self.make_alternate_registry_retirement()
        changed = source / "src/lib.rs"
        changed.write_text("// retain unknown user work\n", encoding="utf-8")
        checksum = source / ".cargo-checksum.json"
        metadata = json.loads(checksum.read_text())
        metadata["files"]["src/lib.rs"] = hashlib.sha256(changed.read_bytes()).hexdigest()
        checksum.write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "checksum metadata has local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "retired").exists())

    def test_registry_retirement_check_is_read_only(self):
        self.make_legacy()
        self.make_registry_retirement()
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "not archived"):
            self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertFalse((self.dependency / "retired").exists())

    def test_registry_retirement_preserves_unknown_source_edits(self):
        self.make_legacy()
        source, _ = self.make_registry_retirement()
        (source / "src/lib.rs").write_text("// keep user work\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "local modifications"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_preserves_unknown_extra_files(self):
        self.make_legacy()
        source, _ = self.make_registry_retirement()
        (source / "keep-user-notes.txt").write_text("Keep user work\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "unrecognized local files"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_refuses_archive_path_collision(self):
        self.make_legacy()
        self.make_registry_retirement()
        destination = self.dependency / "retired/beta-3.0.0"
        destination.mkdir(parents=True)
        (destination / "notes").write_text("Keep archived local work\n")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "archive path already exists"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_cannot_remove_a_locked_package(self):
        self.make_legacy()
        _, manifest = self.make_registry_retirement()
        metadata = json.loads(manifest.read_text())
        metadata["packages"][0]["name"] = "alpha"
        metadata["packages"][0]["version"] = "1.0.0"
        manifest.write_text(json.dumps(metadata))
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "absent from Cargo.lock"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)

    def test_registry_retirement_refuses_symlinked_archive_parent(self):
        self.make_legacy()
        self.make_registry_retirement()
        outside = self.base / "outside-retired"
        outside.mkdir()
        try:
            (self.dependency / "retired").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Creating symlinks is unavailable on this platform")
        before = self.snapshot(self.dependency)
        with self.assertRaisesRegex(setup.SetupError, "symlinked or non-directory"):
            self.prepare()
        self.assertEqual(self.snapshot(self.dependency), before)
        self.assertEqual(list(outside.iterdir()), [])

    def test_arti_overlay_failed_copy_retains_original_same_path_package(self):
        overlay = self.make_arti_compat_overlay()
        source = overlay["sources"]["tor-dirmgr"]
        original = {file.relative_to(source).as_posix(): file.read_bytes()
                    for file in source.rglob("*") if file.is_file()}
        untouched = self.snapshot(overlay["sources"]["tor-llcrypto"])
        with mock.patch.object(setup, "copy_registry_tree_contents", side_effect=OSError("Interrupted copy")):
            with self.assertRaisesRegex(setup.SetupError, "Recovery sources retained"):
                self.prepare()
        recovery = list(self.base.glob("kryptos-arti-compat-overlay-*"))
        self.assertEqual(len(recovery), 1)
        saved = recovery[0] / "0-backup"
        self.assertEqual({file.relative_to(saved).as_posix(): file.read_bytes()
                          for file in saved.rglob("*") if file.is_file()}, original)
        self.assertEqual(self.snapshot(overlay["sources"]["tor-llcrypto"]), untouched)

    def test_arti_overlay_check_rejects_post_install_source_edits_without_writes(self):
        overlay = self.make_arti_compat_overlay()
        self.prepare()
        source = overlay["sources"]["tor-llcrypto"] / "src/lib.rs"
        source.write_bytes(b"// user edit after the compatibility migration\n")
        before = self.snapshot(self.dependency)
        with mock.patch.object(setup.urllib.request, "urlopen", side_effect=AssertionError("No network")):
            with self.assertRaisesRegex(setup.SetupError, "unrecognized local modifications"):
                self.prepare(check=True)
        self.assertEqual(self.snapshot(self.dependency), before)


if __name__ == "__main__":
    unittest.main()
