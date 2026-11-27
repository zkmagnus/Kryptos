#!/usr/bin/env python3
"""Prepare Kryptos' sibling dependency checkout without discarding local work.

Run from any directory. DEPENDENCY_REV pins the published source snapshot. The
initial published snapshot used a flat layout; this helper moves whole package
directories into registry/ and patches/, then applies checked source overlays.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
DEPENDENCY = ROOT.parent / "dependency"
ORIGIN = "https://github.com/zkmagnus/kryptos-dependency.git"
PATCH_NAME = "randomx-bindings-sys"
HALO2_OVERLAY = "halo2-proofs-borrowed-evaluator"
HALO2_PACKAGE = ("halo2_proofs", "0.3.5")


class SetupError(Exception):
    """The checkout cannot be prepared safely."""


def git(*args: str, cwd: Path | None = None) -> str:
    """Run Git without optional index refresh writes during read operations."""
    environment = os.environ.copy()
    environment["GIT_OPTIONAL_LOCKS"] = "0"
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=environment, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise SetupError(f"git {' '.join(args)} failed: {detail}")
    return result.stdout.strip()


def read_pin(root: Path) -> str:
    try:
        pin = (root / "DEPENDENCY_REV").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as error:
        raise SetupError(f"Cannot read {root / 'DEPENDENCY_REV'}: {error}") from error
    if not re.fullmatch(r"[0-9a-fA-F]{40}", pin):
        raise SetupError("DEPENDENCY_REV must contain one full 40-character Git commit ID.")
    return pin.lower()


def expected_packages(root: Path) -> tuple[set[tuple[str, str]], tuple[str, str]]:
    try:
        with (root / "Cargo.lock").open("rb") as stream:
            packages = tomllib.load(stream)["package"]
    except (OSError, ValueError, KeyError) as error:
        raise SetupError(f"Cannot read package identities from {root / 'Cargo.lock'}: {error}") from error
    registry = {
        (package["name"], package["version"])
        for package in packages if package.get("source", "").startswith("registry+")
    }
    patches = [
        (package["name"], package["version"])
        for package in packages
        if package["name"] == PATCH_NAME and not package.get("source")
    ]
    if not registry or len(patches) != 1:
        raise SetupError("Cargo.lock must describe registry packages and exactly one local RandomX patch.")
    return registry, patches[0]


def package_identity(directory: Path) -> tuple[str, str]:
    try:
        with (directory / "Cargo.toml").open("rb") as stream:
            package = tomllib.load(stream)["package"]
        identity = (package["name"], package["version"])
    except (OSError, ValueError, KeyError) as error:
        raise SetupError(f"Cannot read package manifest in {directory}: {error}") from error
    if not all(isinstance(value, str) and value for value in identity):
        raise SetupError(f"Package name/version must be explicit strings in {directory / 'Cargo.toml'}.")
    return identity


def validate_packages(
    registry_directories: list[Path], patch_directory: Path,
    expected_registry: set[tuple[str, str]], expected_patch: tuple[str, str],
) -> None:
    found: set[tuple[str, str]] = set()
    for directory in registry_directories:
        identity = package_identity(directory)
        if identity in found:
            raise SetupError(f"Duplicate registry package: {identity[0]} {identity[1]}.")
        if not (directory / ".cargo-checksum.json").is_file():
            raise SetupError(f"Missing Cargo vendor checksum metadata in {directory}.")
        found.add(identity)
    missing = expected_registry - found
    extra = found - expected_registry
    if missing or extra:
        def describe(packages: set[tuple[str, str]]) -> str:
            return ", ".join(f"{name} {version}" for name, version in sorted(packages))
        details = []
        if missing:
            details.append(f"missing: {describe(missing)}")
        if extra:
            details.append(f"unexpected: {describe(extra)}")
        raise SetupError("Registry packages do not match Cargo.lock (" + "; ".join(details) + ").")
    if package_identity(patch_directory) != expected_patch:
        raise SetupError(f"Local RandomX patch does not match Cargo.lock: {patch_directory}.")


def validate_layout(
    dependency: Path, expected_registry: set[tuple[str, str]],
    expected_patch: tuple[str, str], *, check: bool,
) -> bool:
    """Validate the tree and, when allowed, normalize a legacy flat snapshot.

    Returns whether package directories were moved. Existing grouped sources,
    including dirty source files, are never rewritten or checked out here.
    """
    legacy = sorted(
        directory for directory in dependency.iterdir()
        if directory.is_dir() and (directory / "Cargo.toml").is_file()
    )
    registry = dependency / "registry"
    patches = dependency / "patches"
    if legacy:
        if registry.exists() or patches.exists():
            raise SetupError("Ambiguous dependency layout: flat packages and grouped directories both exist.")
        patch = dependency / PATCH_NAME
        if patch not in legacy:
            raise SetupError("Legacy snapshot is missing its local RandomX patch.")
        sources = [directory for directory in legacy if directory != patch]
        validate_packages(sources, patch, expected_registry, expected_patch)
        if check:
            raise SetupError("Dependency uses the legacy flat layout; run setup_dependencies.py without --check first.")
        # Validate everything before the first write. Every rename retains the
        # package's complete files, permissions, metadata, and local edits.
        registry.mkdir()
        patches.mkdir()
        for directory in sources:
            directory.rename(registry / directory.name)
        patch.rename(patches / PATCH_NAME)
        return True
    if not registry.is_dir() or not patches.is_dir():
        raise SetupError("Expected dependency/registry/ and dependency/patches/ directories.")
    patch_directories = sorted(directory for directory in patches.iterdir() if directory.is_dir())
    patch = patches / PATCH_NAME
    if patch_directories != [patch]:
        raise SetupError("Expected exactly one local patch directory: patches/randomx-bindings-sys/.")
    sources = sorted(directory for directory in registry.iterdir() if directory.is_dir())
    validate_packages(sources, patch, expected_registry, expected_patch)
    return False


def apply_halo2_overlay(
    root: Path, dependency: Path, expected_registry: set[tuple[str, str]], *, check: bool,
) -> bool:
    """Apply the exact reviewed Halo2 overlay, or verify it without writes.

    Only complete baseline and complete patched states are accepted. Unknown
    edits or a partially applied patch are left untouched for manual review.
    """
    versions = {version for name, version in expected_registry if name == HALO2_PACKAGE[0]}
    if not versions:
        return False
    if versions != {HALO2_PACKAGE[1]}:
        raise SetupError("Halo2 version changed; review and update the borrowed-evaluator overlay first.")
    patch = root / "patches" / f"{HALO2_OVERLAY}.patch"
    metadata_path = patch.with_suffix(".json")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        payload = patch.read_bytes()
    except (OSError, ValueError, UnicodeError) as error:
        raise SetupError(f"Cannot read Halo2 overlay: {error}") from error
    if not isinstance(metadata, dict) or metadata.get("package") != {
        "name": HALO2_PACKAGE[0], "version": HALO2_PACKAGE[1],
    }:
        raise SetupError("Halo2 overlay metadata must identify halo2_proofs 0.3.5.")
    if hashlib.sha256(payload).hexdigest() != metadata.get("patch_sha256"):
        raise SetupError("Halo2 overlay payload checksum does not match its metadata.")
    try:
        patch_lines = payload.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise SetupError("Halo2 overlay must be a UTF-8 text patch.") from error
    unsupported = (
        "old mode ", "new mode ", "new file mode ", "deleted file mode ",
        "rename from ", "rename to ", "copy from ", "copy to ",
        "GIT binary patch", "Binary files ", "--- /dev/null", "+++ /dev/null",
    )
    if any(line.startswith(unsupported) for line in patch_lines):
        raise SetupError("Halo2 overlay must contain ordinary text-file modifications only.")
    files = metadata.get("files")
    prefix = "registry/halo2_proofs/"
    checksum_path = prefix + ".cargo-checksum.json"
    if not isinstance(files, dict) or len(files) < 2 or checksum_path not in files:
        raise SetupError("Halo2 overlay must include source files and .cargo-checksum.json.")
    targets: dict[str, Path] = {}
    states = set()
    for name, hashes in files.items():
        if not isinstance(name, str):
            raise SetupError("Halo2 overlay contains an invalid file path.")
        relative = PurePosixPath(name)
        if (
            not name.startswith(prefix) or relative.as_posix() != name
            or relative.is_absolute() or ".." in relative.parts
            or any(character in name for character in "\\:\t\r\n\0")
        ):
            raise SetupError(f"Halo2 overlay contains an invalid file path: {name!r}.")
        if (
            not isinstance(hashes, dict) or set(hashes) != {"before_sha256", "after_sha256"}
            or not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                       for value in hashes.values())
            or hashes["before_sha256"] == hashes["after_sha256"]
        ):
            raise SetupError(f"Halo2 overlay contains invalid file checksums: {name}.")
        target = dependency
        for component in relative.parts:
            target /= component
            if target.is_symlink():
                raise SetupError(f"Halo2 overlay refuses a symlinked target: {name}.")
        try:
            target.resolve(strict=True).relative_to(dependency.resolve())
            current = hashlib.sha256(target.read_bytes()).hexdigest()
        except (OSError, ValueError) as error:
            raise SetupError(f"Cannot validate Halo2 overlay target {name}: {error}") from error
        if current == hashes["before_sha256"]:
            states.add("before")
        elif current == hashes["after_sha256"]:
            states.add("after")
        else:
            raise SetupError(f"Halo2 overlay target has unrecognized local modifications: {name}.")
        targets[name] = target
    if len(states) != 1:
        raise SetupError("Halo2 overlay is partially applied; mixed source states were left untouched.")

    # Validate the patch's complete file list, even when its content is already
    # applied. This prevents metadata from overlooking additional patch targets.
    records = git("apply", "--numstat", "-z", str(patch), cwd=dependency).split("\0")
    patched_files = []
    for record in records:
        if not record:
            continue
        columns = record.split("\t")
        if len(columns) != 3 or not all(value.isdecimal() for value in columns[:2]):
            raise SetupError("Halo2 overlay must contain ordinary text-file modifications only.")
        patched_files.append(columns[2])
    if len(patched_files) != len(files) or set(patched_files) != set(files):
        raise SetupError("Halo2 overlay patch file list does not match its metadata.")
    if "after" in states:
        return False
    if check:
        raise SetupError("Halo2 borrowed-evaluator overlay is not applied; run setup_dependencies.py first.")

    # Check the complete output before touching the dependency checkout. A
    # syntactically valid patch can still disagree with its declared hashes.
    # Give the scratch tree its own repository so Git cannot inherit a parent
    # repository when TMPDIR points inside a checkout.
    with tempfile.TemporaryDirectory(prefix="kryptos-halo2-overlay-") as temporary:
        scratch = Path(temporary)
        git("init", "--quiet", str(scratch))
        for name, target in targets.items():
            staged = scratch / name
            staged.parent.mkdir(parents=True, exist_ok=True)
            staged.write_bytes(target.read_bytes())
        git("apply", "--check", "--whitespace=error", "--", str(patch), cwd=scratch)
        git("apply", "--whitespace=error", "--", str(patch), cwd=scratch)
        for name in targets:
            if hashlib.sha256((scratch / name).read_bytes()).hexdigest() != files[name]["after_sha256"]:
                raise SetupError(f"Halo2 overlay preflight checksum mismatch: {name}.")

    git("apply", "--check", "--whitespace=error", "--", str(patch), cwd=dependency)
    git("apply", "--whitespace=error", "--", str(patch), cwd=dependency)
    for name, target in targets.items():
        if hashlib.sha256(target.read_bytes()).hexdigest() != files[name]["after_sha256"]:
            raise SetupError(f"Halo2 overlay post-apply checksum mismatch: {name}.")
    return True


def prepare(
    *, root: Path = ROOT, dependency: Path = DEPENDENCY, origin: str = ORIGIN,
    check: bool = False, update: bool = False,
) -> dict[str, object]:
    if check and update:
        raise SetupError("--check and --update cannot be combined.")
    root = root.resolve()
    dependency = dependency.resolve()
    pin = read_pin(root)
    expected_registry, expected_patch = expected_packages(root)
    cloned = False
    if not dependency.exists():
        if check:
            raise SetupError(f"Dependency checkout is missing: {dependency}. Run setup_dependencies.py first.")
        git("clone", "--no-checkout", "--", origin, str(dependency))
        # Vendor checksums cover exact bytes. Keep LF source files even when
        # the host Git installation defaults to Windows CRLF conversion.
        git("config", "core.autocrlf", "false", cwd=dependency)
        git("config", "core.eol", "lf", cwd=dependency)
        git("switch", "--create", "kryptos-snapshot", pin, cwd=dependency)
        cloned = True
    if not (dependency / ".git").exists():
        raise SetupError(f"Expected an independent Git checkout at {dependency}; existing files were left untouched.")
    top_level = Path(git("rev-parse", "--show-toplevel", cwd=dependency)).resolve()
    if top_level != dependency:
        raise SetupError(f"Dependency must be its own repository, not part of {top_level}.")
    head = git("rev-parse", "HEAD", cwd=dependency)
    updated = False
    if head != pin:
        if check or not update:
            raise SetupError(
                f"Dependency HEAD is {head}, but DEPENDENCY_REV requires {pin}. "
                "No files were changed. Use --update only when this checkout is clean."
            )
        if git("status", "--porcelain=v1", "--untracked-files=all", cwd=dependency):
            raise SetupError("Dependency has local changes; --update will not overwrite them.")
        try:
            git("cat-file", "-e", pin + "^{commit}", cwd=dependency)
        except SetupError:
            git("fetch", "--no-tags", "origin", pin, cwd=dependency)
        git("switch", "--detach", pin, cwd=dependency)
        updated = True
    normalized = validate_layout(dependency, expected_registry, expected_patch, check=check)
    overlay_applied = apply_halo2_overlay(root, dependency, expected_registry, check=check)
    return {
        "path": str(dependency), "revision": pin, "registry_packages": len(expected_registry),
        "local_patches": 1, "cloned": cloned, "updated": updated, "normalized": normalized,
        "source_overlays": int(HALO2_PACKAGE in expected_registry), "overlay_applied": overlay_applied,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="Validate locally without network access or changes.")
    modes.add_argument("--update", action="store_true", help="Switch a clean existing checkout to DEPENDENCY_REV.")
    options = parser.parse_args(argv)
    try:
        result = prepare(check=options.check, update=options.update)
    except (SetupError, OSError) as error:
        print(f"Dependency setup failed: {error}", file=sys.stderr)
        return 1
    action = "Checked" if options.check else "Prepared"
    print(
        f"{action} {result['path']} at {result['revision']}: "
        f"{result['registry_packages']} registry packages and {result['local_patches']} local patch."
    )
    if result["normalized"]:
        print("Organized the legacy snapshot into registry/ and patches/; package contents were retained.")
    if result["source_overlays"]:
        action = "Applied" if result["overlay_applied"] else "Verified"
        print(f"{action} the Halo2 borrowed-evaluator source overlay.")
        if result["overlay_applied"]:
            print("Before reusing an existing build tree, run: cargo clean -p halo2_proofs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
