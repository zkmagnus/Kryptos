#!/usr/bin/env python3
"""Prepare Kryptos' sibling dependency checkout without discarding local work.

Run from any directory. DEPENDENCY_REV pins the published source snapshot. The
initial published snapshot used a flat layout; this helper adds checksum-pinned
supplements and reviewed security replacements, moves package directories into
registry/ and patches/, then applies checked source overlays. Unrelated sources
and local work are retained.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
DEPENDENCY = ROOT.parent / "dependency"
ORIGIN = "https://github.com/zkmagnus/kryptos-dependency.git"
PATCH_NAME = "randomx-bindings-sys"
HALO2_OVERLAY = "halo2-proofs-borrowed-evaluator"
HALO2_PACKAGE = ("halo2_proofs", "0.3.5")
REGISTRY_ADDITIONS = "registry-additions.json"
WALLET_REGISTRY_ADDITIONS = "wallet-encryption-dependencies.json"
SECURITY_REGISTRY_UPDATES = "security-dependency-updates.json"
SECURITY_REGISTRY_RETIREMENTS = "security-dependency-retirements.json"
ARTI_REGISTRY_ADDITIONS = "arti-sqlite-rsa-dependencies.json"
ARTI_COMPAT_OVERLAY = "arti-sqlite-rsa-compat"
MAINTENANCE_REGISTRY_ADDITIONS = "dependency-maintenance-dependencies.json"
MAINTENANCE_COMPAT_OVERLAY = "dependency-maintenance-compat"
LOCAL_PATCH_MANIFEST = "dependency-maintenance-local.json"
TIME_COMPAT_PACKAGE = ("kryptos-time-compat", "0.1.0")
MAINTENANCE_COMPAT_PACKAGES = frozenset({
    *((name, "0.48.0") for name in (
        "tor-basic-utils", "tor-cell", "tor-checkable", "tor-config",
        "tor-dircommon", "tor-dirmgr", "tor-error", "tor-guardmgr", "tor-hscrypto",
        "tor-hsservice", "tor-key-forge", "tor-keymgr", "tor-log-ratelim",
        "tor-memquota", "tor-memquota-cost", "tor-netdir", "tor-netdoc",
        "tor-persist", "tor-proto", "tor-protover", "tor-rtcompat",
        "tor-cert", "tor-hsclient",
    )),
    ("humantime-serde", "1.1.1"), ("retry-error", "0.14.1"),
    ("pwd-grp", "1.0.2"), ("slotmap-careful", "0.9.1"),
    ("ssh-key-fork-arti", "0.6.7"), ("typed-index-collections", "3.5.0"),
    ("serde_with", "3.24.0"),
})
ARTI_COMPAT_PACKAGES = frozenset({
    ("tor-dirmgr", "0.48.0"), ("tor-llcrypto", "0.48.0"),
    ("tor-key-forge", "0.48.0"), ("ssh-key-fork-arti", "0.6.7"),
})
CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
MAX_CRATE_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_CRATE_EXPANDED_BYTES = 512 * 1024 * 1024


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


def package_layout(dependency: Path) -> tuple[list[Path], Path, bool]:
    """Inspect either supported source layout without changing it."""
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
        return sources, patch, True
    if not registry.is_dir() or not patches.is_dir():
        raise SetupError("Expected dependency/registry/ and dependency/patches/ directories.")
    patch_directories = sorted(directory for directory in patches.iterdir() if directory.is_dir())
    patch = patches / PATCH_NAME
    if patch not in patch_directories or any(
        directory.name not in (PATCH_NAME, TIME_COMPAT_PACKAGE[0])
        for directory in patch_directories
    ):
        raise SetupError("Expected exactly one local patch directory: patches/randomx-bindings-sys/.")
    sources = sorted(directory for directory in registry.iterdir() if directory.is_dir())
    return sources, patch, False


def validate_layout(
    dependency: Path, expected_registry: set[tuple[str, str]],
    expected_patch: tuple[str, str], *, check: bool,
) -> bool:
    """Validate the tree and normalize a legacy snapshot without rewriting files."""
    sources, patch, legacy = package_layout(dependency)
    validate_packages(sources, patch, expected_registry, expected_patch)
    if not legacy:
        return False
    if check:
        raise SetupError("Dependency uses the legacy flat layout; run setup_dependencies.py without --check first.")
    registry, patches = dependency / "registry", dependency / "patches"
    registry.mkdir()
    patches.mkdir()
    for directory in sources:
        directory.rename(registry / directory.name)
    patch.rename(patches / PATCH_NAME)
    return True


def registry_additions(root: Path) -> list[dict[str, str]]:
    """Read optional supplementary archive pins and match them to Cargo.lock."""
    packages = []
    try:
        for filename in (REGISTRY_ADDITIONS, WALLET_REGISTRY_ADDITIONS,
                         ARTI_REGISTRY_ADDITIONS, MAINTENANCE_REGISTRY_ADDITIONS):
            path = root / "patches" / filename
            if not path.exists():
                continue
            metadata = json.loads(path.read_text(encoding="utf-8"))
            if (
                not isinstance(metadata, dict) or set(metadata) != {"version", "packages"}
                or type(metadata["version"]) is not int or metadata["version"] != 1
                or not isinstance(metadata["packages"], list)
            ):
                raise SetupError("Supplementary registry manifest must contain version 1 and a packages list.")
            packages.extend(metadata["packages"])
        if not packages:
            return []
        with (root / "Cargo.lock").open("rb") as stream:
            locked = tomllib.load(stream)["package"]
    except (OSError, UnicodeError, ValueError, KeyError) as error:
        raise SetupError(f"Cannot read supplementary registry pins: {error}") from error
    checksums = {
        (package["name"], package["version"]): package.get("checksum")
        for package in locked if package.get("source") == CRATES_IO_SOURCE
    }
    seen = set()
    for package in packages:
        if (
            not isinstance(package, dict) or set(package) != {"name", "version", "archive_sha256"}
            or not isinstance(package["name"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", package["name"])
            or not isinstance(package["version"], str)
            or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", package["version"])
            or not isinstance(package["archive_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", package["archive_sha256"])
        ):
            raise SetupError("Supplementary registry manifest has an invalid package pin.")
        identity = (package["name"], package["version"])
        if identity in seen:
            raise SetupError(f"Duplicate supplementary registry package: {identity}.")
        if checksums.get(identity) != package["archive_sha256"]:
            raise SetupError(f"Supplementary registry checksum does not match Cargo.lock: {identity}.")
        seen.add(identity)
    return packages


def download_crate(package: dict[str, str], destination: Path) -> None:
    """Fetch an exact official archive and check its checksum before extraction."""
    name, version = package["name"], package["version"]
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    digest = hashlib.sha256()
    size = 0
    try:
        with urllib.request.urlopen(url, timeout=60) as response, destination.open("xb") as stream:
            while block := response.read(1024 * 1024):
                size += len(block)
                if size > MAX_CRATE_ARCHIVE_BYTES:
                    raise SetupError(f"Registry archive is too large: {name} {version}.")
                digest.update(block)
                stream.write(block)
    except (OSError, urllib.error.URLError) as error:
        raise SetupError(f"Cannot download {name} {version} from crates.io: {error}") from error
    if digest.hexdigest() != package["archive_sha256"]:
        raise SetupError(f"Registry archive checksum mismatch: {name} {version}.")


def unpack_crate(archive: Path, directory: Path, package: dict[str, str]) -> None:
    """Extract only ordinary files/directories after validating every tar member."""
    prefix = f"{package['name']}-{package['version']}"
    try:
        with tarfile.open(archive, "r:gz") as source:
            members = source.getmembers()
            if len(members) > 100_000:
                raise SetupError("Registry archive contains too many entries.")
            paths = set()
            files = set()
            expanded = 0
            validated = []
            for member in members:
                name = member.name.removesuffix("/")
                path = PurePosixPath(name)
                if (
                    path.is_absolute() or path.as_posix() != name or ".." in path.parts
                    or not path.parts or path.parts[0] != prefix
                    or any(character in name for character in "\\:\t\r\n\0")
                    or not (member.isfile() or member.isdir()) or member.issparse()
                    or member.size < 0
                ):
                    raise SetupError(f"Unsafe registry archive member: {member.name!r}.")
                relative = PurePosixPath(*path.parts[1:])
                if relative == PurePosixPath("."):
                    if member.isdir():
                        continue
                    raise SetupError("Registry archive root must be a directory.")
                if relative.as_posix() == ".cargo-checksum.json" or relative in paths:
                    raise SetupError(f"Duplicate or reserved registry archive path: {member.name!r}.")
                paths.add(relative)
                if member.isfile():
                    files.add(relative)
                    expanded += member.size
                if expanded > MAX_CRATE_EXPANDED_BYTES:
                    raise SetupError("Registry archive expands beyond the size limit.")
                validated.append((member, relative))
            if any(parent in files for path in paths for parent in path.parents):
                raise SetupError("Registry archive has conflicting file/directory paths.")
            directory.mkdir()
            hashes = {}
            for member, relative in validated:
                target = directory.joinpath(*relative.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = source.extractfile(member)
                if extracted is None:
                    raise SetupError(f"Cannot read registry archive file: {member.name!r}.")
                with extracted, target.open("xb") as output:
                    shutil.copyfileobj(extracted, output)
                target.chmod(0o755 if member.mode & 0o111 else 0o644)
                hashes[relative.as_posix()] = hashlib.sha256(target.read_bytes()).hexdigest()
    except (tarfile.TarError, OSError) as error:
        raise SetupError(f"Cannot safely unpack registry archive: {error}") from error
    if package_identity(directory) != (package["name"], package["version"]):
        raise SetupError("Registry archive package identity does not match its pin.")
    with (directory / ".cargo-checksum.json").open("x", encoding="utf-8") as stream:
        json.dump({"files": hashes, "package": package["archive_sha256"]}, stream, sort_keys=True)
        stream.write("\n")


def prepare_registry_additions(
    root: Path, dependency: Path, expected_registry: set[tuple[str, str]],
    expected_patch: tuple[str, str], *, check: bool,
) -> int:
    """Add only missing pinned packages; keep existing sources and edits intact."""
    packages = registry_additions(root)
    if not packages:
        return 0
    sources, patch, legacy = package_layout(dependency)
    parent = dependency if legacy else dependency / "registry"
    if parent.is_symlink():
        raise SetupError("Supplementary registry refuses a symlinked package directory.")
    present = {package_identity(path): path for path in sources}
    missing = []
    for package in packages:
        identity = (package["name"], package["version"])
        if identity not in present:
            destination = parent / f"{identity[0]}-{identity[1]}"
            if destination.exists() or destination.is_symlink():
                raise SetupError(f"Refusing to overwrite supplementary package path: {destination}.")
            missing.append((package, destination))
            continue
        existing = present[identity]
        checksum = existing / ".cargo-checksum.json"
        if existing.is_symlink() or checksum.is_symlink():
            raise SetupError(f"Supplementary registry refuses a symlinked package: {existing}.")
        try:
            current = json.loads(checksum.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as error:
            raise SetupError(f"Cannot read supplementary vendor checksum in {existing}: {error}") from error
        if not isinstance(current, dict) or current.get("package") != package["archive_sha256"]:
            raise SetupError(f"Unrecognized supplementary vendor checksum in {existing}; files were left untouched.")
    absent = {(package["name"], package["version"]) for package, _ in missing}
    # Reject unrelated layout problems before any download or package write.
    validate_packages(sources, patch, expected_registry - absent, expected_patch)
    if missing and check:
        raise SetupError("Supplementary registry packages are missing; run setup_dependencies.py without --check first.")
    if not missing:
        return 0
    with tempfile.TemporaryDirectory(prefix="kryptos-registry-additions-", dir=dependency.parent) as temporary:
        scratch = Path(temporary)
        staged = []
        for index, (package, destination) in enumerate(missing):
            archive = scratch / f"{index}.crate"
            directory = scratch / f"{index}-source"
            download_crate(package, archive)
            unpack_crate(archive, directory, package)
            staged.append((directory, destination))
        # copytree exclusively creates each destination, including empty ones;
        # it never merges downloaded files into existing user-owned directories.
        for directory, destination in staged:
            try:
                shutil.copytree(directory, destination)
            except OSError as error:
                raise SetupError(f"Cannot add supplementary package without overwriting files: {destination}: {error}") from error
    return len(staged)


def security_registry_updates(root: Path) -> list[dict]:
    """Read exact before/after source pins for reviewed registry replacements."""
    path = root / "patches" / SECURITY_REGISTRY_UPDATES
    if not path.exists():
        return []
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
        with (root / "Cargo.lock").open("rb") as stream:
            locked = tomllib.load(stream)["package"]
    except (OSError, UnicodeError, ValueError, KeyError) as error:
        raise SetupError(f"Cannot read security registry updates: {error}") from error
    if (
        not isinstance(metadata, dict) or set(metadata) != {"version", "packages"}
        or type(metadata["version"]) is not int or metadata["version"] != 1
        or not isinstance(metadata["packages"], list)
    ):
        raise SetupError("Security registry manifest must contain version 1 and a packages list.")
    checksums = {
        (package["name"], package["version"]): package.get("checksum")
        for package in locked if package.get("source") == CRATES_IO_SOURCE
    }
    seen = set()
    for package in metadata["packages"]:
        if (
            not isinstance(package, dict) or set(package) != {"name", "before", "after"}
            or not isinstance(package["name"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", package["name"])
        ):
            raise SetupError("Security registry manifest has an invalid package pin.")
        for state in ("before", "after"):
            pin = package[state]
            if (
                not isinstance(pin, dict)
                or set(pin) != {"version", "archive_sha256", "vendor_checksum_sha256"}
                or not isinstance(pin["version"], str)
                or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", pin["version"])
                or not all(isinstance(pin[key], str) and re.fullmatch(r"[0-9a-f]{64}", pin[key])
                           for key in ("archive_sha256", "vendor_checksum_sha256"))
            ):
                raise SetupError("Security registry manifest has an invalid source pin.")
        name = package["name"]
        old = (name, package["before"]["version"])
        new = (name, package["after"]["version"])
        if name in seen or old == new or old in checksums:
            raise SetupError(f"Ambiguous security registry replacement: {name}.")
        if checksums.get(new) != package["after"]["archive_sha256"]:
            raise SetupError(f"Security registry checksum does not match Cargo.lock: {new}.")
        seen.add(name)
    return metadata["packages"]


def verify_registry_update_source(directory: Path, pin: dict) -> None:
    """Authenticate the checksum manifest and every source file before replacement."""
    try:
        checksum = directory / ".cargo-checksum.json"
        if directory.is_symlink() or checksum.is_symlink():
            raise SetupError(f"Security registry update refuses symlinks: {directory}.")
        payload = checksum.read_bytes()
        if hashlib.sha256(payload).hexdigest() != pin["vendor_checksum_sha256"]:
            raise SetupError(f"Security registry checksum metadata has local modifications: {directory}.")
        metadata = json.loads(payload)
        files = metadata["files"]
        if metadata.get("package") != pin["archive_sha256"] or not isinstance(files, dict):
            raise SetupError(f"Security registry source does not match its archive pin: {directory}.")
        actual = set()
        for source in directory.rglob("*"):
            if source.is_symlink() or not (source.is_file() or source.is_dir()):
                raise SetupError(f"Security registry update refuses special files: {source}.")
            if source.is_file() and source != checksum:
                actual.add(source.relative_to(directory).as_posix())
        if actual != set(files):
            raise SetupError(f"Security registry source has unrecognized local files: {directory}.")
        for name, digest in files.items():
            relative = PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != name:
                raise SetupError(f"Invalid security registry checksum path: {name!r}.")
            if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
                raise SetupError(f"Security registry source has local modifications: {directory / name}.")
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SetupError(f"Cannot verify security registry source {directory}: {error}") from error


def copy_registry_tree_contents(source: Path, destination: Path) -> None:
    """Copy into a reserved directory without replacing existing files or paths."""
    directories = [(source, destination)]
    for entry in sorted(source.rglob("*"), key=lambda path: (len(path.parts), path.as_posix())):
        target = destination / entry.relative_to(source)
        if entry.is_symlink():
            target.symlink_to(os.readlink(entry), target_is_directory=entry.is_dir())
        elif entry.is_dir():
            target.mkdir()
            directories.append((entry, target))
        elif entry.is_file():
            with entry.open("rb") as original, target.open("xb") as output:
                shutil.copyfileobj(original, output)
            shutil.copystat(entry, target)
        else:
            raise SetupError(f"Cannot copy a special registry source file: {entry}.")
    for original, target in reversed(directories):
        shutil.copystat(original, target)


def registry_retirements(root: Path) -> list[dict]:
    """Read authenticated obsolete source pins; never retire a locked package."""
    path = root / "patches" / SECURITY_REGISTRY_RETIREMENTS
    if not path.exists():
        return []
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
        with (root / "Cargo.lock").open("rb") as stream:
            locked = tomllib.load(stream)["package"]
    except (OSError, UnicodeError, ValueError, KeyError) as error:
        raise SetupError(f"Cannot read registry source retirements: {error}") from error
    if (
        not isinstance(metadata, dict) or set(metadata) != {"version", "packages"}
        or type(metadata["version"]) is not int or metadata["version"] != 1
        or not isinstance(metadata["packages"], list)
    ):
        raise SetupError("Registry retirements must contain version 1 and a packages list.")
    locked_identities = {(package["name"], package["version"]) for package in locked}
    seen = set()
    for package in metadata["packages"]:
        required = {"name", "version", "archive_sha256", "vendor_checksum_sha256"}
        if (
            not isinstance(package, dict)
            or not required <= set(package)
            or set(package) - required - {"alternate_vendor_checksum_sha256"}
            or not isinstance(package["name"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", package["name"])
            or not isinstance(package["version"], str)
            or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", package["version"])
            or not all(isinstance(package[key], str) and re.fullmatch(r"[0-9a-f]{64}", package[key])
                       for key in ("archive_sha256", "vendor_checksum_sha256"))
        ):
            raise SetupError("Registry retirements have an invalid source pin.")
        if "alternate_vendor_checksum_sha256" in package:
            alternates = package["alternate_vendor_checksum_sha256"]
            if (
                not isinstance(alternates, list) or not alternates
                or any(not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                       for digest in alternates)
                or len(set(alternates)) != len(alternates)
                or package["vendor_checksum_sha256"] in alternates
            ):
                raise SetupError("Registry retirements have an invalid alternate source pin.")
        identity = (package["name"], package["version"])
        if identity in locked_identities or identity in seen:
            raise SetupError(f"Registry retirement must be unique and absent from Cargo.lock: {identity}.")
        seen.add(identity)
    return metadata["packages"]


def retirement_source_pin(directory: Path, pin: dict) -> dict:
    """Select only an explicitly reviewed pristine or overlaid source state."""
    if not pin.get("alternate_vendor_checksum_sha256"):
        return pin
    checksum = directory / ".cargo-checksum.json"
    if directory.is_symlink() or checksum.is_symlink():
        raise SetupError(f"Registry retirement refuses symlinks: {directory}.")
    try:
        current = hashlib.sha256(checksum.read_bytes()).hexdigest()
    except OSError as error:
        raise SetupError(f"Cannot read registry retirement source metadata: {checksum}: {error}") from error
    allowed = [pin["vendor_checksum_sha256"], *pin["alternate_vendor_checksum_sha256"]]
    if current not in allowed:
        raise SetupError(f"Registry retirement checksum metadata has local modifications: {directory}.")
    # Full source/archive verification and all later rechecks still use one
    # exact checksum pin, including when staging or restoring the source tree.
    return {**pin, "vendor_checksum_sha256": current}


def prepare_registry_retirements(root: Path, dependency: Path, *, check: bool) -> int:
    """Relocate only authenticated obsolete sources outside Cargo's registry.

    Retired packages stay under dependency/retired/ with all source bytes,
    modes and timestamps intact. Unknown local work is never discarded.
    """
    packages = registry_retirements(root)
    if not packages:
        return 0
    sources, _, legacy = package_layout(dependency)
    if (dependency if legacy else dependency / "registry").is_symlink():
        raise SetupError("Registry retirements refuse a symlinked package directory.")
    present = {package_identity(path): path for path in sources}
    archive_parent = dependency / "retired"
    if archive_parent.is_symlink() or (archive_parent.exists() and not archive_parent.is_dir()):
        raise SetupError("Registry retirements refuse a symlinked or non-directory archive path.")
    pending = []
    for package in packages:
        identity = (package["name"], package["version"])
        source = present.get(identity)
        destination = archive_parent / f"{identity[0]}-{identity[1]}"
        if destination.exists() or destination.is_symlink():
            if source is not None:
                raise SetupError(f"Registry retirement archive path already exists: {destination}.")
            verify_registry_update_source(destination, retirement_source_pin(destination, package))
            continue
        if source is not None:
            source_pin = retirement_source_pin(source, package)
            verify_registry_update_source(source, source_pin)
            pending.append((source_pin, source, destination))
    if pending and check:
        raise SetupError("Obsolete registry sources are not archived; run setup_dependencies.py first.")
    if not pending:
        return 0
    scratch = Path(tempfile.mkdtemp(prefix="kryptos-registry-retirements-", dir=dependency.parent))
    try:
        staged = []
        for index, (package, source, destination) in enumerate(pending):
            directory = scratch / f"{index}-source"
            shutil.copytree(source, directory)
            verify_registry_update_source(directory, package)
            staged.append((directory, source, destination, scratch / f"{index}-backup",
                           {"before": package, "after": package}))
        archive_parent.mkdir(exist_ok=True)
        if archive_parent.is_symlink():
            raise SetupError("Registry retirements refuse a symlinked archive path.")
    except BaseException:
        shutil.rmtree(scratch)
        raise
    install_registry_source_trees(staged, scratch)
    return len(staged)


def prepare_registry_updates(
    root: Path, dependency: Path, expected_registry: set[tuple[str, str]],
    expected_patch: tuple[str, str], *, check: bool,
) -> int:
    """Stage all reviewed archives, then replace only authenticated old sources."""
    packages = security_registry_updates(root)
    if not packages:
        return 0
    sources, patch, legacy = package_layout(dependency)
    parent = dependency if legacy else dependency / "registry"
    if parent.is_symlink():
        raise SetupError("Security registry update refuses a symlinked package directory.")
    present = {package_identity(path): path for path in sources}
    projected = set(expected_registry)
    # Supplementary archives may not have been installed in the base snapshot yet.
    for package in registry_additions(root):
        identity = (package["name"], package["version"])
        if identity not in present:
            projected.discard(identity)
    pending = []
    for package in packages:
        name, before, after = package["name"], package["before"], package["after"]
        old, new = (name, before["version"]), (name, after["version"])
        if new in present:
            verify_registry_update_source(present[new], overlay_source_pin(root, present[new], after))
            continue
        if old not in present:
            raise SetupError(f"Security registry update is missing its known baseline: {old}.")
        verify_registry_update_source(present[old], before)
        destination = parent / f"{name}-{after['version']}"
        if destination.exists() or destination.is_symlink():
            raise SetupError(f"Refusing to overwrite security registry package path: {destination}.")
        projected.remove(new)
        projected.add(old)
        pending.append((package, present[old], destination))
    validate_packages(sources, patch, projected, expected_patch)
    if pending and check:
        raise SetupError("Security registry updates are not installed; run setup_dependencies.py without --check first.")
    if not pending:
        return 0
    # Explicit cleanup keeps original sources recoverable if restoration fails.
    scratch = Path(tempfile.mkdtemp(prefix="kryptos-registry-updates-", dir=dependency.parent))
    try:
        staged = []
        for index, (package, source, destination) in enumerate(pending):
            pin = {"name": package["name"], **package["after"]}
            archive, directory = scratch / f"{index}.crate", scratch / f"{index}-source"
            download_crate(pin, archive)
            unpack_crate(archive, directory, pin)
            verify_registry_update_source(directory, pin)
            staged.append((directory, source, destination, scratch / f"{index}-backup", package))
    except BaseException:
        shutil.rmtree(scratch)
        raise
    install_registry_source_trees(staged, scratch)
    return len(staged)


def install_registry_source_trees(staged: list[tuple], scratch: Path) -> None:
    """Install authenticated trees, preserving recovery sources on any restore failure."""
    retain_recovery = False
    try:
        # Downloads can take minutes. Recheck every baseline before changing any
        # package so work saved during that interval is never discarded.
        for _, source, destination, _, package in staged:
            verify_registry_update_source(source, package["before"])
            if destination != source and (destination.exists() or destination.is_symlink()):
                raise SetupError(f"Refusing to overwrite security registry package path: {destination}.")
        moved = []
        # Unexpected interruptions must retain originals too. Cleanup becomes
        # safe only after either a complete commit or a complete restoration.
        retain_recovery = True
        try:
            for directory, source, destination, backup, package in staged:
                # A rename retains the baseline until every replacement succeeds.
                source.rename(backup)
                moved.append((source, destination, backup, package, False))
                verify_registry_update_source(backup, package["before"])
                # mkdir and exclusive file creation also reject a path created
                # between the preflight above and this installation.
                destination.mkdir()
                moved[-1] = (source, destination, backup, package, True)
                copy_registry_tree_contents(directory, destination)
            # An editor may still hold a moved baseline file open. Authenticate
            # both trees again before any backup is eligible for deletion.
            for _, destination, backup, package, _ in moved:
                verify_registry_update_source(backup, package["before"])
                verify_registry_update_source(destination, package["after"])
            retain_recovery = False
        except (OSError, SetupError) as error:
            recovery = []
            for source, destination, backup, package, created in reversed(moved):
                if created:
                    try:
                        verify_registry_update_source(destination, package["after"])
                        destination.rename(scratch / (backup.name + "-failed"))
                    except (OSError, SetupError):
                        # Keep modified/partial destinations rather than deleting
                        # files that another process may have just written.
                        recovery.append(str(destination))
                try:
                    if backup.is_symlink() or not backup.is_dir():
                        raise SetupError(f"Moved registry source changed type; retained at {backup}.")
                    source.mkdir()
                    copy_registry_tree_contents(backup, source)
                except (OSError, SetupError):
                    recovery.append(str(backup))
            if recovery:
                retain_recovery = True
                raise SetupError(
                    f"Security registry update failed: {error}. Recovery sources retained in {scratch}; "
                    f"inspect these paths before retrying: {', '.join(recovery)}."
                ) from error
            retain_recovery = False
            raise SetupError(f"Cannot install security registry updates; restored baseline: {error}") from error
    finally:
        if not retain_recovery:
            shutil.rmtree(scratch)



def local_patch_pin(root: Path) -> dict | None:
    """Authenticate the application-owned adapter against explicit source pins."""
    path = root / "patches" / LOCAL_PATCH_MANIFEST
    try:
        with (root / "Cargo.lock").open("rb") as stream:
            locked = tomllib.load(stream)["package"]
        pins = [package for package in locked if package.get("name") == TIME_COMPAT_PACKAGE[0]]
        if not path.exists() and not pins:
            return None
        metadata = json.loads(path.read_text(encoding="utf-8"))
        if (
            not isinstance(metadata, dict) or set(metadata) != {"version", "packages"}
            or type(metadata["version"]) is not int or metadata["version"] != 1
            or not isinstance(metadata["packages"], list) or len(metadata["packages"]) != 1
        ):
            raise SetupError("Local patch manifest must declare exactly one reviewed application patch.")
        pin = metadata["packages"][0]
        if (
            not isinstance(pin, dict) or set(pin) != {"name", "version", "files"}
            or (pin["name"], pin["version"]) != TIME_COMPAT_PACKAGE
            or len(pins) != 1 or pins[0].get("source") is not None
            or (pins[0]["name"], pins[0]["version"]) != TIME_COMPAT_PACKAGE
        ):
            raise SetupError("Local patch identity does not match the reviewed Cargo.lock path package.")
        if any(path.is_symlink() for path in (root / "vendor", root / "vendor" / "patches")):
            raise SetupError("Local patch refuses a symlinked source parent directory.")
        verify_local_patch(root / "vendor" / "patches" / pin["name"], pin)
        return pin
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
        raise SetupError(f"Cannot read application-owned local patch pins: {error}") from error


def verify_local_patch(directory: Path, pin: dict) -> None:
    """Reject unknown files, symlinks, or source edits in an owned patch tree."""
    files = pin["files"]
    if not isinstance(files, dict) or not files:
        raise SetupError("Local patch must declare its complete source file hashes.")
    if directory.is_symlink() or not directory.is_dir():
        raise SetupError(f"Local patch source must be an ordinary directory: {directory}.")
    actual = set()
    for source in directory.rglob("*"):
        if source.is_symlink() or not (source.is_dir() or source.is_file()):
            raise SetupError(f"Local patch refuses symlinks and special files: {source}.")
        if source.is_file():
            actual.add(source.relative_to(directory).as_posix())
    if actual != set(files):
        raise SetupError(f"Local patch source has unrecognized or missing files: {directory}.")
    for name, digest in files.items():
        relative = PurePosixPath(name) if isinstance(name, str) else PurePosixPath()
        if (
            not isinstance(name, str) or not relative.parts or relative.is_absolute()
            or ".." in relative.parts or relative.as_posix() != name
            or any(character in name for character in "\\:\t\r\n\0")
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise SetupError(f"Local patch has an invalid source hash: {name!r}.")
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != digest:
            raise SetupError(f"Local patch source has local modifications: {directory / name}.")
    if package_identity(directory) != (pin["name"], pin["version"]):
        raise SetupError(f"Local patch source identity is incorrect: {directory}.")


def prepare_local_patch(root: Path, dependency: Path, pin: dict | None, *, check: bool) -> bool:
    """Copy the exact owned patch once; subsequent checks stay offline/read-only."""
    if (dependency / "patches").is_symlink():
        raise SetupError("Local patch refuses a symlinked destination parent directory.")
    destination = dependency / "patches" / TIME_COMPAT_PACKAGE[0]
    if pin is None:
        if destination.exists() or destination.is_symlink():
            raise SetupError("Unexpected local time compatibility patch is not pinned by Cargo.lock.")
        return False
    source = root / "vendor" / "patches" / pin["name"]
    if destination.exists() or destination.is_symlink():
        verify_local_patch(destination, pin)
        return False
    if check:
        raise SetupError("Application-owned local patch is missing; run setup_dependencies.py first.")
    # Stage and authenticate before exclusively reserving the destination.
    with tempfile.TemporaryDirectory(prefix="kryptos-local-patch-", dir=dependency.parent) as temporary:
        staged = Path(temporary) / pin["name"]
        shutil.copytree(source, staged)
        verify_local_patch(staged, pin)
        verify_local_patch(source, pin)
        try:
            destination.mkdir()
            copy_registry_tree_contents(staged, destination)
        except OSError as error:
            raise SetupError(f"Cannot install local patch without overwriting files: {destination}: {error}") from error
        verify_local_patch(destination, pin)
    return True


def overlay_metadata(root: Path, overlay_name: str) -> dict | None:
    """Read an authenticated successor declaration before trusting its hashes."""
    allowed = {ARTI_COMPAT_OVERLAY: ARTI_COMPAT_PACKAGES,
               MAINTENANCE_COMPAT_OVERLAY: MAINTENANCE_COMPAT_PACKAGES}
    if overlay_name not in allowed:
        raise SetupError("Unknown registry source overlay.")
    patch = root / "patches" / f"{overlay_name}.patch"
    manifest = patch.with_suffix(".json")
    if not patch.exists() and not manifest.exists():
        return None
    try:
        metadata = json.loads(manifest.read_text(encoding="utf-8"))
        if (
            not isinstance(metadata, dict)
            or set(metadata) != {"version", "packages", "patch_sha256", "files"}
            or type(metadata["version"]) is not int or metadata["version"] != 1
            or not isinstance(metadata["packages"], list) or not metadata["packages"]
            or not isinstance(metadata["files"], dict) or not metadata["files"]
            or hashlib.sha256(patch.read_bytes()).hexdigest() != metadata["patch_sha256"]
        ):
            raise SetupError(f"Invalid authenticated successor overlay: {overlay_name}.")
        with (root / "Cargo.lock").open("rb") as stream:
            packages = tomllib.load(stream)["package"]
        locked = {(p["name"], p["version"]): p.get("checksum") for p in packages
                  if p.get("source") == CRATES_IO_SOURCE}
        names = set()
        for pin in metadata["packages"]:
            identity = (pin["name"], pin["version"])
            if (
                set(pin) != {"name", "version", "archive_sha256"}
                or identity not in allowed[overlay_name] or pin["name"] in names
                or locked.get(identity) != pin["archive_sha256"]
            ):
                raise SetupError(f"Successor overlay package is outside its reviewed scope: {identity}.")
            names.add(pin["name"])
        for name, hashes in metadata["files"].items():
            relative = PurePosixPath(name)
            if (
                len(relative.parts) < 3 or relative.parts[0] != "registry"
                or relative.parts[1] not in names or relative.as_posix() != name
                or relative.is_absolute() or ".." in relative.parts
                or any(character in name for character in "\\:\t\r\n\0")
                or not isinstance(hashes, dict) or set(hashes) != {"before_sha256", "after_sha256"}
                or not isinstance(hashes["after_sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", hashes["after_sha256"])
                or (hashes["before_sha256"] is not None and (
                    not isinstance(hashes["before_sha256"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", hashes["before_sha256"])
                ))
            ):
                raise SetupError(f"Invalid successor overlay source path or hashes: {name!r}.")
        return metadata
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as error:
        raise SetupError(f"Cannot read successor overlay {overlay_name}: {error}") from error


def overlay_source_pin(
    root: Path, directory: Path, pin: dict,
    overlays: tuple[str, ...] = (ARTI_COMPAT_OVERLAY, MAINTENANCE_COMPAT_OVERLAY),
) -> dict:
    """Follow only exact archive/checksum links through ordered source overlays."""
    checksum_path = directory / ".cargo-checksum.json"
    if directory.is_symlink() or checksum_path.is_symlink():
        raise SetupError(f"Security registry update refuses symlinks: {directory}.")
    current = hashlib.sha256(checksum_path.read_bytes()).hexdigest()
    result = pin
    if current == result["vendor_checksum_sha256"]:
        return result
    identity = package_identity(directory)
    for overlay_name in overlays:
        metadata = overlay_metadata(root, overlay_name)
        if metadata is None:
            continue
        package = next((package for package in metadata["packages"]
                        if (package["name"], package["version"]) == identity), None)
        if package is None:
            continue
        checksum = metadata["files"].get(f"registry/{identity[0]}/.cargo-checksum.json")
        if checksum is None or checksum["before_sha256"] != result["vendor_checksum_sha256"]:
            continue
        if package["archive_sha256"] != result["archive_sha256"]:
            raise SetupError(f"Successor overlay changes its package archive identity: {identity}.")
        result = {**result, "vendor_checksum_sha256": checksum["after_sha256"]}
        if current == result["vendor_checksum_sha256"]:
            return result
    return pin


def overlay_successor_files(
    root: Path, metadata: dict, overlays: tuple[str, ...], installed: dict,
) -> dict[str, str]:
    """Recognize a complete final package without weakening earlier overlay checks."""
    result = {}
    files = metadata["files"]
    if not isinstance(files, dict) or any(
        not isinstance(hashes, dict)
        or set(hashes) != {"before_sha256", "after_sha256"}
        or not isinstance(hashes["after_sha256"], str)
        for hashes in files.values()
    ):
        raise SetupError("Registry overlay must declare valid source hashes.")
    for package in metadata["packages"]:
        name = package["name"]
        checksum_name = f"registry/{name}/.cargo-checksum.json"
        if checksum_name not in metadata["files"]:
            continue
        checksum = metadata["files"][checksum_name]["after_sha256"]
        original = {path: hashes["after_sha256"] for path, hashes in metadata["files"].items()
                    if path.startswith(f"registry/{name}/")}
        final = dict(original)
        for overlay_name in overlays:
            successor = overlay_metadata(root, overlay_name)
            if successor is None or package not in successor["packages"]:
                continue
            changed = successor["files"].get(checksum_name)
            if changed is None or changed["before_sha256"] != checksum:
                raise SetupError(f"Successor overlay does not continue the authenticated package state: {name}.")
            for path, hashes in successor["files"].items():
                if path in final:
                    if hashes["before_sha256"] != final[path]:
                        raise SetupError(f"Successor overlay source hashes do not join: {path}.")
                    final[path] = hashes["after_sha256"]
            checksum = changed["after_sha256"]
        identity = (name, package["version"])
        directory = installed[identity]
        checksum_path = directory / ".cargo-checksum.json"
        if directory.is_symlink() or checksum_path.is_symlink():
            raise SetupError(f"Registry overlay refuses symlinked package checksum metadata: {directory}.")
        current = hashlib.sha256(checksum_path.read_bytes()).hexdigest()
        if current == checksum:
            result.update(final)
    return result


def apply_arti_compat_overlay(
    root: Path, dependency: Path, expected_registry: set[tuple[str, str]], *, check: bool,
    overlay_name: str = ARTI_COMPAT_OVERLAY,
    allowed_packages: frozenset = ARTI_COMPAT_PACKAGES,
    label: str = "Arti compatibility overlay",
    following_overlays: tuple[str, ...] = (MAINTENANCE_COMPAT_OVERLAY,),
) -> bool:
    """Apply the reviewed SQLite/RSA compatibility patch to exact Arti packages.

    Patch paths use canonical package names; installed directories are resolved
    by identity, including snapshots using version-suffixed directory names.
    """
    patch = root / "patches" / f"{overlay_name}.patch"
    metadata_path = patch.with_suffix(".json")
    if not patch.exists() and not metadata_path.exists():
        return False
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        payload = patch.read_bytes()
        with (root / "Cargo.lock").open("rb") as stream:
            locked = tomllib.load(stream)["package"]
    except (OSError, UnicodeError, ValueError, KeyError) as error:
        raise SetupError(f"Cannot read {label}: {error}") from error
    if (
        not isinstance(metadata, dict)
        or set(metadata) != {"version", "packages", "patch_sha256", "files"}
        or type(metadata["version"]) is not int or metadata["version"] != 1
        or not isinstance(metadata["packages"], list) or not metadata["packages"]
    ):
        raise SetupError(f"{label} must declare version 1 and exact package pins.")
    if hashlib.sha256(payload).hexdigest() != metadata["patch_sha256"]:
        raise SetupError(f"{label} payload checksum mismatch.")
    checksums = {
        (package["name"], package["version"]): package.get("checksum")
        for package in locked if package.get("source") == CRATES_IO_SOURCE
    }
    directories, _, legacy = package_layout(dependency)
    if legacy:
        raise SetupError(f"{label} requires the normalized registry layout.")
    installed = {package_identity(path): path for path in directories}
    packages = {}
    for package in metadata["packages"]:
        if (
            not isinstance(package, dict) or set(package) != {"name", "version", "archive_sha256"}
            or not isinstance(package["name"], str) or not isinstance(package["version"], str)
            or not isinstance(package["archive_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", package["archive_sha256"])
        ):
            raise SetupError(f"{label} has an invalid package pin.")
        identity = (package["name"], package["version"])
        if (
            identity not in allowed_packages or identity not in expected_registry
            or identity not in installed or package["name"] in packages
            or checksums.get(identity) != package["archive_sha256"]
        ):
            raise SetupError(f"{label} package is outside its reviewed scope: {identity}.")
        packages[package["name"]] = (package, installed[identity])

    successors = overlay_successor_files(root, metadata, following_overlays, installed)
    files, targets, states = metadata["files"], {}, set()
    if not isinstance(files, dict) or not files:
        raise SetupError(f"{label} must declare changed files and vendor checksums.")
    for name, hashes in files.items():
        relative = PurePosixPath(name) if isinstance(name, str) else PurePosixPath()
        if (
            not isinstance(name, str) or len(relative.parts) < 3 or relative.parts[0] != "registry"
            or relative.parts[1] not in packages or relative.as_posix() != name
            or relative.is_absolute() or ".." in relative.parts
            or any(character in name for character in "\\:\t\r\n\0")
        ):
            raise SetupError(f"{label} has an invalid file path: {name!r}.")
        if (
            not isinstance(hashes, dict) or set(hashes) != {"before_sha256", "after_sha256"}
            or not isinstance(hashes["after_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", hashes["after_sha256"])
            or (hashes["before_sha256"] is not None and (
                not isinstance(hashes["before_sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", hashes["before_sha256"])
            ))
            or hashes["before_sha256"] == hashes["after_sha256"]
        ):
            raise SetupError(f"{label} has invalid file checksums: {name}.")
        target = packages[relative.parts[1]][1]
        for component in relative.parts[2:]:
            if target.is_symlink():
                raise SetupError(f"{label} refuses a symlinked target: {name}.")
            target /= component
        if target.is_symlink():
            raise SetupError(f"{label} refuses a symlinked target: {name}.")
        try:
            target.resolve(strict=False).relative_to(dependency.resolve())
            if target.exists() and not target.is_file():
                raise SetupError(f"{label} refuses a non-file target: {name}.")
            current = hashlib.sha256(target.read_bytes()).hexdigest() if target.exists() else None
        except (OSError, ValueError) as error:
            raise SetupError(f"Cannot validate {label} target {name}: {error}") from error
        after_hash = successors.get(name, hashes["after_sha256"])
        state = next((state for state in ("before", "after")
                      if current == (after_hash if state == "after" else hashes["before_sha256"])), None)
        if state is None:
            raise SetupError(f"{label} has unrecognized local modifications: {name}.")
        states.add(state)
        targets[name] = target
    if len(states) != 1:
        raise SetupError(f"{label} is partially applied; mixed states were left untouched.")
    state = states.pop()
    pins = {}
    for name, (package, directory) in packages.items():
        checksum_name = f"registry/{name}/.cargo-checksum.json"
        if (checksum_name not in files or files[checksum_name]["before_sha256"] is None) or not any(
            name.startswith(f"registry/{package['name']}/") and name != checksum_name for name in files
        ):
            raise SetupError(f"{label} must include each package's vendor checksum and source changes.")
        pins[name] = {
            position: {"archive_sha256": package["archive_sha256"],
                       "vendor_checksum_sha256": files[checksum_name][f"{position}_sha256"]}
            for position in ("before", "after")
        }
        source_pin = pins[name][state]
        if state == "after":
            source_pin = overlay_source_pin(root, directory, source_pin, following_overlays)
        verify_registry_update_source(directory, source_pin)
    unsupported = (
        "old mode ", "new mode ", "deleted file mode ",
        "rename from ", "rename to ", "copy from ", "copy to ",
        "GIT binary patch", "Binary files ", "+++ /dev/null",
    )
    try:
        patch_lines = payload.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise SetupError(f"{label} must contain UTF-8 text changes.") from error
    if any(line.startswith(unsupported) or (
        line.startswith("new file mode ") and line not in ("new file mode 100644", "new file mode 100755")
    ) for line in patch_lines):
        raise SetupError(f"{label} must contain ordinary text-file changes or additions only.")
    records = git("apply", "--numstat", "-z", str(patch), cwd=dependency).split("\0")
    patched = []
    for record in records:
        if not record:
            continue
        columns = record.split("\t")
        if len(columns) != 3 or not all(value.isdecimal() for value in columns[:2]):
            raise SetupError(f"{label} must contain ordinary text-file changes or additions only.")
        patched.append(columns[2])
    if len(patched) != len(files) or set(patched) != set(files):
        raise SetupError(f"{label} patch file list does not match its metadata.")
    if state == "after":
        return False
    if check:
        raise SetupError(f"{label} is not applied; run setup_dependencies.py first.")

    scratch = Path(tempfile.mkdtemp(prefix=("kryptos-arti-compat-overlay-" if overlay_name == ARTI_COMPAT_OVERLAY
                                              else "kryptos-maintenance-compat-overlay-"), dir=dependency.parent))
    try:
        git("init", "--quiet", str(scratch))
        for name, (_, directory) in packages.items():
            shutil.copytree(directory, scratch / "registry" / name)
        git("apply", "--check", "--whitespace=error", "--", str(patch), cwd=scratch)
        git("apply", "--whitespace=error", "--", str(patch), cwd=scratch)
        for name, hashes in files.items():
            if hashlib.sha256((scratch / name).read_bytes()).hexdigest() != hashes["after_sha256"]:
                raise SetupError(f"{label} preflight checksum mismatch: {name}.")
        staged = []
        for index, (name, (_, directory)) in enumerate(packages.items()):
            output = scratch / "registry" / name
            verify_registry_update_source(output, pins[name]["after"])
            staged.append((output, directory, directory, scratch / f"{index}-backup", pins[name]))
    except BaseException:
        shutil.rmtree(scratch)
        raise
    install_registry_source_trees(staged, scratch)
    return True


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
    local_patch = local_patch_pin(root)
    registry_retired = prepare_registry_retirements(root, dependency, check=check)
    registry_updated = prepare_registry_updates(
        root, dependency, expected_registry, expected_patch, check=check,
    )
    registry_added = prepare_registry_additions(
        root, dependency, expected_registry, expected_patch, check=check,
    )
    normalized = validate_layout(dependency, expected_registry, expected_patch, check=check)
    local_patch_added = prepare_local_patch(root, dependency, local_patch, check=check)
    arti_overlay_applied = apply_arti_compat_overlay(root, dependency, expected_registry, check=check)
    maintenance_overlay_applied = apply_arti_compat_overlay(
        root, dependency, expected_registry, check=check,
        overlay_name=MAINTENANCE_COMPAT_OVERLAY, allowed_packages=MAINTENANCE_COMPAT_PACKAGES,
        label="Dependency maintenance overlay", following_overlays=(),
    )
    overlay_applied = apply_halo2_overlay(root, dependency, expected_registry, check=check)
    return {
        "path": str(dependency), "revision": pin, "registry_packages": len(expected_registry),
        "local_patches": 1 + int(local_patch is not None), "cloned": cloned, "updated": updated, "normalized": normalized,
        "source_overlays": int(HALO2_PACKAGE in expected_registry), "overlay_applied": overlay_applied,
        "registry_added": registry_added,
        "registry_updated": registry_updated,
        "registry_retired": registry_retired,
        "arti_overlay_applied": arti_overlay_applied,
        "maintenance_overlay_applied": maintenance_overlay_applied,
        "local_patch_added": local_patch_added,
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
    if result["registry_added"]:
        print(f"Added {result['registry_added']} checksum-pinned registry packages from crates.io.")
    if result["registry_updated"]:
        print(f"Updated {result['registry_updated']} registry packages from reviewed security archive pins.")
    if result["registry_retired"]:
        print(f"Retained {result['registry_retired']} obsolete registry source packages under retired/.")
    if result["arti_overlay_applied"]:
        print("Applied the reviewed Arti SQLite/RSA compatibility source overlay.")
        print("Before reusing an existing build tree, run: cargo clean -p tor-dirmgr -p tor-llcrypto -p tor-key-forge -p ssh-key-fork-arti")
    if result["local_patch_added"]:
        print("Installed the authenticated application-owned time compatibility patch.")
    if result["maintenance_overlay_applied"]:
        print("Applied the reviewed dependency maintenance source overlay.")
    if result["source_overlays"]:
        action = "Applied" if result["overlay_applied"] else "Verified"
        print(f"{action} the Halo2 borrowed-evaluator source overlay.")
        if result["overlay_applied"]:
            print("Before reusing an existing build tree, run: cargo clean -p halo2_proofs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
