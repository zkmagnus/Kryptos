#!/usr/bin/env python3
"""Verify every file recorded by the checked-in Cargo vendor manifests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "vendor" / "registry"


def verify() -> list[str]:
    errors: list[str] = []
    manifests = sorted(REGISTRY.glob("**/.cargo-checksum.json"))
    if not manifests:
        return [f"No Cargo vendor checksum manifests found under {REGISTRY}."]

    result = subprocess.run(
        ["git", "ls-files", "-z", "--", "vendor/registry"],
        cwd=ROOT,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        return [f"Cannot list tracked vendor files: {message}"]
    tracked = {
        Path(path.decode("utf-8", errors="surrogateescape")).as_posix()
        for path in result.stdout.split(b"\0")
        if path
    }

    for manifest in manifests:
        try:
            metadata = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            errors.append(f"{manifest.relative_to(ROOT)}: cannot read JSON: {error}")
            continue

        if not isinstance(metadata, dict):
            errors.append(f"{manifest.relative_to(ROOT)}: manifest must be an object.")
            continue
        files = metadata.get("files")
        if not isinstance(files, dict):
            errors.append(f"{manifest.relative_to(ROOT)}: `files` must be an object.")
            continue

        package = manifest.parent
        for name, expected in files.items():
            relative = PurePosixPath(name) if isinstance(name, str) else None
            if (
                relative is None
                or relative.is_absolute()
                or not relative.parts
                or any(part in ("", ".", "..") for part in relative.parts)
                or "\\" in name
            ):
                errors.append(f"{manifest.relative_to(ROOT)}: invalid file path {name!r}.")
                continue
            if not isinstance(expected, str) or len(expected) != 64:
                errors.append(f"{manifest.relative_to(ROOT)}: invalid SHA-256 for {name!r}.")
                continue

            source = package.joinpath(*relative.parts)
            repository_path = source.relative_to(ROOT).as_posix()
            if repository_path not in tracked:
                errors.append(f"{repository_path}: required by vendor manifest but not tracked by Git.")
                continue
            if not source.is_file():
                errors.append(f"{repository_path}: required by vendor manifest but missing.")
                continue
            actual = hashlib.sha256(source.read_bytes()).hexdigest()
            if actual != expected:
                errors.append(
                    f"{repository_path}: SHA-256 mismatch "
                    f"(expected {expected}, got {actual})."
                )

    return errors


def main() -> int:
    errors = verify()
    if errors:
        print("Cargo vendor checksum verification failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    count = len(list(REGISTRY.glob("**/.cargo-checksum.json")))
    print(f"Verified all files in {count} Cargo vendor checksum manifests.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
