#!/usr/bin/env python3
"""Compare deterministic baseline and optimized backend proof artifacts."""

from pathlib import Path
import hashlib
import re
import sys


ROUND_COUNTS = {"basic": (1, 2, 3), "stress": (2,)}
HEX_DIGEST = r"[0-9a-f]{64}"


def digest(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def validate_artifacts(directory: Path) -> dict[str, bytes]:
    """Require a complete canonical run and check its recorded artifact hashes."""
    if not directory.is_dir():
        raise ValueError(f"artifact directory is missing: {directory}")
    manifest_path = directory / "manifest.txt"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError(f"manifest is missing or not a regular file: {directory}")
    try:
        lines = manifest_path.read_bytes().decode("ascii").splitlines(keepends=True)
    except UnicodeDecodeError as error:
        raise ValueError(f"manifest is not ASCII: {directory}") from error
    if not lines or lines[0] not in ("mode=basic\n", "mode=stress\n"):
        raise ValueError(f"manifest has an invalid mode: {directory}")
    mode = lines[0].removeprefix("mode=").strip()
    rounds = ROUND_COUNTS[mode]
    if len(lines) != len(rounds) + 4 or lines[-1] != "all_checks=passed\n":
        raise ValueError(f"manifest is incomplete or has unexpected records: {directory}")
    k_match = re.fullmatch(r"k=([1-9][0-9]*)\n", lines[1])
    if k_match is None or not 5 <= int(k_match[1]) <= 18:
        raise ValueError(f"manifest has an invalid K: {directory}")
    vk_match = re.fullmatch(rf"vk_hash=({HEX_DIGEST})\n", lines[2])
    if vk_match is None:
        raise ValueError(f"manifest has an invalid VK hash: {directory}")

    names = {"layout.txt", "vk.txt", "manifest.txt"}
    names.update(f"proof-{round}.bin" for round in range(len(rounds)))
    if mode == "basic":
        names.add("proof-repeat.bin")
    entries = list(directory.iterdir())
    if {entry.name for entry in entries} != names:
        raise ValueError(f"artifact set is incomplete or contains unexpected entries: {directory}")
    if any(entry.is_symlink() or not entry.is_file() for entry in entries):
        raise ValueError(f"artifacts must be regular files: {directory}")
    artifacts = {name: (directory / name).read_bytes() for name in names}
    if not artifacts["layout.txt"] or not artifacts["vk.txt"]:
        raise ValueError(f"layout or VK is empty: {directory}")
    if digest(artifacts["vk.txt"]) != vk_match[1]:
        raise ValueError(f"VK hash does not match its manifest: {directory}")
    for round, instances in enumerate(rounds):
        record = re.fullmatch(
            rf"round={round} instances={instances} bytes=([1-9][0-9]*) hash=({HEX_DIGEST})\n",
            lines[round + 3],
        )
        if record is None:
            raise ValueError(f"manifest has an invalid round {round}: {directory}")
        proof = artifacts[f"proof-{round}.bin"]
        if len(proof) != int(record[1]) or digest(proof) != record[2]:
            raise ValueError(f"proof-{round}.bin does not match its manifest: {directory}")
    if mode == "basic" and artifacts["proof-repeat.bin"] != artifacts["proof-0.bin"]:
        raise ValueError(f"deterministic replay differs from proof-0.bin: {directory}")
    return artifacts


def compare(baseline: Path, optimized: Path) -> list[tuple[str, int]]:
    if baseline.resolve() == optimized.resolve():
        raise ValueError("baseline and optimized artifact directories must be distinct")
    left, right = validate_artifacts(baseline), validate_artifacts(optimized)
    if left.keys() != right.keys():
        raise ValueError("proof artifact sets differ")
    for name in sorted(left):
        if left[name] != right[name]:
            raise ValueError(f"artifact mismatch: {name}")
    return [(name, len(left[name])) for name in sorted(left)]


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: compare.py BASELINE_DIR OPTIMIZED_DIR")
    try:
        records = compare(*map(Path, sys.argv[1:]))
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
    for name, size in records:
        print(f"identical: {name} ({size} bytes)")
    print("All deterministic proof artifacts are byte-for-byte identical.")


if __name__ == "__main__":
    main()
