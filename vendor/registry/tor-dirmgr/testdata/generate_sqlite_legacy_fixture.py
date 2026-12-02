#!/usr/bin/env python3
"""Regenerate the old-system SQLite cache fixture with Python's SQLite 3.46.1.

Run this script explicitly when reviewing migration fixtures. Tests only read
its committed JSON output and need no Python or system SQLite installation.
WAL salts are random, so regeneration preserves behavior, not identical bytes.
The generated hashes authenticate each complete decoded database/WAL file.
"""
from contextlib import closing
from pathlib import Path
import hashlib
import json
import re
import sqlite3
import tempfile

HERE = Path(__file__).resolve().parent
EXPECTED_VERSION = "3.46.1"


def encode_file(path):
    data = path.read_bytes()
    spans = []
    start = 0
    for zeroes in re.finditer(rb"\x00{32,}", data):
        if zeroes.start() > start:
            spans.append([start, data[start:zeroes.start()].hex()])
        start = zeroes.end()
    if start < len(data):
        spans.append([start, data[start:].hex()])
    return {
        "name": path.name,
        "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "spans": spans,
    }


def make_fixture(schema, root, with_wal):
    path = root / "dir.sqlite3"
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(schema)
        if with_wal:
            assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
            conn.execute("PRAGMA wal_autocheckpoint=0")
        digest = "57" * 32 if with_wal else "42" * 32
        text = "legacy-system-wal-cache" if with_wal else "legacy-system-cache"
        conn.execute(
            "INSERT INTO Microdescs VALUES (?, ?, ?)",
            (digest, "2026-12-01 00:00:00+00:00", text),
        )
        conn.commit()
        result = [encode_file(path)]
        if with_wal:
            # Capture while still open: closing would checkpoint/delete the WAL.
            result.append(encode_file(root / "dir.sqlite3-wal"))
        return result


def main():
    if sqlite3.sqlite_version != EXPECTED_VERSION:
        raise SystemExit(f"need SQLite {EXPECTED_VERSION}; got {sqlite3.sqlite_version}")
    source = (HERE.parent / "src/storage/sqlite.rs").read_text()
    schema = source.split('const INSTALL_V0_SCHEMA: &str = "', 1)[1].split('";', 1)[0]
    fixture = {
        "producer": "Python stdlib sqlite3 linked to system SQLite",
        "sqlite_version": sqlite3.sqlite_version,
        "schema_version": 0,
        "schema_sha256": hashlib.sha256(schema.encode()).hexdigest(),
    }
    for variant in ("plain", "wal"):
        with tempfile.TemporaryDirectory() as directory:
            fixture[variant] = make_fixture(schema, Path(directory), variant == "wal")
    output = HERE / "sqlite-3.46.1-cache.json"
    output.write_text(json.dumps(fixture, indent=2) + "\n")
    print(output)


if __name__ == "__main__":
    main()
