"""Check that differential proof comparison rejects incomplete or stale artifacts."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "benchmarks" / "halo2-buffer-validation" / "compare.py"
SPEC = importlib.util.spec_from_file_location("halo2_buffer_compare", SCRIPT)
compare = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(compare)


class Halo2BufferComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kryptos-halo2-artifact-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.baseline = self.root / "baseline"
        self.optimized = self.root / "optimized"

    def fixture(self, directory, mode="basic", k=9):
        directory.mkdir()
        vk = b"synthetic pinned VK\n"
        (directory / "vk.txt").write_bytes(vk)
        (directory / "layout.txt").write_bytes(b"synthetic layout\n")
        manifest = f"mode={mode}\nk={k}\nvk_hash={compare.digest(vk)}\n"
        for round, instances in enumerate(compare.ROUND_COUNTS[mode]):
            proof = f"synthetic {mode} proof {round}".encode("ascii")
            (directory / f"proof-{round}.bin").write_bytes(proof)
            manifest += (
                f"round={round} instances={instances} bytes={len(proof)} "
                f"hash={compare.digest(proof)}\n"
            )
        if mode == "basic":
            (directory / "proof-repeat.bin").write_bytes((directory / "proof-0.bin").read_bytes())
        (directory / "manifest.txt").write_text(manifest + "all_checks=passed\n", encoding="ascii")

    def test_accepts_complete_basic_and_stress_runs(self):
        for mode in compare.ROUND_COUNTS:
            with self.subTest(mode=mode):
                baseline, optimized = self.root / f"baseline-{mode}", self.root / f"optimized-{mode}"
                self.fixture(baseline, mode)
                self.fixture(optimized, mode)
                records = compare.compare(baseline, optimized)
                self.assertIn(("vk.txt", len(b"synthetic pinned VK\n")), records)

    def test_rejects_same_directory(self):
        self.fixture(self.baseline)
        with self.assertRaisesRegex(ValueError, "must be distinct"):
            compare.compare(self.baseline, self.baseline / ".")

    def test_rejects_missing_directory_and_manifest(self):
        with self.assertRaisesRegex(ValueError, "directory is missing"):
            compare.validate_artifacts(self.baseline)
        self.baseline.mkdir()
        with self.assertRaisesRegex(ValueError, "manifest is missing"):
            compare.validate_artifacts(self.baseline)

    def test_rejects_incomplete_or_forged_manifests(self):
        mutations = {
            "missing completion": lambda text: text.replace("all_checks=passed\n", ""),
            "completion substring": lambda text: text.replace("all_checks=passed", "not_all_checks=passed"),
            "duplicate completion": lambda text: text + "all_checks=passed\n",
            "unknown mode": lambda text: text.replace("mode=basic", "mode=unknown"),
            "out of range K": lambda text: text.replace("k=9", "k=19"),
            "malformed K": lambda text: text.replace("k=9", "k=09"),
            "wrong round index": lambda text: text.replace("round=1", "round=0"),
            "wrong instance count": lambda text: text.replace("instances=2", "instances=1"),
            "wrong proof length": lambda text: text.replace("bytes=23", "bytes=24"),
            "missing round": lambda text: "".join(line for line in text.splitlines(True) if "round=1" not in line),
            "trailing text": lambda text: text + "stale\n",
            "missing final newline": lambda text: text.removesuffix("\n"),
        }
        for index, (label, mutate) in enumerate(mutations.items()):
            with self.subTest(label=label):
                directory = self.root / f"manifest-{index}"
                self.fixture(directory)
                path = directory / "manifest.txt"
                path.write_text(mutate(path.read_text(encoding="ascii")), encoding="ascii")
                with self.assertRaises(ValueError):
                    compare.validate_artifacts(directory)

    def test_rejects_non_ascii_manifest(self):
        self.fixture(self.baseline)
        (self.baseline / "manifest.txt").write_bytes(b"\xff")
        with self.assertRaisesRegex(ValueError, "not ASCII"):
            compare.validate_artifacts(self.baseline)

    def test_rejects_missing_or_extra_artifacts(self):
        cases = ("missing-proof", "missing-repeat", "extra-proof", "extra-log", "extra-directory")
        for label in cases:
            with self.subTest(label=label):
                directory = self.root / label
                self.fixture(directory)
                if label == "missing-proof":
                    (directory / "proof-1.bin").unlink()
                elif label == "missing-repeat":
                    (directory / "proof-repeat.bin").unlink()
                elif label == "extra-directory":
                    (directory / "stale").mkdir()
                else:
                    (directory / ("proof-4.bin" if label == "extra-proof" else "run.log")).write_bytes(b"stale")
                with self.assertRaisesRegex(ValueError, "artifact set"):
                    compare.validate_artifacts(directory)

    def test_rejects_symlinked_artifacts(self):
        self.fixture(self.baseline)
        proof = self.baseline / "proof-0.bin"
        target = self.root / "proof.bin"
        target.write_bytes(proof.read_bytes())
        proof.unlink()
        proof.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "regular files"):
            compare.validate_artifacts(self.baseline)

    def test_rejects_artifact_hash_and_length_mismatches(self):
        for name in ("proof-0.bin", "vk.txt"):
            with self.subTest(name=name):
                directory = self.root / name
                self.fixture(directory)
                path = directory / name
                original = path.read_bytes()
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                with self.assertRaisesRegex(ValueError, "match"):
                    compare.validate_artifacts(directory)

    def test_rejects_wrong_deterministic_replay(self):
        self.fixture(self.baseline)
        (self.baseline / "proof-repeat.bin").write_bytes(b"different replay")
        with self.assertRaisesRegex(ValueError, "deterministic replay"):
            compare.validate_artifacts(self.baseline)

    def test_rejects_empty_layout_and_vk(self):
        for name in ("layout.txt", "vk.txt"):
            with self.subTest(name=name):
                directory = self.root / name
                self.fixture(directory)
                (directory / name).write_bytes(b"")
                with self.assertRaisesRegex(ValueError, "is empty"):
                    compare.validate_artifacts(directory)

    def test_rejects_artifact_differences_between_valid_runs(self):
        self.fixture(self.baseline)
        self.fixture(self.optimized)
        (self.optimized / "layout.txt").write_bytes(b"different layout\n")
        with self.assertRaisesRegex(ValueError, "artifact mismatch: layout.txt"):
            compare.compare(self.baseline, self.optimized)

    def test_rejects_mode_and_k_differences(self):
        self.fixture(self.baseline)
        self.fixture(self.optimized, "stress")
        with self.assertRaisesRegex(ValueError, "artifact sets differ"):
            compare.compare(self.baseline, self.optimized)
        other = self.root / "other-k"
        self.fixture(other, k=10)
        with self.assertRaisesRegex(ValueError, "artifact mismatch: manifest.txt"):
            compare.compare(self.baseline, other)


if __name__ == "__main__":
    unittest.main()
