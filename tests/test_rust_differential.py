"""Rust/Python differential wire validation; runs when cargo is available."""
import json
import pathlib
import shutil
import subprocess
import unittest
from physical_protocols.core import Frame, encode, decode

ROOT = pathlib.Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "conformance/mpcc-v0.1-vectors.json").read_text())

@unittest.skipUnless(shutil.which("cargo"), "Cargo unavailable; run in Rust CI")
class RustDifferentialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("cargo"):
            return
        subprocess.run(["cargo", "build", "--locked", "--manifest-path",
                        str(ROOT / "rust/Cargo.toml"), "--bin", "mpcc-roundtrip"],
                       check=True, timeout=120)
        cls.binary = ROOT / "rust/target/debug/mpcc-roundtrip"

    def rust(self, frame_hex):
        return subprocess.run([str(self.binary), frame_hex], capture_output=True,
                              text=True, timeout=10)

    def test_valid_vectors(self):
        for v in VECTORS["valid"]:
            with self.subTest(v["name"]):
                frame = Frame(v["kind"], v["stream_id"], v["sequence"],
                              bytes.fromhex(v["payload_hex"]))
                self.assertEqual(encode(frame).hex(), v["frame_hex"])
                self.assertEqual(decode(bytes.fromhex(v["frame_hex"])), frame)
                result = self.rust(v["frame_hex"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), v["frame_hex"])

    def test_invalid_vectors(self):
        for v in VECTORS["invalid"]:
            with self.subTest(v["name"]):
                result = self.rust(v["frame_hex"])
                self.assertNotEqual(result.returncode, 0)

    def test_deterministic_generated_frames(self):
        for size in (0, 1, 32, 256, 4096):
            payload = bytes((i * 73 + 11) % 256 for i in range(size))
            frame = Frame(1, 0x12345678, 2**63 + 7, payload)
            result = self.rust(encode(frame).hex())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), encode(frame).hex())
