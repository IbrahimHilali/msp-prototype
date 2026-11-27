"""Seeded mutation fuzzing: Python and Rust must accept and reject the same inputs.

Deterministic (fixed seeds) so a failure reproduces exactly. Covers the MPCC
frame codec and the MRP lifecycle envelope parser. The seeded mutations are not
coverage-guided; ``test_coverage_corpus_*`` additionally replays the corpora
that coverage-guided cargo-fuzz grew in ``rust/fuzz/corpus`` through both
implementations (see scripts/fuzz.sh).
"""
import json
import pathlib
import random
import shutil
import subprocess
import unittest

from physical_protocols.core import ProtocolError, decode, encode
from physical_protocols.lifecycle_server import EnvelopeRejected, canonical, parse_envelope
from physical_protocols.profiles import Observation

ROOT = pathlib.Path(__file__).resolve().parents[1]
FRAME_CASES = 4000
ENVELOPE_CASES = 4000


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(6)
        if choice == 0 and buf:                      # bit flip
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
        elif choice == 1 and buf:                    # random byte
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        elif choice == 2 and buf:                    # truncate
            del buf[rng.randrange(len(buf)):]
        elif choice == 3:                            # insert
            buf[rng.randrange(len(buf) + 1):0] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 3)))
        elif choice == 4 and len(buf) > 1:           # delete a slice
            i = rng.randrange(len(buf))
            del buf[i:i + rng.randint(1, 4)]
        else:                                        # interesting token splice
            token = rng.choice([b'"', b"{", b"}", b"[", b"]", b",", b":", b"\\u0000", b"\\ud800",
                                b"-0", b"1e9", b"null", b"true", b"\xff", b"\xc3\xa9", b" ",
                                b'"op"', b'"command_id"', b"9223372036854775808"])
            i = rng.randrange(len(buf) + 1)
            buf[i:i] = token
    return bytes(buf)


def run_batch(command, lines):
    result = subprocess.run(command, input="\n".join(lines) + "\n", capture_output=True,
                            text=True, timeout=300, check=True)
    out = result.stdout.splitlines()
    assert len(out) == len(lines), (len(out), len(lines))
    return out


@unittest.skipUnless(shutil.which("cargo"), "Cargo unavailable")
class DifferentialFuzzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for manifest, binary in (("rust/Cargo.toml", "mpcc-roundtrip"),
                                 ("rust/quic/Cargo.toml", "mpcc-lifecycle")):
            subprocess.run(["cargo", "build", "--locked", "--quiet", "--manifest-path",
                            str(ROOT / manifest), "--bin", binary], check=True, timeout=600)
        cls.roundtrip = str(ROOT / "rust/target/debug/mpcc-roundtrip")
        cls.lifecycle = str(ROOT / "rust/quic/target/debug/mpcc-lifecycle")

    def test_frame_codec_agrees_on_mutated_frames(self):
        rng = random.Random(0x4D504343)
        from physical_protocols.core import Frame
        seeds = [encode(Frame(k, rng.randrange(2**32), rng.randrange(2**64),
                              bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))))
                 for k in (1, 2, 3, 4) for _ in range(5)]
        inputs = [mutate(rng, rng.choice(seeds)) for _ in range(FRAME_CASES)] + seeds
        rust = run_batch([self.roundtrip, "--stdin"], [b.hex() for b in inputs])
        accepted = 0
        for data, rust_line in zip(inputs, rust):
            try:
                python_line = "ok " + encode(decode(data)).hex()
                accepted += 1
            except ProtocolError:
                python_line = "err"
            self.assertEqual(python_line, rust_line, data.hex())
        self.assertGreater(accepted, len(seeds))  # the corpus exercises both outcomes

    def test_envelope_parser_agrees_on_mutated_envelopes(self):
        rng = random.Random(0x4D5250)
        corpus = [bytes.fromhex(c["payload_hex"]) for c in json.loads(
            (ROOT / "conformance/mrp-lifecycle-v0.1-envelopes.json").read_text())["cases"]]
        corpus = [c for c in corpus if len(c) < 1024]
        inputs = [mutate(rng, rng.choice(corpus)) for _ in range(ENVELOPE_CASES)] + corpus
        rust = run_batch([self.lifecycle, "parse-stdin"], [b.hex() for b in inputs])
        accepted = 0
        for data, rust_line in zip(inputs, rust):
            try:
                python = canonical(parse_envelope(data))
                accepted += 1
            except EnvelopeRejected:
                python = None
            self.assertEqual(python, json.loads(rust_line), data)
        self.assertGreater(accepted, 30)

    def test_observation_parser_agrees_on_mutated_payloads(self):
        rng = random.Random(0x4D5350)
        corpus = [
            b'{"sensor":"temperature","value":21.5,"unit":"Cel","timestamp_ms":1795724677867}',
            b'{"timestamp_ms":0,"unit":"%","value":-0,"sensor":"h"}',
            b'{"sensor":"s","value":1e308,"unit":"u","timestamp_ms":9223372036854775807}',
            b'{"sensor":"s","value":5e-324,"unit":"u","timestamp_ms":1}',
            b'{"sensor":"s","value":0.1,"unit":"u","timestamp_ms":1}',
            b'{"sensor":"s","value":18446744073709551616,"unit":"u","timestamp_ms":1}',
            b'{"sensor":"\u00e9","value":3,"unit":"\u00b0C","timestamp_ms":2}',
            b'{"sensor":"s","value":true,"unit":"u","timestamp_ms":1}',
            b'{"sensor":"s","value":1,"unit":"u","timestamp_ms":1.5}',
            b'{"sensor":"s","value":1,"unit":"' + b"u" * 33 + b'","timestamp_ms":1}',
        ]
        inputs = [mutate(rng, rng.choice(corpus)) for _ in range(ENVELOPE_CASES)] + corpus
        rust = run_batch([self.lifecycle, "observation-stdin"], [b.hex() for b in inputs])
        accepted = 0
        for data, rust_line in zip(inputs, rust):
            try:
                o = Observation.parse(data)
                python = [o.sensor, float(o.value), o.unit, o.timestamp_ms]
                accepted += 1
            except (ValueError, TypeError, RecursionError):
                python = None
            rust_value = json.loads(rust_line)
            if rust_value is not None:
                rust_value[1] = float(rust_value[1])
            self.assertEqual(python, rust_value, data)
        self.assertGreater(accepted, 30)


    def corpus(self, target):
        directory = ROOT / "rust/fuzz/corpus" / target
        data = [p.read_bytes() for p in sorted(directory.iterdir())]
        self.assertGreater(len(data), 5, target)
        return data

    def test_coverage_corpus_frames_agree(self):
        inputs = self.corpus("frame")
        rust = run_batch([self.roundtrip, "--stdin"], [b.hex() for b in inputs])
        for data, rust_line in zip(inputs, rust):
            try:
                python_line = "ok " + encode(decode(data)).hex()
            except ProtocolError:
                python_line = "err"
            self.assertEqual(python_line, rust_line, data.hex())

    def test_coverage_corpus_envelopes_agree(self):
        inputs = self.corpus("envelope")
        rust = run_batch([self.lifecycle, "parse-stdin"], [b.hex() for b in inputs])
        for data, rust_line in zip(inputs, rust):
            try:
                python = canonical(parse_envelope(data))
            except EnvelopeRejected:
                python = None
            self.assertEqual(python, json.loads(rust_line), data)

    def test_coverage_corpus_observations_agree(self):
        inputs = self.corpus("observation")
        rust = run_batch([self.lifecycle, "observation-stdin"], [b.hex() for b in inputs])
        for data, rust_line in zip(inputs, rust):
            try:
                o = Observation.parse(data)
                python = [o.sensor, float(o.value), o.unit, o.timestamp_ms]
            except (ValueError, TypeError, RecursionError):
                python = None
            rust_value = json.loads(rust_line)
            if rust_value is not None:
                rust_value[1] = float(rust_value[1])
            self.assertEqual(python, rust_value, data)


if __name__ == "__main__":
    unittest.main()
