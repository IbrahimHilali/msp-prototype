"""Smoke tests for the benchmark harness (results are not asserted, only produced)."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
import report  # noqa: E402


class ReportTests(unittest.TestCase):
    def write(self, rows):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        self.addCleanup(os.unlink, tmp.name)
        with tmp:
            tmp.write("\n".join(json.dumps(row) for row in rows))
        return tmp.name

    def test_missing_results_fail_check(self):
        path = self.write([{"suite": "rust-codec", "name": "encode", "ns_per_op": 1.0}])
        gaps = report.missing(report.load(path))
        self.assertIn("decode", gaps["rust-codec"])
        self.assertIn("python", gaps)

    def test_render_formats_metrics(self):
        rows = [{"suite": "host", "name": "environment", "cpu": "x"},
                {"suite": "python", "name": "mtls_handshake", "p50_us": 1234.5}]
        text = report.render(rows)
        self.assertIn("cpu: x", text)
        self.assertIn("| python | mtls_handshake |  | p50_us 1,234.5 |", text)

    def test_rejects_non_records(self):
        with self.assertRaises(ValueError):
            report.load(self.write([[1, 2]]))


@unittest.skipUnless(shutil.which("openssl"), "openssl executable required")
class PythonBenchSmokeTest(unittest.TestCase):
    def test_quick_run_emits_every_python_result(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        out = subprocess.run([sys.executable, str(ROOT / "benchmarks" / "bench_python.py"), "--quick"],
                             capture_output=True, text=True, check=True, timeout=300, env=env).stdout
        rows = [json.loads(line) for line in out.splitlines() if line.strip()]
        names = {row["name"] for row in rows}
        self.assertFalse(report.REQUIRED["python"] - names)


if __name__ == "__main__":
    unittest.main()
