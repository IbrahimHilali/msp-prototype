#!/usr/bin/env bash
# Reproducible loopback benchmarks: Rust codec, Rust QUIC, Python reference + ROS 2 bridge.
# Usage: bash scripts/bench.sh [--quick] [OUT.jsonl]
#   --quick  small samples; used by release-check.sh as a smoke test
# Writes JSON lines to OUT (default: a temp file) and prints a Markdown summary.
set -euo pipefail
cd "$(dirname "$0")/.."
quick=""
if [[ "${1:-}" == "--quick" ]]; then quick="--quick"; shift; fi
out="${1:-$(mktemp -t mpcc-bench.XXXXXX.jsonl)}"

cargo build --quiet --release --locked --manifest-path rust/Cargo.toml --bin mpcc-bench
cargo build --quiet --release --locked --manifest-path rust/quic/Cargo.toml --bin mpcc-quic-bench

{
  python3 - <<'PY'
import json, os, platform, subprocess
def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
cpu = "unknown"
try:
    with open("/proc/cpuinfo") as f:
        cpu = next(l.split(":", 1)[1].strip() for l in f if l.startswith("model name"))
except (OSError, StopIteration):
    pass
print(json.dumps({"suite": "host", "name": "environment", "cpu": cpu, "cpus": os.cpu_count(),
                  "kernel": platform.release(), "rustc": run("rustc", "--version"),
                  "commit": run("git", "rev-parse", "--short", "HEAD")}))
PY
  rust/target/release/mpcc-bench $quick
  rust/quic/target/release/mpcc-quic-bench $quick
  python3 benchmarks/bench_python.py $quick
} > "$out"

python3 benchmarks/report.py --check "$out"
echo "Benchmark results: $out"
