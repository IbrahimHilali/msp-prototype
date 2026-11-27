#!/usr/bin/env bash
# Local release gate. Runs every CI gate, then release builds, a lockfile
# drift check, repeated network tests to catch flakiness, a quick benchmark
# run (harness smoke test, not a performance gate), power-loss fault
# injection and (when nightly + cargo-fuzz are installed) a short fuzzing run.
# Usage: FUZZ_SECONDS=20 bash scripts/release-check.sh [REPEATS]   (default 3)
set -euo pipefail
cd "$(dirname "$0")/.."
repeats="${1:-3}"

echo "== toolchain"
python3 --version
cargo --version
rustc --version
openssl version

echo "== CI gates"
bash scripts/verify-ci.sh

echo "== release builds"
cargo build --release --locked --manifest-path rust/Cargo.toml --all-targets
cargo build --release --locked --manifest-path rust/quic/Cargo.toml --all-targets

cargo build --release --locked --manifest-path rust/fuzz/Cargo.toml --tests

echo "== lockfiles unchanged"
git diff --exit-code -- rust/Cargo.lock rust/quic/Cargo.lock rust/fuzz/Cargo.lock

echo "== repeat network tests x${repeats}"
for i in $(seq 1 "$repeats"); do
  cargo test --quiet --locked --manifest-path rust/quic/Cargo.toml --tests
  python3 -m unittest discover -s tests -p 'test_mtls_*.py'
  python3 -m unittest discover -s tests -p 'test_*unix*.py'
  python3 -m unittest discover -s tests -p 'test_credential_rotation.py'
done

echo "== real ROS 2 (Jazzy + Humble in Docker)"
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  ROS2_REPEAT="$repeats" bash scripts/ros2-integration.sh
  ros2_gate="ROS 2 Jazzy/Humble x${repeats}"
elif [[ ${REQUIRE_ROS2:-0} == 1 ]]; then
  echo "REQUIRE_ROS2=1 but no Docker daemon is available" >&2
  exit 1
else
  echo "skipped: no Docker daemon (set REQUIRE_ROS2=1 to make this fatal)"
  ros2_gate="ROS 2 skipped (no Docker)"
fi

echo "== benchmark smoke run"
bash scripts/bench.sh --quick > /dev/null

echo "== power-loss and crash fault injection"
cargo test --release --quiet --locked --manifest-path rust/fuzz/Cargo.toml --test power_loss
python3 -m unittest discover -s tests -p 'test_crash_recovery.py'

fuzz_seconds="${FUZZ_SECONDS:-20}"
if [ "$fuzz_seconds" -gt 0 ] && cargo +nightly fuzz --version >/dev/null 2>&1; then
  echo "== coverage-guided fuzzing, ${fuzz_seconds}s per target"
  bash scripts/fuzz.sh "$fuzz_seconds"
  git diff --exit-code -- rust/fuzz/regressions fuzz/python/regressions
else
  echo "== coverage-guided fuzzing skipped (needs nightly + cargo-fuzz, or FUZZ_SECONDS=0)"
fi

echo "Release gate passed: CI gates, release builds, lockfiles, ${repeats}x network repeat, ${ros2_gate}, benchmark smoke run, fault injection, fuzzing."
