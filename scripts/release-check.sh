#!/usr/bin/env bash
# Local release gate. Runs every CI gate, then release builds, a lockfile
# drift check, repeated network tests to catch flakiness and a quick
# benchmark run (harness smoke test, not a performance gate).
# Usage: bash scripts/release-check.sh [REPEATS]   (default 3)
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

echo "== lockfiles unchanged"
git diff --exit-code -- rust/Cargo.lock rust/quic/Cargo.lock

echo "== repeat network tests x${repeats}"
for i in $(seq 1 "$repeats"); do
  cargo test --quiet --locked --manifest-path rust/quic/Cargo.toml --tests
  python3 -m unittest discover -s tests -p 'test_mtls_*.py'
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

echo "Release gate passed: CI gates, release builds, lockfiles, ${repeats}x network repeat, ${ros2_gate}, benchmark smoke run."
