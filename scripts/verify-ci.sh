#!/usr/bin/env bash
# Reproduce CI gates locally. Stop on the first failing command.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m pip install -e '.[test]'
python3 -m unittest discover -s tests -v
python3 -m physical_protocols.demo
cargo test --manifest-path rust/Cargo.toml --locked
cargo clippy --manifest-path rust/Cargo.toml --all-targets --locked -- -D warnings
python3 -m unittest discover -s tests -p 'test_rust_differential.py' -v
python3 -m unittest discover -s tests -p 'test_rust_lifecycle_differential.py' -v
python3 -m unittest discover -s tests -p 'test_differential_fuzz.py' -v
python3 -m unittest discover -s tests -p 'test_rust_unix_interop.py' -v
python3 -m unittest discover -s tests -p 'test_rust_credentials_interop.py' -v
cargo test --manifest-path rust/quic/Cargo.toml --locked --all-targets
cargo clippy --manifest-path rust/quic/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/fuzz/Cargo.toml --locked
cargo clippy --manifest-path rust/fuzz/Cargo.toml --all-targets --locked -- -D warnings
echo "All local MSP CI gates passed."
