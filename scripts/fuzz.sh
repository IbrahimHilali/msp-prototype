#!/usr/bin/env bash
# Coverage-guided fuzzing: cargo-fuzz / libFuzzer on nightly Rust, atheris for Python.
# Usage: bash scripts/fuzz.sh [SECONDS_PER_TARGET] [TARGET...]   (default 60s, all targets)
#
# By default new inputs go to a scratch directory and the committed corpus in
# rust/fuzz/corpus is only read. FUZZ_GROW_CORPUS=1 adds new inputs to the
# committed corpus (minimize afterwards: cargo +nightly fuzz cmin --fuzz-dir fuzz TARGET).
# Crashes are written to rust/fuzz/artifacts/<target>/ and fuzz/python/artifacts/;
# after fixing one, copy it to rust/fuzz/regressions/<target>/ or
# fuzz/python/regressions/<target>/ so the stable test suites replay it forever.
set -euo pipefail
cd "$(dirname "$0")/.."
seconds="${1:-60}"
shift || true
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  targets=(frame envelope observation sensor_stream ledger_ops ledger_file power_loss)
fi
if ! cargo +nightly fuzz --version >/dev/null 2>&1; then
  echo "cargo-fuzz on nightly is required: rustup toolchain install nightly && cargo install cargo-fuzz" >&2
  exit 2
fi
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

for target in "${targets[@]}"; do
  echo "== cargo fuzz ${target} (${seconds}s)"
  corpora=("fuzz/corpus/${target}")
  if [ "${FUZZ_GROW_CORPUS:-0}" != 1 ]; then
    mkdir -p "${scratch}/${target}"
    corpora=("${scratch}/${target}" "fuzz/corpus/${target}")
  fi
  (cd rust && cargo +nightly fuzz run --fuzz-dir fuzz "$target" "${corpora[@]}" -- \
      -max_total_time="$seconds" -timeout=20 -rss_limit_mb=4096 -print_final_stats=1)
done

if python3 -c "import atheris" 2>/dev/null; then
  mkdir -p fuzz/python/artifacts
  for harness in fuzz/python/fuzz_*.py; do
    name="$(basename "$harness" .py)"
    name="${name#fuzz_}"
    case " ${targets[*]} " in *" ${name} "*) ;; *) continue ;; esac
    mkdir -p "${scratch}/py-${name}"
    echo "== atheris ${name} (${seconds}s)"
    python3 "$harness" -max_total_time="$seconds" -timeout=20 -rss_limit_mb=4096 \
      -artifact_prefix=fuzz/python/artifacts/ "${scratch}/py-${name}" "rust/fuzz/corpus/${name}"
  done
else
  echo "atheris not installed; skipping Python coverage-guided fuzzing (pip install -e '.[fuzz]')"
fi
echo "Fuzzing finished without findings."
