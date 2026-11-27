"""atheris harness: coverage-guided fuzzing of the Python ledger_file oracle.
Run: python3 fuzz/python/fuzz_ledger_file.py -max_total_time=60 fuzz/python/corpus/fuzz_ledger_file"""
import os
import sys

import atheris

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
with atheris.instrument_imports(include=["physical_protocols"]):
    import oracles


def main():
    atheris.Setup(sys.argv, lambda data: oracles.check_ledger_file(bytes(data)))
    atheris.Fuzz()


if __name__ == "__main__":
    main()
