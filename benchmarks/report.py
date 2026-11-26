"""Render benchmark JSON lines as Markdown; ``--check`` also fails on missing results.

Usage: python3 benchmarks/report.py [--check] RESULTS.jsonl
"""
import argparse
import json
import sys

REQUIRED = {
    "rust-codec": {"encode", "decode"},
    "rust-quic": {"parse_observation", "parse_envelope_submit", "ledger_status_advancing_clock",
                  "quic_mtls_handshake", "quic_lifecycle_submit_rtt", "quic_lifecycle_status_rtt",
                  "quic_observations_memory", "quic_observations_durable",
                  "quic_observations_single_frame_streams"},
    "python": {"codec_encode", "codec_decode", "stream_decoder_64b_frames", "observation_parse",
               "parse_envelope_submit", "ledger_status_advancing_clock", "tcp_plain_echo_rtt",
               "mtls_handshake", "mtls_lifecycle_submit_rtt", "mtls_lifecycle_status_rtt",
               "ros2_bridge_command_to_status_rtt", "ros2_bridge_msp_publish",
               "mtls_observations_to_ros2_memory", "mtls_observations_to_ros2_durable"},
}
METRICS = ("ns_per_op", "mib_per_s", "p50_us", "p95_us", "p99_us", "frames_per_stream", "per_s", "frames_per_s")


def load(path):
    rows = []
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                row = json.loads(line)
                if not isinstance(row, dict) or "suite" not in row or "name" not in row:
                    raise ValueError(f"line {number}: not a benchmark record")
                rows.append(row)
    return rows


def missing(rows):
    seen = {}
    for row in rows:
        seen.setdefault(row["suite"], set()).add(row["name"])
    return {suite: sorted(names - seen.get(suite, set()))
            for suite, names in REQUIRED.items() if names - seen.get(suite, set())}


def render(rows):
    lines = []
    for row in rows:
        if row["name"] == "environment":
            lines.append("- " + ", ".join(f"{k}: {v}" for k, v in row.items() if k not in ("suite", "name")))
    lines += ["", "| Suite | Benchmark | Payload | Result |", "|---|---|---|---|"]
    for row in rows:
        if row["name"] == "environment":
            continue
        result = ", ".join(f"{key} {row[key]:,}" for key in METRICS if key in row)
        payload = row.get("payload_bytes", "")
        lines.append(f"| {row['suite']} | {row['name']} | {payload} | {result} |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("results")
    args = parser.parse_args(argv)
    rows = load(args.results)
    print(render(rows))
    gaps = missing(rows)
    if args.check and gaps:
        print(f"missing benchmark results: {gaps}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
