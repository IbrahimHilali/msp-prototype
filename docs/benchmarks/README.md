# Benchmarks — 2026-11-26

Loopback, single-host, simulation-only measurements of the MPCC/MSP/MRP implementation. They show where time goes inside this implementation; they are **not** capacity, real-time or comparative claims, and nothing was compared against ROS 2/DDS, Zenoh or MQTT.

Reproduce with `bash scripts/bench.sh [OUT.jsonl]` (release builds; `--quick` for a smoke run, which `scripts/release-check.sh` also performs). Raw results: [results-2026-11-26.jsonl](results-2026-11-26.jsonl).

## Method
- **Rust codec** (`rust/src/bin/mpcc-bench.rs`): dependency-free, `std::hint::black_box`, median of 9 timed batches after warm-up.
- **Rust QUIC** (`rust/quic/src/bin/mpcc-quic-bench.rs`): disposable OpenSSL certificates, real quinn/rustls mTLS on 127.0.0.1. Latencies are percentiles over 1000 sequential requests (new connection every 32 requests, as the server requires); observation throughput is wall time for 10,000 (memory) or 2,000 (durable) frames.
- **Python** (`benchmarks/bench_python.py`): same shape; mTLS/TCP via `asyncio` + `ssl`; ROS 2 bridge over the in-memory graph (no real ROS 2 middleware, see [ros2-bridge.md](../ros2-bridge.md)).
- Ledger figures use a fresh SQLite file on the container's disk with the default rollback journal and `synchronous=FULL`, so they include an fsync.
- Host: shared 4-vCPU cloud VM; expect noise of tens of percent, especially in p95/p99.

## Results
- cpu: Intel(R) Xeon(R) Processor @ 2.10GHz, cpus: 4, kernel: 6.18.44-fc-v880, rustc: rustc 1.97.0 (2d8144b78 2026-07-07), commit: 7f33a05
- python: 3.13.18, openssl: OpenSSL 3.5.9 29 Sep 2026

| Suite | Benchmark | Payload | Result |
|---|---|---|---|
| rust-codec | encode | 0 | ns_per_op 22.7, mib_per_s 924.5 |
| rust-codec | decode | 0 | ns_per_op 11.2, mib_per_s 1,876.3 |
| rust-codec | encode | 64 | ns_per_op 24.0, mib_per_s 3,420.3 |
| rust-codec | decode | 64 | ns_per_op 22.8, mib_per_s 3,598.8 |
| rust-codec | encode | 1024 | ns_per_op 36.9, mib_per_s 27,030.3 |
| rust-codec | decode | 1024 | ns_per_op 31.9, mib_per_s 31,279.2 |
| rust-codec | encode | 65536 | ns_per_op 1,846.8, mib_per_s 33,854.2 |
| rust-codec | decode | 65536 | ns_per_op 2,234.0, mib_per_s 27,985.6 |
| rust-quic | parse_observation |  | ns_per_op 770.5 |
| rust-quic | parse_envelope_submit |  | ns_per_op 1,089.2 |
| rust-quic | ledger_submit_durable_n2000 |  | ns_per_op 1,014,094.6 |
| rust-quic | ledger_status_same_clock |  | ns_per_op 16,859.4 |
| rust-quic | ledger_status_advancing_clock |  | ns_per_op 865,834.5 |
| rust-quic | quic_mtls_handshake |  | p50_us 2,143.7, p95_us 2,331.0, p99_us 2,423.2 |
| rust-quic | quic_lifecycle_submit_rtt |  | p50_us 1,334.2, p95_us 1,831.1, p99_us 2,490.0 |
| rust-quic | quic_lifecycle_status_rtt |  | p50_us 1,194.0, p95_us 1,645.5, p99_us 2,018.6 |
| rust-quic | quic_observations_memory |  | per_s 38 |
| rust-quic | quic_observations_durable |  | per_s 35 |
| python | codec_encode | 0 | ns_per_op 287.7, mib_per_s 72.9 |
| python | codec_decode | 0 | ns_per_op 723.6, mib_per_s 29.0 |
| python | codec_encode | 64 | ns_per_op 323.9, mib_per_s 253.2 |
| python | codec_decode | 64 | ns_per_op 875.1, mib_per_s 93.7 |
| python | codec_encode | 1024 | ns_per_op 372.7, mib_per_s 2,676.4 |
| python | codec_decode | 1024 | ns_per_op 862.3, mib_per_s 1,156.8 |
| python | codec_encode | 65536 | ns_per_op 2,182.8, mib_per_s 28,642.4 |
| python | codec_decode | 65536 | ns_per_op 2,620.4, mib_per_s 23,859.6 |
| python | stream_decoder_64b_frames |  | frames_per_s 993,179 |
| python | observation_serialize |  | ns_per_op 3,171.8 |
| python | observation_parse |  | ns_per_op 8,466.8 |
| python | parse_envelope_submit |  | ns_per_op 5,287.8 |
| python | sensor_stream_accept |  | ns_per_op 9,291.1 |
| python | ledger_submit_durable_n2000 |  | ns_per_op 998,853.3 |
| python | ledger_status_same_clock |  | ns_per_op 14,271.8 |
| python | ledger_status_advancing_clock |  | ns_per_op 908,677.1 |
| python | tcp_plain_echo_rtt |  | p50_us 23.7, p95_us 34.7, p99_us 57.7 |
| python | mtls_handshake |  | p50_us 2,325.2, p95_us 2,998.2, p99_us 3,086.2 |
| python | mtls_lifecycle_submit_rtt |  | p50_us 1,327.4, p95_us 4,822.0, p99_us 6,340.5 |
| python | mtls_lifecycle_status_rtt |  | p50_us 1,198.0, p95_us 1,738.6, p99_us 3,012.5 |
| python | ros2_bridge_command_to_status_rtt |  | p50_us 1,357.4, p95_us 2,366.4, p99_us 6,407.1 |
| python | mtls_observations_to_ros2_memory |  | per_s 309 |
| python | ros2_bridge_msp_publish |  | ns_per_op 3,769.5 |
| python | mtls_observations_to_ros2_durable |  | per_s 219 |

## Findings
1. **The codec is not a bottleneck.** Rust encodes or decodes a frame of up to 1 KiB in 11–37 ns; Python takes 0.3–0.9 µs. Both are orders of magnitude below every network or storage step. Per ADR-0002, SIMD, intrinsics or assembly are **not justified** by these measurements.
2. **Durable storage dominates command latency.** A ledger `submit` costs about 1.0 ms in both languages (one fsync per transaction). A `status` read costs about 0.9 ms when the clock advances, because every read persists the clock-rollback high-water mark; with an unchanged clock it costs about 15 µs. That is why MRP status round trips (about 1.2 ms p50 over both mTLS and QUIC) are close to submit round trips, and far above the 24 µs plain-TCP floor. Options (WAL with `synchronous=NORMAL`, persisting the clock high-water mark at a coarser granularity) trade durability against rollback protection and need a security decision; nothing was changed here.
3. **QUIC observation throughput is limited by stream credit, not by CPU.** The transport allows one concurrent bidirectional stream and carries one frame per stream, so each observation waits for the peer to grant a new stream, which arrives with the QUIC ACK delay (about 25 ms). Measured: 38 observations/s (35 with the durable store). A local experiment raising `max_concurrent_bidi_streams` to 8 gave about 338/s (quick run, not committed), confirming the cause. Fixes (several frames per MSP stream, or more stream credit with explicit memory bounds) are a protocol/resource decision and were not made in this change.
4. **Python mTLS observations are handshake-bound.** One observation per TLS connection by design: about 309/s in memory and 219/s with the durable store, against a handshake p50 of about 2.3 ms.
5. **ROS 2 bridge overhead is small relative to the transport.** Publishing a verified observation to a topic costs about 3.8 µs. A command published on the graph reaches the MRP server and returns a status message in 1.36 ms p50, against 1.20 ms for a direct status round trip.
6. **Unmeasured scaling risk.** Both ledgers count all rows on every submit to enforce capacity. At 2,000 rows this is invisible next to the fsync, but it is O(n) and should be measured at the 10,000-row default capacity before any long-running use.

## Not measured
ARM64, real ROS 2/DDS middleware, Zenoh or MQTT baselines, concurrent clients, lossy links, Unix domain sockets, and memory use.
