# Benchmarks — 2026-11-26

Loopback, single-host, simulation-only measurements of the MPCC/MSP/MRP implementation. They show where time goes inside this implementation; they are **not** capacity, real-time or comparative claims, and nothing was compared against ROS 2/DDS, Zenoh or MQTT.

Reproduce with `bash scripts/bench.sh [OUT.jsonl]` (release builds; `--quick` for a smoke run, which `scripts/release-check.sh` also performs). Raw results: [results-2026-11-26.jsonl](results-2026-11-26.jsonl).

## Method
- **Rust codec** (`rust/src/bin/mpcc-bench.rs`): dependency-free, `std::hint::black_box`, median of 9 timed batches after warm-up.
- **Rust QUIC** (`rust/quic/src/bin/mpcc-quic-bench.rs`): disposable OpenSSL certificates, real quinn/rustls mTLS on 127.0.0.1. Latencies are percentiles over 1000 sequential requests (new connection every 32 requests, as the server requires); observation throughput is wall time for 100,000 (memory) or 20,000 (durable) frames in batches of 256 per stream, plus 400 frames sent one per stream for comparison.
- **Python** (`benchmarks/bench_python.py`): same shape; mTLS/TCP via `asyncio` + `ssl`; ROS 2 bridge over the in-memory graph (no real ROS 2 middleware, see [ros2-bridge.md](../ros2-bridge.md)).
- Ledger figures use a fresh SQLite file on the container's disk with the default rollback journal and `synchronous=FULL`, so they include an fsync.
- Host: shared 4-vCPU cloud VM; expect noise of tens of percent, especially in p95/p99.

## Results
- cpu: Intel(R) Xeon(R) Processor @ 2.10GHz, cpus: 4, kernel: 6.18.44-fc-v880, rustc: rustc 1.97.0 (2d8144b78 2026-07-07), commit: fa81a93 plus this change (batched MSP streams, write-only clock persistence)
- python: 3.13.18, openssl: OpenSSL 3.5.9 29 Sep 2026

| Suite | Benchmark | Payload | Result |
|---|---|---|---|
| rust-codec | encode | 0 | ns_per_op 22.6, mib_per_s 928.9 |
| rust-codec | decode | 0 | ns_per_op 10.2, mib_per_s 2,060.9 |
| rust-codec | encode | 64 | ns_per_op 23.5, mib_per_s 3,487.9 |
| rust-codec | decode | 64 | ns_per_op 22.1, mib_per_s 3,717.2 |
| rust-codec | encode | 1024 | ns_per_op 36.6, mib_per_s 27,252.8 |
| rust-codec | decode | 1024 | ns_per_op 31.1, mib_per_s 32,125.0 |
| rust-codec | encode | 65536 | ns_per_op 1,846.5, mib_per_s 33,859.4 |
| rust-codec | decode | 65536 | ns_per_op 1,816.6, mib_per_s 34,415.9 |
| rust-quic | parse_observation |  | ns_per_op 756.6 |
| rust-quic | parse_envelope_submit |  | ns_per_op 1,221.7 |
| rust-quic | ledger_submit_durable_n2000 |  | ns_per_op 1,056,814.8 |
| rust-quic | ledger_status_same_clock |  | ns_per_op 13,766.6 |
| rust-quic | ledger_status_advancing_clock |  | ns_per_op 13,718.6 |
| rust-quic | quic_mtls_handshake |  | p50_us 2,704.5, p95_us 3,275.8, p99_us 3,604.5 |
| rust-quic | quic_lifecycle_submit_rtt |  | p50_us 1,649.6, p95_us 2,496.8, p99_us 4,968.5 |
| rust-quic | quic_lifecycle_status_rtt |  | p50_us 327.9, p95_us 510.8, p99_us 1,228.1 |
| rust-quic | quic_observations_single_frame_streams |  | frames_per_stream 1, per_s 38 |
| rust-quic | quic_observations_single_frame_streams_durable |  | frames_per_stream 1, per_s 35 |
| rust-quic | quic_observations_memory |  | frames_per_stream 256, per_s 12,598 |
| rust-quic | quic_observations_durable |  | frames_per_stream 256, per_s 1,054 |
| python | codec_encode | 0 | ns_per_op 291.5, mib_per_s 72.0 |
| python | codec_decode | 0 | ns_per_op 774.9, mib_per_s 27.1 |
| python | codec_encode | 64 | ns_per_op 336.5, mib_per_s 243.7 |
| python | codec_decode | 64 | ns_per_op 757.4, mib_per_s 108.3 |
| python | codec_encode | 1024 | ns_per_op 381.6, mib_per_s 2,614.2 |
| python | codec_decode | 1024 | ns_per_op 846.0, mib_per_s 1,179.2 |
| python | codec_encode | 65536 | ns_per_op 2,219.8, mib_per_s 28,165.3 |
| python | codec_decode | 65536 | ns_per_op 2,668.1, mib_per_s 23,432.5 |
| python | stream_decoder_64b_frames |  | frames_per_s 1,019,035 |
| python | observation_serialize |  | ns_per_op 2,921.3 |
| python | observation_parse |  | ns_per_op 7,947.9 |
| python | parse_envelope_submit |  | ns_per_op 5,329.2 |
| python | sensor_stream_accept |  | ns_per_op 9,282.7 |
| python | ledger_submit_durable_n2000 |  | ns_per_op 914,712.9 |
| python | ledger_status_same_clock |  | ns_per_op 14,042.2 |
| python | ledger_status_advancing_clock |  | ns_per_op 13,878.6 |
| python | tcp_plain_echo_rtt |  | p50_us 24.3, p95_us 38.5, p99_us 59.8 |
| python | mtls_handshake |  | p50_us 2,317.7, p95_us 3,165.9, p99_us 3,855.3 |
| python | mtls_lifecycle_submit_rtt |  | p50_us 1,416.8, p95_us 4,776.3, p99_us 6,568.3 |
| python | mtls_lifecycle_status_rtt |  | p50_us 201.7, p95_us 376.4, p99_us 455.8 |
| python | ros2_bridge_command_to_status_rtt |  | p50_us 195.2, p95_us 328.7, p99_us 4,047.5 |
| python | mtls_observations_to_ros2_memory |  | per_s 300 |
| python | ros2_bridge_msp_publish |  | ns_per_op 3,870.7 |
| python | mtls_observations_to_ros2_durable |  | per_s 186 |

## Changes made from the first run
The first run of this suite (same day, same host) found two bottlenecks. Both are fixed in this branch:

| Measurement | Before | After |
|---|---|---|
| QUIC observations, memory store | 38 /s | 12,598 /s |
| QUIC observations, durable store | 35 /s | 1,054 /s |
| Ledger status read, advancing clock (Rust / Python) | 866 / 909 µs | 13.7 / 13.9 µs |
| MRP status round trip p50 (QUIC / mTLS) | 1,194 / 1,198 µs | 328 / 202 µs |
| ROS 2 command to status p50 | 1,357 µs | 195 µs |

1. **QUIC MSP batching.** The transport allows one open stream at a time and used to carry one frame per stream, so every observation waited for new stream credit, which comes with the QUIC ACK delay (about 25 ms). A stream may now carry up to 256 observation frames. Frames are still validated and persisted one by one in stream order, with the same grant, sequence and timestamp rules, and a bad frame still closes the connection. Single-frame streams keep working (rows `quic_observations_single_frame_streams*`). See [mrp-lifecycle-v0.1](../spec/mrp-lifecycle-v0.1.md#msp-over-quic-batched-streams).
2. **Clock mark written only with state changes.** Every request used to persist the clock-rollback mark, so a status read cost an fsync. The mark is now persisted in the same transaction as every state change and at open, and an in-process mark catches rollback between writes. The argument for why this keeps rollback protection is in the [lifecycle spec](../spec/mrp-lifecycle-v0.1.md#durability-replay-and-recovery). Python and Rust behave the same and share one SQLite format.

## Findings
1. **The codec is not a bottleneck.** Rust encodes or decodes a frame of up to 1 KiB in 11–37 ns; Python takes 0.3–0.9 µs. Per ADR-0002, SIMD, intrinsics or assembly are **not justified** by these measurements.
2. **Durable writes now dominate.** `submit` costs about 1 ms in both languages (one fsync per command), and the durable QUIC receiver is bound at about 1,050 observations/s because each observation's sequence high-water mark is persisted before it is accepted. Group commit across observations would trade per-frame durability for throughput and needs a replay-model decision.
3. **Python mTLS observations are handshake-bound.** One observation per TLS connection by design: about 300/s in memory and 186/s durable, against a handshake p50 of about 2.3 ms. Batching there needs TLS half-close semantics and was not changed.
4. **ROS 2 bridge overhead is small.** Publishing a verified observation to a topic costs about 3.9 µs; a command through the bridge adds roughly nothing measurable to a direct status round trip (195 µs vs 202 µs p50, within noise).
5. **Unmeasured scaling risk.** Both ledgers count all rows on every submit to enforce capacity. It is O(n) and should be measured at the 10,000-row default capacity before long-running use.

## Not measured
ARM64, real ROS 2/DDS middleware, Zenoh or MQTT baselines, concurrent clients, lossy links, Unix domain sockets, and memory use.
