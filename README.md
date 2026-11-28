# Physical Protocols — MPCC / MSP / MRP

Experimental implementation of a physical-world communication ecosystem. **Not production-ready.**

- **MPCC:** minimal native binary communication core, Rust-first with Python reference codec.
- **MSP:** sensor observation profile and experimental latest-value subscriptions.
- **MRP:** high-level robotics action profile; current implementation only simulates allowlisted actions.
- **Authenticated loopback transports:** Rust QUIC/TLS 1.3 and Python mTLS/TCP both serve the durable MRP command lifecycle (submit/status/cancel, restart recovery) and certificate-bound MSP observations with persistent sequence state. Both share one SQLite format and pass a cross-language differential suite.
- **Performance policy:** optimized safe Rust first, optional SIMD/intrinsics or handwritten assembly only after reproducible profiling.
- **Local transport:** Unix domain sockets in Python and Rust, authenticated by kernel peer credentials (UID allowlist), serving the same MRP lifecycle and MSP streams. Shared memory only after isolation/synchronization design.
- **Remote QUIC:** loopback by default; opt-in non-loopback deployment through an explicit network allowlist with Retry address validation.
- **MCP:** no runtime dependency or bridge.
- **ROS 2 bridge (optional):** verified MSP observations to ROS 2 topics and ROS 2 commands to the authenticated MRP lifecycle; tested against real ROS 2 Jazzy and Humble (rclpy + FastDDS, `scripts/ros2-integration.sh`) as well as a mocked `rclpy`. See [docs/ros2-bridge.md](docs/ros2-bridge.md).

## Run Python reference

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m physical_protocols.demo
PYTHONPATH=src python -m physical_protocols.subscription
```

## Rust codec (requires Cargo)

```bash
cargo test --manifest-path rust/Cargo.toml --locked
cargo test --manifest-path rust/quic/Cargo.toml --locked --all-targets
```

## Verify everything locally

```bash
bash scripts/verify-ci.sh       # the CI gates
bash scripts/release-check.sh   # CI gates + release builds + lockfile drift + 3x network repeat
                                # + bench smoke + power-loss injection + short fuzzing (if nightly + cargo-fuzz)
bash scripts/bench.sh [--quick] [OUT.jsonl]   # Rust codec, Rust QUIC, Python + ROS 2 bridge benchmarks
bash scripts/ros2-integration.sh              # bridge against real ROS 2 Jazzy + Humble (Docker)
bash scripts/fuzz.sh 300        # coverage-guided fuzzing, 5 minutes per target
```

## Documentation
- [Architecture ADR-0001](docs/adr/0001-architecture.md)
- [Native/security/performance ADR-0002](docs/adr/0002-native-security-performance.md)
- [MPCC experimental wire format](docs/spec/mpcc-wire-v0.1.md)
- [MSP latest-value semantics](docs/spec/msp-latest-value-v0.1.md)
- [MRP authenticated lifecycle and recovery](docs/spec/mrp-lifecycle-v0.1.md)
- [MPCC over Unix domain sockets](docs/spec/mpcc-unix-socket-v0.1.md)
- [Fuzzing and power-loss fault injection](docs/security/fault-injection.md)
- [ROS 2 bridge](docs/ros2-bridge.md)
- [Benchmarks and findings](docs/benchmarks/README.md)
- [Hardware safety supervisor and real-hardware checklist](docs/safety/hardware-safety-supervisor.md)
- [Implementation roadmap](docs/roadmap.md)
- [Research repository](https://github.com/IbrahimHilali/model-sensor-protocol-research)

The existing loopback TCP examples have **no authentication or encryption**. Do not expose them to untrusted networks or connect them to real actuators.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any contribution you submit for inclusion is dual licensed as above, without additional terms or conditions.
