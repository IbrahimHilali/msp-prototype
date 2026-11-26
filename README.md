# Physical Protocols — MPCC / MSP / MRP

Experimental implementation of a physical-world communication ecosystem. **Not production-ready.**

- **MPCC:** minimal native binary communication core, Rust-first with Python reference codec.
- **MSP:** sensor observation profile and experimental latest-value subscriptions.
- **MRP:** high-level robotics action profile; current implementation only simulates allowlisted actions.
- **Security target:** mature QUIC/TLS 1.3 for authenticated remote connections, capability authorization and independent robot safety. **Not implemented yet.**
- **Performance policy:** optimized safe Rust first, optional SIMD/intrinsics or handwritten assembly only after reproducible profiling.
- **Local target:** Unix domain sockets; shared memory only after isolation/synchronization design.
- **MCP:** no runtime dependency or bridge. Optional ROS 2 interoperability.

## Run Python reference

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m physical_protocols.demo
PYTHONPATH=src python -m physical_protocols.subscription
```

## Rust codec (requires Cargo)

```bash
cargo test --manifest-path rust/Cargo.toml
```

## Documentation
- [Architecture ADR-0001](docs/adr/0001-architecture.md)
- [Native/security/performance ADR-0002](docs/adr/0002-native-security-performance.md)
- [MPCC experimental wire format](docs/spec/mpcc-wire-v0.1.md)
- [MSP latest-value semantics](docs/spec/msp-latest-value-v0.1.md)
- [Implementation roadmap](docs/roadmap.md)
- [Research repository](https://github.com/IbrahimHilali/model-sensor-protocol-research)

The existing loopback TCP examples have **no authentication or encryption**. Do not expose them to untrusted networks or connect them to real actuators.
