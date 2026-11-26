# ADR-0002: Rust-first native, security-first transport, measured assembly

**Status:** Accepted as implementation plan, not as implemented capabilities (2026-11-26).

- Production core: safe Rust, with Python reference implementation retained for conformance and SDKs.
- Remote transport target: mature QUIC + TLS 1.3 implementation with authenticated peer identity. Avoid custom cryptography. TLS encryption alone is not authorization.
- Local target: Unix domain sockets; shared memory only after ownership, synchronization and fault isolation design.
- Embedded target: `no_std` Rust if feasible; evaluate hardware-specific transport/security constraints.
- MSP: typed observations, clock domains, quality/provenance, latest-value and bounded-reliable delivery with explicit loss accounting.
- MRP: capability-scoped actions, command IDs, idempotency, deadlines, cancellation, independent local safety supervisor. No direct model-to-motor path.
- Optimization: benchmark optimized Rust first, then SIMD intrinsics, then selective assembly only if it improves a demonstrated hotspot. x86-64 and ARM64 first, RISC-V later.
- Evaluation: golden vectors, Rust/Python differential tests, fuzzing, stress/fault injection, secure-transport tests, reproducible comparisons to mature middleware.
- MCP is **not** part of the protocol ecosystem or a runtime dependency; research comparison only. ROS 2 adapter optional.

**Existing state:** experimental MPCC v0.1 Rust codec source, Python reference codec/streaming, simulated MRP action. No verified secure QUIC transport, real robot control, formal wire standard, or performance advantage.

**Research reference:** https://github.com/IbrahimHilali/model-sensor-protocol-research/blob/main/docs/architecture-decision-2026-11-26.md
