# Research-to-implementation traceability

Source of architectural decisions: https://github.com/IbrahimHilali/model-sensor-protocol-research

| Research requirement | Implementation artifact | Status |
| --- | --- | --- |
| R1 MPCC v0.1 framing and version policy | `src/physical_protocols/core.py`, `rust/src/lib.rs`, `docs/spec/mpcc-wire-v0.1.md` | Experimental code |
| R2 cross-language conformance | `conformance/mpcc-v0.1-vectors.json`, `tests/test_interoperability.py`, Rust golden tests | Partial; runtime differential testing pending |
| R3 secure QUIC/TLS + identity binding | `docs/security/transport-threat-model.md` | Design only |
| R3 per-action capability policy | `src/physical_protocols/authorization.py` | Isolated prototype, no authenticated identity |
| R4 latest-value semantics | `src/physical_protocols/subscription.py` | Prototype; end-to-end resource bounds unverified |
| R5 MRP deadline/dedup authorization | `src/physical_protocols/command_guard.py` | Simulated guard, no physical actuation |
| R6 fault/security negative cases | `tests/test_command_guard.py`, `tests/test_authorization.py`, `rust/fuzz/` (cargo-fuzz + power-loss VFS), `tests/test_crash_recovery.py`, `tests/test_python_fuzz_oracles.py` | Coverage-guided fuzzing and power-loss/process-crash injection; see [fault injection](security/fault-injection.md) |
| R7 middleware comparisons | research benchmark plan | No measurements |
| R8 Rust vs SIMD vs assembly | ADR-0002 | Policy only |
| R9 ROS 2 adapter | none | Not started |

**Wire compatibility:** `MSP1` from early research is not the current `MPCC` frame. Do not silently substitute one for the other.

**Non-goals:** MCP integration or MCP bridge in the protocol runtime; direct AI-to-actuator control.
