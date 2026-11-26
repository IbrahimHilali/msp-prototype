# Roadmap and verification ledger

| Stage | Scope | Status |
| --- | --- | --- |
| 0 | Architecture decision and initial documentation | Drafted; research incomplete |
| 1 | Binary framing codec and loopback client/server | Python reference implemented; 7 unit tests passed and loopback demo executed |
| 2 | MSP simulated observation | Python reference implemented; 7 unit tests passed and loopback demo executed |
| 3 | MRP simulated allowlisted action | Python reference implemented; 7 unit tests passed and loopback demo executed |
| 4 | Rust core, secure transport, authorization | Not started |
| 5 | Normative wire specification, fuzzing, conformance | Not started |
| 6 | ROS 2 adapter and comparative benchmarks | Not started |

No performance, hardware, or security validation is claimed.

## Stage 3 update — 2026-11-26

- Implemented MSP latest-value publisher with per-subscriber one-item pending queue and monotonic sequence numbers.
- Added 3 async unit tests, executed locally: **3 passed** (queue-level tests; not socket end-to-end).
- Added experimental delivery semantics specification.
- **Limitations:** no secure transport, authn/authz, reconnect/resume, total transport memory bound, or verified end-to-end socket behavior. Rust tests and CI status not independently verified in this session.
