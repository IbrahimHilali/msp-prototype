# ADR-0001: Minimal shared core and separate profiles

Status: Provisional (2026-11-26)

## Context
Sensors require streaming observations; robots require high-level action lifecycle and safety semantics. Duplicating wire stacks increases maintenance cost.

## Decision
Use a minimal domain-neutral MPCC framing/session layer, an MSP observation profile, and an MRP robotics/action profile. ROS 2 interoperability is optional; MCP is outside the architecture. Reuse established secure transports instead of inventing cryptography or congestion control.

## Alternatives
- One unified sensor/robot schema: simpler initially but conflates domain semantics.
- Two independent wire protocols: independent evolution but duplicated infrastructure.
- Only existing middleware: reduces protocol work but does not by itself define a portable agent-facing physical capability model.

## Open validation gates
Compare MPCC with direct use of existing protocol transports, test a native robot and ROS 2 adapter, measure latency and recovery, and validate interoperability before freezing a public standard.
