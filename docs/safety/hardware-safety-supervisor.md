# MRP hardware safety supervisor — software layer (2026-11-27)

**Status: implemented and tested against a simulated actuator only. Not validated on any real device. Not a certified safety function.**

Research traceability: research roadmap R5 ("independent safety") and implementation sequence step 4 ("robot command safety envelope and independent local safety review"); MSP v0.1 draft, MRP profile: "never permit raw LLM output to directly bypass safety interlocks".

## Components

| Module | Role |
|---|---|
| `physical_protocols/hardware.py` | `ActuatorDevice` driver interface (`apply`, `safe_stop`, `release`, `read_state`) and `SimulatedActuator` with fault injection |
| `physical_protocols/safety.py` | `SafetySupervisor`: latched stop, emergency stop, motion envelope, watchdog, interlocks, audit log |
| `physical_protocols/supervised_server.py` | `SupervisedLifecycleServer`: an authorized MRP `stop` reaches the supervisor before the command ledger |
| `tests/test_safety_supervisor.py` | 31 simulated-device tests, including concurrency races and injected device faults |
| `rust/quic/src/safety.rs` | Rust port with the same rules: `ActuatorDevice` trait, `SafetySupervisor`, `StopRouter`, simulated actuator, 12 unit tests |
| `handle_supervised_lifecycle_connection` (QUIC), `handle_supervised_lifecycle_unix` (Unix socket) | Rust servers that route an authorized `stop` to the `StopRouter` before the ledger; tested end to end in `rust/quic/tests/supervised_stop_handshake.rs` and `uds_lifecycle.rs` |

Only the supervisor holds a device reference. Remote peers, the ledger and protocol servers cannot call the device directly.

## Behaviour

- **Starts stopped.** Construction commands `safe_stop` and latches `startup`. Motion needs an explicit operator `reset`.
- **Latched trips.** Every trip commands `safe_stop` immediately and stays latched. Nothing re-arms automatically, including closing an interlock or a heartbeat resuming.
- **Reset is gated.** `reset(operator)` is refused unless the heartbeat is fresh, every interlock is closed, feedback is readable, fresh, fault-free and inside the envelope, the last stop was confirmed and the device reports `stopped`. Refusals and resets are audited with the operator name.
- **Emergency stop bypasses every queue.** `emergency_stop()` never takes the motion lock and never waits for the ledger or a running `apply`. If a setpoint was in flight, the supervisor commands `safe_stop` again after that `apply` returns, so the stop is always the last command the device receives (tested by blocking `apply` mid-call). A trip that lands during `reset` cancels the reset.
- **Envelope.** Setpoints must name every axis exactly once, be finite, sit inside `[min_position, max_position]` and imply a speed (distance from measured position / duration) no higher than `max_velocity`. Out-of-envelope setpoints are rejected, never clamped, and the device is not called.
- **Watchdog (`check()`, run by `start_watchdog`).** Trips on: missing controller heartbeat; unreadable, frozen (device timestamp not advancing) or malformed feedback; device-reported fault; measured position or speed outside the envelope; following error after a move plus `settle_ms`; a stop the driver rejected (retried every cycle); a stop the device has not confirmed within `stop_timeout_ms` (retried). Stopping the watchdog thread latches a stop.
- **Interlocks.** Named, start open (unknown is unsafe). Opening trips.
- **Monotonic time only.** Wall-clock changes cannot mask a missed heartbeat.
- **Remote stop.** `SupervisedLifecycleServer` (Python) and the supervised Rust QUIC/Unix-socket handlers require the usual certificate-bound `stop` grant (revoked peers are refused), then stops the target device *before* the ledger runs, so a full ledger, duplicate ID, expired deadline or clock rollback cannot block a stop. A `stop` for an unregistered target stops every registered device.

## What software cannot provide

This layer is defence in depth. A Python process can hang, be killed, be starved by the OS scheduler, or lose its watchdog thread. It does not and cannot provide hard real-time guarantees, a performance level (ISO 13849) or SIL (IEC 61508/62061). A real installation must have a hardwired, independently rated emergency-stop circuit (ISO 13850) that removes motion power without any software in the path, and a hardware or drive-level watchdog that stops the machine if this process stops talking to it.

## Must be checked on real hardware

Nothing below can be verified in simulation. Each item needs a recorded test on the target device before any claim of safe operation.

1. **Hardwired e-stop circuit.** Category 0 or 1 stop (IEC 60204-1) removes motion power with this software process killed, hung and running. Verify by pulling the button in each state.
2. **Stop time and distance.** Measure worst-case time and distance from `emergency_stop()` (and from a watchdog trip) to standstill at maximum speed and payload, per axis. Set `stop_timeout_ms` from the measurement plus margin, and size the safeguarded space from the stopping distance (ISO 13855).
3. **Driver `safe_stop` contract.** Idempotent, thread-safe while `apply` is mid-call, returns within budget, raises only when the stop could not be commanded, and brakes hold on power loss.
4. **Drive-side communication watchdog.** The drive or controller stops on its own if setpoints/keepalives stop arriving (process killed, cable pulled, bus fault). Measure the timeout.
5. **`release` never moves.** Re-enabling power after reset produces no motion, no brake-release sag, and no jump to a stale setpoint.
6. **Feedback freshness.** The device timestamp advances on every fresh sample and freezes when the encoder or bus fails. Measure the sample period and set `feedback_timeout_ms` to a few periods.
7. **Envelope calibration.** Encoder zero, units and direction per axis; `min/max_position` set inside mechanical hard stops with margin; `max_velocity` at or below the drive's own safe-speed limit. Confirm a setpoint at each limit and one just beyond it (expect rejection).
8. **Following error threshold.** Measure normal tracking error under load to set `max_following_error` and `settle_ms` without false trips, then confirm a blocked or slipping axis trips.
9. **Interlock wiring.** Each interlock input (door switch, light curtain, enabling device) is wired fail-safe (open circuit = open interlock), debounced, and reaches `set_interlock` within a measured latency. Hardware interlocks must also cut power independently.
10. **Heartbeat timing under load.** Run the watchdog at the chosen period under CPU, memory and I/O stress and confirm no missed cycles beyond `heartbeat_timeout_ms`. Consider an RT kernel or moving the supervisor into the drive/PLC.
11. **Power loss and restart.** Cut power mid-motion; on restart the supervisor must come up latched (`startup`) and the device must not move until an operator reset.
12. **Remote stop latency.** Measure end-to-end time from an MRP `stop` over mTLS/QUIC to standstill, including under network loss. Remote stop is a convenience, never the primary e-stop.
13. **Risk assessment.** ISO 12100 risk assessment for the actual machine and task, and an independent review of this layer, before any operation near people.

## Not implemented yet

- The plain `handle_lifecycle_connection` / `handle_lifecycle_unix` entry points (and the `mpcc-lifecycle` demo binary) still serve without a supervisor; deployments driving a device must use the supervised variants.
- No MRP motion action on the wire; setpoints are a local API (`SafetySupervisor.execute`) for the controller.
- No persistent audit sink (the `on_event` hook is provided).
- No ROS 2 `ros2_control` adapter for `ActuatorDevice`.
