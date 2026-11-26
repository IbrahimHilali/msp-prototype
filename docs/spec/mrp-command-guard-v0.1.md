# MRP simulated command guard v0.1

**Experimental, not a robotics safety system.** Based on the research repo R5 milestone and ADR-R002.

The prototype validates an action against an explicit subject/target capability grant, rejects expired deadlines, rejects duplicate command IDs and fails closed when its bounded deduplication set reaches capacity. The returned string is only an acknowledgement for simulation. No physical device API is called.

## Limitations
- The caller supplies the subject; it is **not cryptographically bound** to a QUIC/TLS peer.
- Deduplication state is process-local and lost on restart; it cannot guarantee exactly-once actuation.
- No cancellation, independent safety controller, audit persistence, lease or state transition machinery.
- No clock-domain negotiation or bound on wall-clock skew.
- In production, the command ID must be bound to authenticated principal, target and action; deduplication must persist across reconnects for the chosen delivery semantics.

## Research traceability
- R5: command lifecycle, deadlines, authorization and idempotency.
- R6: negative security regression tests.
- Implementation gate: integrate only after authenticated identity and safety-supervised execution exist.
