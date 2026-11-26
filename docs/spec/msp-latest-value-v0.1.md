# MSP latest-value delivery profile (experimental)

This reference publisher uses a bounded queue of one pending observation **per subscriber**. If new observations arrive while the pending queue is full, the old pending value is discarded. A monotonic publisher sequence number allows consumers to detect gaps. This is **not** reliable or durable delivery.

The current reference implementation does not prevent a slow network writer from buffering data in the underlying TCP/asyncio transport. Therefore it **does not yet guarantee bounded total memory**, bounded delivery latency, authentication, reconnection, or safe operation on untrusted networks. The example server binds only to loopback.

## Verification

Three isolated async unit tests cover replacement of stale pending observations, subscriber registration, and rejection of invalid measurements. A real socket end-to-end test and slow-reader stress test remain pending.
