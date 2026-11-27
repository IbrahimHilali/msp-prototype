# Secure transport and capability authorization — design gate

**Status:** design plus isolated prototype policy; **no authenticated QUIC implementation yet**.

## Trust boundaries
Untrusted network -> authenticated transport -> identity binding -> MPCC session -> per-action/stream policy -> independently supervised robot controller.

## Threats and required controls
| Threat | Required control | Current status |
| --- | --- | --- |
| Impersonated peer | Mutual identity verification, trusted roots and revocation policy | mTLS/QUIC with pinned roots, durable revocation, CRLs and rotation ([details](key-rotation-revocation.md)); OCSP not implemented |
| Eavesdropping/tampering | Mature QUIC/TLS 1.3 stack; forbid plaintext remote endpoint | Not implemented |
| Unauthorized sensor/action | Default-deny capability policy bound to authenticated identity | Isolated Python policy prototype only |
| Replayed robot command | Unique command ID, bounded deduplication, deadlines | Not implemented |
| Resource exhaustion | Handshake quotas, stream/connection limits, bounded buffers | Not implemented |
| Unsafe robot movement | Local safety controller, interlocks, E-stop independent of network | Not implemented |
| Downgrade/negotiation abuse | Strict ALPN/version negotiation and secure defaults | Not implemented |

## Transport acceptance tests
1. Valid mutually authenticated peers can negotiate a session.
2. Untrusted/expired/wrong-identity certificates fail closed.
3. Unauthenticated and unauthorized peers cannot subscribe or command.
4. No unauthenticated plaintext remote fallback.
5. Replayed commands, expired deadlines and oversized frames fail safely.
6. Slow-reader and reconnect tests demonstrate bounded resources and explicit delivery semantics.

Do not connect current simulated MRP actions to real actuators.
