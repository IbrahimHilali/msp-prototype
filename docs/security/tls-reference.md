# Authenticated TLS 1.3/TCP reference — NOT QUIC

**Status:** experimental reference code. The research architecture still targets QUIC/TLS 1.3 as the primary remote transport.

The Python `tls_transport.py` constructs TLS 1.3-only server and client contexts using the standard library, requires client certificates on the server, validates the server hostname on clients, and maps a verified peer certificate to its SHA-256 DER fingerprint. Exact capability grants use that fingerprint, never an identity supplied in the action payload.

`secure_server.py` provides a **loopback-only** simulated action endpoint with a single MPCC frame per connection. It does not execute hardware commands. The caller must provision certificates, trust roots, and fingerprint grants out of band.

## Important limits
- This is **TLS over TCP**, not QUIC. No QUIC implementation, multiplexing, or datagram support exists yet.
- Certificate issuance and policy distribution are not implemented. Revocation (durable list and X.509 CRL) and zero-downtime rotation are described in [key-rotation-revocation.md](key-rotation-revocation.md).
- Fingerprint grants follow a rotated certificate through `CredentialStore.rotate`; no grant update is needed.
- The example server only accepts a single request, has no durable deduplication, and must not be exposed to production traffic.
- No claims about end-to-end certificate handshake verification until integration tests are run.
- `tls_transport` requires use of its strict context constructors; arbitrary injected SSL contexts can undermine peer verification.
- Identity is derived from the certificate presented by the verified TLS session, assuming the SSL context performed required verification.
- This is not an independent physical safety controller.

## Next milestone
Implement Rust QUIC with a maintained QUIC/TLS stack, mutual peer verification, ALPN/version negotiation, certificate-bound capability policy, and negative handshake tests. Retain this TLS/TCP path as a simple reference baseline for transport benchmarking.

## Integration test suite (added 2026-11-26)

`tests/test_mtls_integration.py` generates disposable CA/server/client certificates using OpenSSL and exercises real TLS/TCP connections on loopback:

- trusted certificate and authorized fingerprint -> simulated action response;
- incorrect server hostname -> connection rejected;
- untrusted server CA -> connection rejected;
- untrusted client CA -> no application response;
- CA-trusted but unauthorized client fingerprint -> no application response.

Run with `PYTHONPATH=src python -m unittest tests.test_mtls_integration -v` (or full unittest discovery). **Tests are committed but execution is not yet independently verified**. They do not validate QUIC, key rotation, revocation, or hardware safety.
