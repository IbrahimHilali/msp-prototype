# Local TLS smoke verification — 2026-11-26

## Scope
A local reconstruction of the Python MPCC/TLS reference components was exercised using Python 3.13.5, OpenSSL and disposable CA/server/client certificates. This was **not** a full checkout of the GitHub repository, and was **not** a run of the committed unittest suite.

## Observed
- Valid client certificate and matching fingerprint capability: returned `simulated-only`.
- CA-trusted client without capability: connection closed without MPCC result (`IncompleteReadError`).
- Incorrect server hostname: `SSLCertVerificationError`.
- Untrusted server CA: `SSLCertVerificationError`.
- Untrusted client certificate: connection closed without MPCC result (`IncompleteReadError`).

The smoke test exposed an uncaught handler exception for denied capabilities. `secure_server.py` was updated to catch expected authorization/protocol/connection errors and close the connection without a response. The **updated source was not rerun** in the smoke test.

## Not verified
- Rust compilation, cross-language differential CI, full Python unittest suite, committed mTLS integration suite, Rust QUIC, certificate revocation/rotation, resource exhaustion, hardware safety.
- No security certification or production-readiness claim is made.

## Next gate
Run GitHub Actions on the updated commit, fix any failures, then implement authenticated QUIC with mature Rust dependencies and explicit certificate identity binding.
