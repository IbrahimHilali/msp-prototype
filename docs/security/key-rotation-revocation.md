# Key rotation and durable revocation — v0.1

**Status:** implemented in Python (mTLS/TCP reference) and Rust (QUIC), loopback and simulation only. Verified locally with `bash scripts/release-check.sh`.

Two independent layers. Both fail closed.

## 1. Durable fingerprint revocation and rotation (application layer)
`credential_store.CredentialStore` (Python) and `credentials::CredentialStore` (Rust) share one SQLite schema:

| Table | Columns |
|---|---|
| `msp_credentials` | `fingerprint` (PK), `principal`, `not_after_ms`, `revoked_at_ms`, `reason` |
| `msp_credential_meta` | `schema_version` (1), `last_seen_ms` (clock high-water mark) |

Rules, identical in both languages (checked by a randomized Python/Rust differential test on one file):

- **Principal.** Grants, command ownership and MSP stream state are keyed by a *principal*, the fingerprint of the certificate a peer first enrolled with. An unknown fingerprint is its own principal, so existing grants and ledgers are unchanged.
- **Revocation** is permanent and idempotent; the first time and reason are kept. A revoked fingerprint cannot submit, read status, cancel or publish, and cannot be the source of a rotation.
- **Principal revocation** `revoke_principal(principal)` revokes the principal's own fingerprint and every certificate rotated under it, in one transaction. Revoking only the original fingerprint after a rotation would leave the current key working. Passing a rotated key (a fingerprint whose principal is someone else) is refused, so the operator cannot mistake a key for an identity. CLI: `revoke-principal PRINCIPAL [REASON]` in both the Python module and `mpcc-credentials`.
- **Durability.** The store is opened with `PRAGMA synchronous=EXTRA` like every other store ([fault injection](fault-injection.md)); with the SQLite default a power cut could roll back an acknowledged revocation.
- **Rotation** `rotate(old, new, grace_ms)` requires `old` to be accepted and `new` to be unknown. `new` joins `old`'s principal, and `old` is retired after `grace_ms` (at most 30 days). During the grace window both keys work, so clients switch without downtime; the new key sees and can cancel commands submitted with the old key, and replay protection spans both keys.
- **Clock.** Retirement compares against `max(caller clock, last_seen_ms)`. Every write raises `last_seen_ms`, so a rolled-back clock cannot revive a retired key.
- **Live effect.** Every request reads the store. A revocation or rotation written by another process (for example `python -m physical_protocols.credential_store DB revoke FP`) applies to the next request of a running server, including on connections that are already open.
- **Corruption.** Integrity-check failures, unknown schema versions and impossible rows fail closed (every peer is refused).

Wiring: `CapabilityPolicy(grants, credentials=CredentialStore(path))`, `ObservationReceiver(grants, store, credentials)`; Rust `Capabilities::with_credentials(grants, CredentialStore::open(path)?)`, `ObservationReceiver::new(..)?.with_credentials(store)`. Without a store, both use a private in-memory store (previous behaviour, not durable).

## 2. X.509 CRLs and TLS credential rotation (handshake layer)
- Python `server_context(cert, key, ca, crlfile)` loads PEM CRLs and sets `VERIFY_CRL_CHECK_LEAF`. Rust `rotation::TlsMaterial { crl: Some(..) }` uses rustls/webpki with end-entity checking and enforced CRL expiry.
- Each trusted CA needs a CRL; a missing CRL (unknown status) or an expired CRL refuses the client in both stacks. A shared Python/Rust test runs the same OpenSSL-issued CRL through both and compares the decisions.
- **Zero-downtime reload.** Python `tls_rotation.ReloadableServerContext` is passed once to the server; `reload(...)` swaps the server certificate, client CAs or CRL for new handshakes. Rust `rotation::reload_server(&endpoint, &material)` calls `Endpoint::set_server_config`. In both, established sessions keep running and a failed reload (bad CRL, missing file, mismatched key) leaves the previous credentials in service.
- The Python CRL file must contain only `X509 CRL` PEM blocks. OpenSSL loads CRLs through `load_verify_locations`, which would also make any certificate in that file a trust anchor, so a file with any other block is refused (rustls only ever reads CRLs from it).
- CRLs are checked only at handshake time. Use the durable store above to cut off sessions that are already open.

## Operator procedures
- **Client key rotation:** issue the new certificate, `rotate OLD NEW GRACE_MS`, deploy the key to the client, let the grace period lapse. Optionally add the old certificate to the next CRL.
- **Compromised key:** `revoke FP reason` (immediate, including open sessions), then publish a CRL and `reload`.
- **Compromised or decommissioned device (identity):** `revoke-principal PRINCIPAL reason`, which also revokes keys issued to it by rotation, then publish a CRL covering all of them.
- **Server key or CA rotation:** distribute a client trust bundle containing both CAs, `reload` the server with the new certificate, then drop the old CA from bundles.

## Not covered
OCSP or OCSP stapling, automated CRL distribution and refresh, certificate issuance/ACME, HSM-held keys, replicated revocation state across hosts, revocation of server certificates on the client side.
