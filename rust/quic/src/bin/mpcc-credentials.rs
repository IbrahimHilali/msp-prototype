//! Python/Rust interoperability helper for durable revocation and rotation.
//!
//! Usage:
//!   mpcc-credentials store DB NOW_MS resolve FINGERPRINT
//!   mpcc-credentials store DB NOW_MS revoke FINGERPRINT [REASON]
//!   mpcc-credentials store DB NOW_MS revoke-principal PRINCIPAL [REASON]
//!   mpcc-credentials store DB NOW_MS rotate OLD NEW GRACE_MS
//!   mpcc-credentials store DB list
//!       stdout: JSON; exit 2 if refused, 3 if the store is unusable.
//!   mpcc-credentials verify-chain CA CRL|- CHAIN
//!       checks a client certificate chain with the QUIC server's verifier;
//!       exit 0 if accepted, 2 if refused.
use mpcc_quic::credentials::CredentialStore;
use mpcc_quic::rotation::verify_client_chain;
use std::{io, path::Path, process::exit};

fn fail(code: i32, message: impl std::fmt::Display) -> ! {
    eprintln!("{message}");
    exit(code)
}

fn int(value: &str) -> i64 { value.parse().unwrap_or_else(|_| fail(64, "integer argument required")) }

fn outcome<T>(result: io::Result<T>) -> T {
    result.unwrap_or_else(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => fail(2, e),
        io::ErrorKind::InvalidInput => fail(64, e),
        _ => fail(3, e),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["store", db, "list"] => {
            let store = outcome(CredentialStore::open(Path::new(db)));
            for r in outcome(store.records()) {
                println!("{}", serde_json::json!({"fingerprint": r.fingerprint, "principal": r.principal,
                    "not_after_ms": r.not_after_ms, "revoked_at_ms": r.revoked_at_ms, "reason": r.reason}));
            }
        }
        ["store", db, now, rest @ ..] => {
            let store = outcome(CredentialStore::open(Path::new(db)));
            let now = int(now);
            match rest {
                ["resolve", fp] => println!("{}", serde_json::json!({"principal": outcome(store.resolve(fp, now))})),
                ["revoke", fp] => outcome(store.revoke(fp, now, None)),
                ["revoke", fp, reason] => outcome(store.revoke(fp, now, Some(reason))),
                ["revoke-principal", p] =>
                    println!("{}", serde_json::json!({"revoked": outcome(store.revoke_principal(p, now, None))})),
                ["revoke-principal", p, reason] =>
                    println!("{}", serde_json::json!({"revoked": outcome(store.revoke_principal(p, now, Some(reason)))})),
                ["rotate", old, new, grace] =>
                    println!("{}", serde_json::json!({"principal": outcome(store.rotate(old, new, int(grace), now))})),
                _ => fail(64, "unknown store command"),
            }
        }
        ["verify-chain", ca, crl, chain] => {
            let crl = (*crl != "-").then(|| Path::new(crl));
            if let Err(e) = verify_client_chain(Path::new(ca), crl, Path::new(chain)) { fail(2, e) }
        }
        _ => fail(64, "usage: see source header"),
    }
}
