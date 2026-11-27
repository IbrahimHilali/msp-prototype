//! Durable certificate revocation and zero-downtime key rotation (simulation only).
//!
//! Same SQLite schema and rules as the Python `credential_store` module, so one
//! file can be written by either language and enforced by the other:
//!
//! * an unknown fingerprint is its own principal and is active;
//! * `revoke` is permanent and keeps the first revocation time;
//! * `rotate(old, new, grace)` registers `new` under `old`'s principal and
//!   retires `old` once the grace period has passed;
//! * the effective clock is the larger of the caller's clock and the highest
//!   clock recorded by any write, so a rolled-back clock cannot revive a key.
//!
//! Every check reads the database, so a revocation written by another process
//! applies to the next request of a running server.
use std::{io, path::Path, sync::Mutex};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub const MAX_FINGERPRINT_BYTES: usize = 128;
pub const MAX_REASON_BYTES: usize = 256;
pub const MAX_GRACE_MS: i64 = 30 * 24 * 3600 * 1000;
pub const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    pub fingerprint: String,
    pub principal: String,
    pub not_after_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
    pub reason: Option<String>,
}

fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "credential denied") }
fn corrupted(m: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, m.to_owned()) }
fn database(_: rusqlite::Error) -> io::Error { corrupted("credential store unreadable") }
fn invalid(m: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, m.to_owned()) }
fn bounded(v: &str, limit: usize) -> bool { !v.is_empty() && v.len() <= limit }

pub struct CredentialStore { db: Mutex<Connection> }

const SELECT: &str = "SELECT fingerprint, principal, not_after_ms, revoked_at_ms, reason FROM msp_credentials";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CredentialRecord> {
    Ok(CredentialRecord { fingerprint: r.get(0)?, principal: r.get(1)?, not_after_ms: r.get(2)?,
                          revoked_at_ms: r.get(3)?, reason: r.get(4)? })
}

fn checked(record: CredentialRecord) -> io::Result<CredentialRecord> {
    if !bounded(&record.fingerprint, MAX_FINGERPRINT_BYTES) || !bounded(&record.principal, MAX_FINGERPRINT_BYTES)
        || record.not_after_ms.is_some_and(|t| t < 0) || record.revoked_at_ms.is_some_and(|t| t < 0) {
        return Err(corrupted("invalid persisted credential"));
    }
    Ok(record)
}

fn load(db: &Connection, fingerprint: &str) -> io::Result<Option<CredentialRecord>> {
    db.query_row(&format!("{SELECT} WHERE fingerprint = ?1"), params![fingerprint], row)
        .optional().map_err(database)?.map(checked).transpose()
}

fn effective(db: &Connection, now_ms: i64) -> io::Result<i64> {
    let last: i64 = db.query_row("SELECT last_seen_ms FROM msp_credential_meta", [], |r| r.get(0))
        .map_err(|_| corrupted("missing credential clock"))?;
    if last < 0 { return Err(corrupted("missing credential clock")); }
    Ok(now_ms.max(last))
}

fn resolve_in(db: &Connection, fingerprint: &str, now_ms: i64) -> io::Result<String> {
    if !bounded(fingerprint, MAX_FINGERPRINT_BYTES) || now_ms < 0 { return Err(denied()); }
    let Some(record) = load(db, fingerprint)? else { return Ok(fingerprint.to_owned()) };
    if record.revoked_at_ms.is_some() { return Err(denied()); }
    if let Some(not_after) = record.not_after_ms {
        if effective(db, now_ms)? >= not_after { return Err(denied()); }
    }
    Ok(record.principal)
}

impl CredentialStore {
    /// Open (or create) a durable store.
    pub fn open(path: &Path) -> io::Result<Self> { Self::from_connection(Connection::open(path).map_err(database)?) }

    /// A private, non-durable store (the default of [`crate::Capabilities::new`]).
    pub fn in_memory() -> io::Result<Self> { Self::from_connection(Connection::open_in_memory().map_err(database)?) }

    fn from_connection(mut db: Connection) -> io::Result<Self> {
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(database)?;
        // Without EXTRA a power cut can roll back an acknowledged revocation.
        if !crate::storage::harden(&db).map_err(database)? {
            return Err(corrupted("credential store durability settings refused"));
        }
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0)).map_err(database)?;
        if integrity != "ok" { return Err(corrupted("credential store integrity check failed")); }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS msp_credentials (
                fingerprint TEXT PRIMARY KEY NOT NULL, principal TEXT NOT NULL,
                not_after_ms INTEGER, revoked_at_ms INTEGER, reason TEXT);
             CREATE TABLE IF NOT EXISTS msp_credential_meta (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                schema_version INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL);").map_err(database)?;
        let meta: Option<(i64, i64)> = tx.query_row(
            "SELECT schema_version, last_seen_ms FROM msp_credential_meta", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional().map_err(database)?;
        match meta {
            None => { tx.execute("INSERT INTO msp_credential_meta VALUES (1, ?1, 0)", params![SCHEMA_VERSION]).map_err(database)?; }
            Some((SCHEMA_VERSION, last)) if last >= 0 => {}
            Some(_) => return Err(corrupted("unsupported credential store")),
        }
        tx.commit().map_err(database)?;
        Ok(Self { db: Mutex::new(db) })
    }

    fn write<T>(&self, now_ms: i64, body: impl FnOnce(&Connection, i64) -> io::Result<T>) -> io::Result<T> {
        if now_ms < 0 { return Err(invalid("invalid clock")); }
        let mut db = self.db.lock().map_err(|_| io::Error::other("credential mutex poisoned"))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database)?;
        let now = effective(&tx, now_ms)?;
        let result = body(&tx, now)?;
        tx.execute("UPDATE msp_credential_meta SET last_seen_ms = MAX(last_seen_ms, ?1)", params![now_ms])
            .map_err(database)?;
        tx.commit().map_err(database)?;
        Ok(result)
    }

    /// Principal of an accepted certificate. Fails closed (`PermissionDenied`
    /// when revoked or retired, `InvalidData` when the store is unreadable).
    pub fn resolve(&self, fingerprint: &str, now_ms: i64) -> io::Result<String> {
        let db = self.db.lock().map_err(|_| io::Error::other("credential mutex poisoned"))?;
        resolve_in(&db, fingerprint, now_ms)
    }

    /// Permanently revoke one certificate. Idempotent.
    pub fn revoke(&self, fingerprint: &str, now_ms: i64, reason: Option<&str>) -> io::Result<()> {
        if !bounded(fingerprint, MAX_FINGERPRINT_BYTES) { return Err(invalid("invalid fingerprint")); }
        if reason.is_some_and(|r| !bounded(r, MAX_REASON_BYTES)) { return Err(invalid("invalid reason")); }
        self.write(now_ms, |db, now| {
            db.execute("INSERT INTO msp_credentials(fingerprint, principal, not_after_ms, revoked_at_ms, reason) \
                        VALUES (?1, ?1, NULL, ?2, ?3) ON CONFLICT(fingerprint) DO UPDATE SET \
                        revoked_at_ms = COALESCE(revoked_at_ms, excluded.revoked_at_ms), \
                        reason = COALESCE(reason, excluded.reason)",
                       params![fingerprint, now, reason]).map_err(database)?;
            Ok(())
        })
    }

    /// Revoke a principal and every certificate mapped to it, in one transaction.
    ///
    /// [`Self::revoke`] only revokes one certificate; after a rotation the
    /// principal's current key has a different fingerprint, so revoking the
    /// original fingerprint alone leaves the identity usable. Passing a rotated
    /// key (a fingerprint whose principal is someone else) is refused.
    /// Returns the revoked fingerprints, sorted. Same rule as Python.
    pub fn revoke_principal(&self, principal: &str, now_ms: i64, reason: Option<&str>) -> io::Result<Vec<String>> {
        if !bounded(principal, MAX_FINGERPRINT_BYTES) { return Err(invalid("invalid principal")); }
        if reason.is_some_and(|r| !bounded(r, MAX_REASON_BYTES)) { return Err(invalid("invalid reason")); }
        self.write(now_ms, |db, now| {
            if load(db, principal)?.is_some_and(|r| r.principal != principal) {
                return Err(invalid("fingerprint is a rotated key; revoke its principal instead"));
            }
            let mut fingerprints: Vec<String> = {
                let mut stmt = db.prepare("SELECT fingerprint FROM msp_credentials WHERE principal = ?1")
                    .map_err(database)?;
                let rows = stmt.query_map(params![principal], |r| r.get(0)).map_err(database)?;
                rows.collect::<Result<_, _>>().map_err(database)?
            };
            fingerprints.push(principal.to_owned());
            fingerprints.sort();
            fingerprints.dedup();
            for fingerprint in &fingerprints {
                db.execute("INSERT INTO msp_credentials(fingerprint, principal, not_after_ms, revoked_at_ms, reason) \
                            VALUES (?1, ?2, NULL, ?3, ?4) ON CONFLICT(fingerprint) DO UPDATE SET \
                            revoked_at_ms = COALESCE(revoked_at_ms, excluded.revoked_at_ms), \
                            reason = COALESCE(reason, excluded.reason)",
                           params![fingerprint, principal, now, reason]).map_err(database)?;
            }
            Ok(fingerprints)
        })
    }

    /// Register `new` under `old`'s principal and retire `old` after `grace_ms`.
    /// `old` must be accepted and `new` unknown. Returns the principal.
    pub fn rotate(&self, old: &str, new: &str, grace_ms: i64, now_ms: i64) -> io::Result<String> {
        if !bounded(old, MAX_FINGERPRINT_BYTES) || !bounded(new, MAX_FINGERPRINT_BYTES) || old == new {
            return Err(invalid("invalid fingerprints"));
        }
        if !(0..=MAX_GRACE_MS).contains(&grace_ms) { return Err(invalid("invalid grace period")); }
        self.write(now_ms, |db, now| {
            let principal = resolve_in(db, old, now)?;
            if load(db, new)?.is_some() { return Err(denied()); }
            db.execute("INSERT INTO msp_credentials(fingerprint, principal) VALUES (?1, ?2)",
                       params![new, principal]).map_err(database)?;
            db.execute("INSERT INTO msp_credentials(fingerprint, principal, not_after_ms) VALUES (?1, ?2, ?3) \
                        ON CONFLICT(fingerprint) DO UPDATE SET not_after_ms = \
                        MIN(COALESCE(not_after_ms, excluded.not_after_ms), excluded.not_after_ms)",
                       params![old, principal, now + grace_ms]).map_err(database)?;
            Ok(principal)
        })
    }

    pub fn records(&self) -> io::Result<Vec<CredentialRecord>> {
        let db = self.db.lock().map_err(|_| io::Error::other("credential mutex poisoned"))?;
        let mut statement = db.prepare(&format!("{SELECT} ORDER BY fingerprint")).map_err(database)?;
        let rows = statement.query_map([], row).map_err(database)?;
        rows.map(|r| r.map_err(database).and_then(checked)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mpcc-credentials-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()))
    }

    #[test]
    fn revocation_is_durable_and_permanent() {
        let path = temp();
        {
            let s = CredentialStore::open(&path).unwrap();
            assert_eq!(s.resolve("a", 10).unwrap(), "a");
            s.revoke("a", 10, Some("compromised")).unwrap();
            s.revoke("a", 20, Some("again")).unwrap();
            assert!(s.resolve("a", 11).is_err());
            assert!(s.rotate("a", "b", 0, 12).is_err(), "revoked key cannot hand over its principal");
        }
        let s = CredentialStore::open(&path).unwrap();
        assert_eq!(s.resolve("a", 30).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let r = &s.records().unwrap()[0];
        assert_eq!((r.revoked_at_ms, r.reason.as_deref()), (Some(10), Some("compromised")));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rotation_overlaps_then_retires_and_resists_rollback() {
        let s = CredentialStore::in_memory().unwrap();
        assert_eq!(s.rotate("a", "b", 100, 1_000).unwrap(), "a");
        assert_eq!(s.resolve("a", 1_099).unwrap(), "a");
        assert_eq!(s.resolve("b", 1_099).unwrap(), "a");
        assert!(s.resolve("a", 1_100).is_err());
        assert_eq!(s.rotate("b", "c", 0, 2_000).unwrap(), "a");
        assert!(s.resolve("b", 2_000).is_err());
        assert_eq!(s.resolve("c", 2_000).unwrap(), "a");
        // Clock rolled back below the last write: retired keys stay retired.
        assert!(s.resolve("a", 0).is_err());
        assert!(s.resolve("b", 1_500).is_err());
        // The new key cannot be re-registered or stolen by another rotation.
        assert!(s.rotate("x", "c", 0, 2_001).is_err());
        assert!(s.rotate("c", "c", 0, 2_001).is_err());
        assert!(s.rotate("c", "d", MAX_GRACE_MS + 1, 2_001).is_err());
        // Revoking the successor does not revive the predecessor.
        s.revoke("c", 2_002, None).unwrap();
        assert!(s.resolve("c", 2_003).is_err() && s.resolve("a", 2_003).is_err());
    }

    #[test]
    fn store_is_opened_with_synchronous_extra() {
        let path = temp();
        let s = CredentialStore::open(&path).unwrap();
        let level: i64 = s.db.lock().unwrap().query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap();
        assert_eq!(level, crate::storage::SYNCHRONOUS_EXTRA);
        drop(s);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn revoking_a_principal_revokes_its_rotated_keys() {
        let s = CredentialStore::in_memory().unwrap();
        s.rotate("a", "b", 100, 1_000).unwrap();
        s.rotate("b", "c", 100, 1_001).unwrap();
        // Revoking only the original fingerprint leaves the current key usable.
        s.revoke("a", 1_002, None).unwrap();
        assert_eq!(s.resolve("c", 1_003).unwrap(), "a");
        assert_eq!(s.revoke_principal("b", 1_003, None).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(s.revoke_principal("a", 1_004, Some("lost device")).unwrap(), ["a", "b", "c"]);
        for fp in ["a", "b", "c"] { assert!(s.resolve(fp, 1_005).is_err(), "{fp}"); }
        // A principal never seen before is recorded as revoked too.
        assert_eq!(s.revoke_principal("z", 1_006, None).unwrap(), ["z"]);
        assert!(s.resolve("z", 1_007).is_err());
        assert!(s.rotate("z", "y", 0, 1_008).is_err());
    }

    #[test]
    fn corrupted_store_fails_closed() {
        let path = temp();
        CredentialStore::open(&path).unwrap();
        Connection::open(&path).unwrap()
            .execute("INSERT INTO msp_credentials VALUES ('a', '', NULL, NULL, NULL)", []).unwrap();
        let s = CredentialStore::open(&path).unwrap();
        assert_eq!(s.resolve("a", 1).unwrap_err().kind(), io::ErrorKind::InvalidData);
        Connection::open(&path).unwrap().execute("UPDATE msp_credential_meta SET schema_version = 99", []).unwrap();
        assert!(CredentialStore::open(&path).is_err());
        let _ = std::fs::remove_file(path);
    }
}
