//! Durable, fail-closed SQLite replay claims for simulated QUIC actions.
//! The claim commits before an acknowledgement. It does not imply execution.
use std::{io, path::Path, sync::Mutex, time::{SystemTime, UNIX_EPOCH}};
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn database(error: rusqlite::Error) -> io::Error {
    io::Error::other(format!("replay database error: {error}"))
}
pub fn unix_time_ms() -> io::Result<i64> {
    let millis = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("clock before epoch"))?.as_millis();
    i64::try_from(millis).map_err(|_| invalid("clock overflow"))
}

/// Durable metadata for a command admitted for simulation.
#[derive(Debug, PartialEq, Eq)]
pub struct AcceptedCommand {
    pub action: String,
    pub target: String,
    pub deadline_ms: i64,
    pub accepted_at_ms: i64,
}

/// The mutex serializes claims made through this instance. SQLite's IMMEDIATE
/// transaction and UNIQUE constraint also serialize across independent processes.
pub struct ReplayLedger {
    db: Mutex<Connection>,
    capacity: i64,
}
impl ReplayLedger {
    pub fn open(path: &Path, capacity: i64) -> io::Result<Self> {
        if capacity <= 0 { return Err(invalid("capacity must be positive")); }
        let db = Connection::open(path).map_err(database)?;
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(database)?;
        if !crate::storage::harden(&db).map_err(database)? {
            return Err(io::Error::other("replay ledger durability settings refused"));
        }
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS replay_claims (
                peer TEXT NOT NULL,
                command_id TEXT NOT NULL,
                deadline_ms INTEGER NOT NULL,
                PRIMARY KEY (peer, command_id)
            );
            CREATE TABLE IF NOT EXISTS accepted_commands (
                peer TEXT NOT NULL,
                command_id TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                accepted_at_ms INTEGER NOT NULL,
                PRIMARY KEY (peer, command_id),
                FOREIGN KEY (peer, command_id) REFERENCES replay_claims(peer, command_id)
            );
            CREATE TABLE IF NOT EXISTS replay_clock (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                last_seen_ms INTEGER NOT NULL
            );"
        ).map_err(database)?;
        // Refuse a damaged replay database rather than admitting commands
        // with missing or inconsistent replay history.
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(database)?;
        if integrity != "ok" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "replay ledger integrity check failed"));
        }
        Ok(Self { db: Mutex::new(db), capacity })
    }

    /// A duplicate, expired command, full ledger, or database failure is denied.
    pub fn claim(&self, peer: &str, command_id: &str, deadline_ms: i64, now_ms: i64) -> io::Result<()> {
        self.record_claim(peer, command_id, deadline_ms, now_ms, None)
    }

    pub fn accept_simulated_command(&self, peer: &str, command_id: &str, deadline_ms: i64,
                                    now_ms: i64, action: &str, target: &str) -> io::Result<()> {
        self.record_claim(peer, command_id, deadline_ms, now_ms, Some((action, target)))
    }

    /// Historical replay-only rows carry no authenticated action metadata.
    pub fn accepted_command(&self, peer: &str, command_id: &str) -> io::Result<Option<AcceptedCommand>> {
        let db = self.db.lock().map_err(|_| io::Error::other("replay mutex poisoned"))?;
        db.query_row(
            "SELECT action, target, deadline_ms, accepted_at_ms
             FROM accepted_commands JOIN replay_claims USING (peer, command_id)
             WHERE peer = ?1 AND command_id = ?2", params![peer, command_id], |row| {
                 Ok(AcceptedCommand { action: row.get(0)?, target: row.get(1)?,
                     deadline_ms: row.get(2)?, accepted_at_ms: row.get(3)? })
             }
        ).optional().map_err(database)
    }

    fn record_claim(&self, peer: &str, command_id: &str, deadline_ms: i64, now_ms: i64,
                    action: Option<(&str, &str)>) -> io::Result<()> {
        if peer.is_empty() || peer.len() > 128 || command_id.is_empty() || command_id.len() > 128
            || deadline_ms <= now_ms || now_ms < 0
            || deadline_ms.saturating_sub(now_ms) > 300_000
            || action.is_some_and(|(name, target)| {
                name.is_empty() || name.len() > 64 || target.is_empty() || target.len() > 256
            }) {
            return Err(invalid("invalid or expired command"));
        }
        let mut db = self.db.lock().map_err(|_| io::Error::other("replay mutex poisoned"))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database)?;
        let last_seen: Option<i64> = tx.query_row(
            "SELECT last_seen_ms FROM replay_clock WHERE singleton = 1", [], |row| row.get(0)
        ).optional().map_err(database)?;
        if last_seen.is_some_and(|previous| now_ms < previous) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "clock rollback detected"));
        }
        tx.execute("INSERT INTO replay_clock(singleton, last_seen_ms) VALUES (1, ?1) \
                    ON CONFLICT(singleton) DO UPDATE SET last_seen_ms = excluded.last_seen_ms",
                    params![now_ms]).map_err(database)?;
        // Retain expired IDs as tombstones. Automatic deletion would allow
        // a previously accepted ID to be replayed with a new deadline.
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM replay_claims", [], |row| row.get(0))
            .map_err(database)?;
        if count >= self.capacity {
            // Preserve tombstones and distinguish a duplicate from exhausted capacity.
            let existing: Option<i64> = tx.query_row(
                "SELECT 1 FROM replay_claims WHERE peer = ?1 AND command_id = ?2",
                params![peer, command_id], |row| row.get(0)
            ).optional().map_err(database)?;
            let reason = if existing.is_some() { "duplicate command" } else { "replay ledger full" };
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
        }
        match tx.execute(
            "INSERT INTO replay_claims (peer, command_id, deadline_ms) VALUES (?1, ?2, ?3)",
            params![peer, command_id, deadline_ms]
        ) {
            Ok(_) => {
                if let Some((action, target)) = action {
                    tx.execute(
                        "INSERT INTO accepted_commands (peer, command_id, action, target, accepted_at_ms)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![peer, command_id, action, target, now_ms]
                    ).map_err(database)?;
                }
                tx.commit().map_err(database)
            },
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == ErrorCode::ConstraintViolation =>
            {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "duplicate command"))
            }
            Err(e) => Err(database(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[test]
    fn accepted_metadata_is_atomic_with_replay_admission() {
        let ledger = ReplayLedger::open(Path::new(":memory:"), 3).unwrap();
        ledger.claim("peer", "historical", 500, 1).unwrap();
        assert!(ledger.accepted_command("peer", "historical").unwrap().is_none());
        assert!(ledger.accept_simulated_command("peer", "historical", 500, 2, "inspect", "sim").is_err());

        ledger.db.lock().unwrap().execute_batch(
            "CREATE TRIGGER fail_record BEFORE INSERT ON accepted_commands
             BEGIN SELECT RAISE(ABORT, 'write failed'); END;"
        ).unwrap();
        assert!(ledger.accept_simulated_command("peer", "new", 500, 10, "inspect", "sim").is_err());
        ledger.db.lock().unwrap().execute_batch("DROP TRIGGER fail_record").unwrap();
        ledger.accept_simulated_command("peer", "new", 500, 2, "inspect", "sim").unwrap();
        let record = ledger.accepted_command("peer", "new").unwrap().unwrap();
        assert_eq!(record.accepted_at_ms, 2);
        assert_eq!(record.action, "inspect");
    }
    #[test]
    fn restart_duplicate_and_expiry() {
        let path = std::env::temp_dir().join(format!("mpcc-replay-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let ledger = ReplayLedger::open(&path, 2).unwrap();
            ledger.claim("peer-a", "1", 2000, 1000).unwrap();
            assert!(ledger.claim("peer-a", "1", 2000, 1000).is_err());
            ledger.claim("peer-b", "1", 2000, 1000).unwrap();
            assert!(ledger.claim("peer-a", "2", 2000, 1000).is_err());
        }
        {
            let ledger = ReplayLedger::open(&path, 2).unwrap();
            assert!(ledger.claim("peer-a", "1", 2000, 1000).is_err());
            assert!(ledger.claim("peer-a", "2", 3000, 2500).is_err());
        }
        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn rollback_denied_across_restart() {
        let path = std::env::temp_dir().join(format!("mpcc-clock-{}-{}.sqlite",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        {
            let ledger = ReplayLedger::open(&path, 10).unwrap();
            ledger.claim("peer", "first", 5000, 2000).unwrap();
            assert!(ledger.claim("peer", "rollback", 5000, 1999).is_err());
        }
        {
            let ledger = ReplayLedger::open(&path, 10).unwrap();
            assert!(ledger.claim("peer", "rollback-after-restart", 5000, 1999).is_err());
            ledger.claim("peer", "forward", 5000, 2001).unwrap();
        }
        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn failed_claim_does_not_advance_clock() {
        let path = std::env::temp_dir().join(format!("mpcc-failed-clock-{}-{}.sqlite",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let ledger = ReplayLedger::open(&path, 1).unwrap();
        ledger.claim("peer", "one", 5000, 1000).unwrap();
        assert!(ledger.claim("peer", "two", 5000, 3000).is_err());
        // The failed transaction rolls back the high-water mark update.
        assert!(ledger.claim("peer", "two", 5000, 2000).is_err());
        drop(ledger);
        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn expired_id_cannot_be_reused_with_fresh_deadline() {
        let path = std::env::temp_dir().join(format!("mpcc-tombstone-{}-{}.sqlite",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        {
            let ledger = ReplayLedger::open(&path, 2).unwrap();
            ledger.claim("peer", "stable-id", 2000, 1000).unwrap();
        }
        {
            let ledger = ReplayLedger::open(&path, 2).unwrap();
            assert!(ledger.claim("peer", "stable-id", 4000, 3000).is_err());
            ledger.claim("peer", "fresh-id", 4000, 3000).unwrap();
            assert!(ledger.claim("peer", "third-id", 5000, 3000).is_err());
        }
        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn independent_database_connections_cannot_claim_same_id() {
        let path = std::env::temp_dir().join(format!("mpcc-multiprocess-{}-{}.sqlite",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let a = ReplayLedger::open(&path, 10).unwrap();
        let b = ReplayLedger::open(&path, 10).unwrap();
        a.claim("same-peer", "same-id", 5000, 1000).unwrap();
        assert!(b.claim("same-peer", "same-id", 6000, 1001).is_err());
        b.claim("different-peer", "same-id", 6000, 1001).unwrap();
        drop(a);
        drop(b);
        let _ = std::fs::remove_file(path);
    }
    #[test]
    fn concurrent_duplicate_only_one_claim() {
        let path = std::env::temp_dir().join(format!("mpcc-concurrent-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let ledger = Arc::new(ReplayLedger::open(&path, 100).unwrap());
        let handles: Vec<_> = (0..12).map(|_| {
            let ledger = Arc::clone(&ledger);
            std::thread::spawn(move || ledger.claim("peer", "same", 2000, 1000).is_ok())
        }).collect();
        assert_eq!(handles.into_iter().map(|h| h.join().unwrap()).filter(|claimed| *claimed).count(), 1);
        drop(ledger);
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod admission_boundary_tests {
    use super::*;
    #[test]
    fn duplicate_remains_distinct_when_ledger_is_full() {
        let ledger = ReplayLedger::open(Path::new(":memory:"), 1).unwrap();
        ledger.claim("peer", "original", 5000, 1000).unwrap();
        let duplicate = ledger.claim("peer", "original", 6000, 1001).unwrap_err();
        assert!(duplicate.to_string().contains("duplicate command"));
        let full = ledger.claim("peer", "new", 6000, 1001).unwrap_err();
        assert!(full.to_string().contains("replay ledger full"));
    }
}

#[cfg(test)]
mod recovery_regression_tests {
    use super::*;
    #[test]
    fn rejected_metadata_write_does_not_consume_replay_id() {
        let ledger = ReplayLedger::open(Path::new(":memory:"), 1).unwrap();
        ledger.db.lock().unwrap().execute_batch(
            "CREATE TRIGGER deny_metadata BEFORE INSERT ON accepted_commands
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;"
        ).unwrap();
        assert!(ledger.accept_simulated_command("peer", "id", 5000, 1000, "inspect", "sim").is_err());
        ledger.db.lock().unwrap().execute_batch("DROP TRIGGER deny_metadata").unwrap();
        ledger.accept_simulated_command("peer", "id", 5000, 1000, "inspect", "sim").unwrap();
        assert!(ledger.accepted_command("peer", "id").unwrap().is_some());
    }

    #[test]
    fn invalid_claims_fail_closed_without_consuming_capacity() {
        let ledger = ReplayLedger::open(Path::new(":memory:"), 1).unwrap();
        for (peer, id, deadline, now) in [
            ("", "id", 5000, 1000),
            ("peer", "", 5000, 1000),
            ("peer", "id", 1000, 1000),
            ("peer", "id", 5000, -1),
        ] {
            assert!(ledger.claim(peer, id, deadline, now).is_err());
        }
        assert!(ledger.claim("peer", &"x".repeat(129), 5000, 1000).is_err());
        ledger.claim("peer", "valid", 5000, 1000).unwrap();
    }

    #[test]
    fn reopen_preserves_accepted_metadata_and_replay_tombstone() {
        let path = std::env::temp_dir().join(format!(
            "mpcc-recovery-{}-{}.sqlite", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        {
            let ledger = ReplayLedger::open(&path, 2).unwrap();
            ledger.accept_simulated_command("peer", "stable", 2000, 1000, "inspect", "sim").unwrap();
        }
        {
            let ledger = ReplayLedger::open(&path, 2).unwrap();
            let accepted = ledger.accepted_command("peer", "stable").unwrap().unwrap();
            assert_eq!(accepted.action, "inspect");
            assert_eq!(accepted.target, "sim");
            assert_eq!(accepted.accepted_at_ms, 1000);
            assert!(ledger.claim("peer", "stable", 4000, 3000).is_err());
        }
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod deadline_policy_tests {
    use super::*;
    #[test]
    fn rejects_excessive_future_deadline() {
        let ledger = ReplayLedger::open(Path::new(":memory:"), 2).unwrap();
        assert!(ledger.claim("peer", "too-long", 300_002, 1).is_err());
        ledger.claim("peer", "bounded", 300_001, 1).unwrap();
    }
}

#[cfg(test)]
mod bounded_input_tests {
    use super::*;
    #[test]
    fn rejects_oversized_peer_and_action_metadata_before_transaction() {
        let ledger = ReplayLedger::open(Path::new(":memory:"), 1).unwrap();
        assert!(ledger.claim(&"p".repeat(129), "id", 5000, 1000).is_err());
        assert!(ledger.accept_simulated_command("peer", "id", 5000, 1000, "", "sim").is_err());
        assert!(ledger.accept_simulated_command("peer", "id", 5000, 1000, "inspect", "").is_err());
        assert!(ledger.accept_simulated_command("peer", "id", 5000, 1000, &"a".repeat(65), "sim").is_err());
        assert!(ledger.accept_simulated_command("peer", "id", 5000, 1000, "inspect", &"t".repeat(257)).is_err());
        ledger.accept_simulated_command("peer", "id", 5000, 1000, "inspect", "sim").unwrap();
    }
}
