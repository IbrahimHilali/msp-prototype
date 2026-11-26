//! Durability settings shared by every SQLite store (replay ledger, command
//! ledger, MSP high-water marks). Python uses the same settings
//! (`physical_protocols.storage`).
//!
//! SQLite's default `synchronous=FULL` in rollback-journal mode does not fsync
//! the directory after deleting the journal, and deleting the journal is what
//! commits a transaction. A power cut just after a commit can therefore bring
//! the journal back and roll back a transaction that was already acknowledged,
//! which would resurrect a used command ID, undo a clock high-water mark or
//! forget an observation sequence. `synchronous=EXTRA` adds the directory
//! fsync. Found by the power-loss fault injector in `rust/fuzz`.
use rusqlite::Connection;

/// `PRAGMA synchronous` value for EXTRA.
pub const SYNCHRONOUS_EXTRA: i64 = 3;

/// Apply and verify the durability settings; fails closed if SQLite refuses them.
pub fn harden(db: &Connection) -> rusqlite::Result<bool> {
    db.execute_batch("PRAGMA synchronous = EXTRA")?;
    let level: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    Ok(level == SYNCHRONOUS_EXTRA)
}
