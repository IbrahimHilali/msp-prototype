//! Durable, certificate-scoped MRP command lifecycle (simulation only).
//!
//! Mirrors `src/physical_protocols/lifecycle_store.py` and uses the same SQLite
//! schema, so a ledger written by either implementation is readable by the
//! other. See `docs/spec/mrp-lifecycle-v0.1.md`.
//!
//! Replay admission and lifecycle state are one row written in one IMMEDIATE
//! transaction. IDs are retained as tombstones, capacity fails closed, a
//! persisted clock high-water mark rejects rollback, and an unreadable or
//! inconsistent database fails closed at open. On reopen, `running` becomes
//! `failed` (outcome unknown) and overdue non-terminal commands become `expired`.
use std::{io, path::Path, sync::Mutex};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub const MAX_COMMAND_LIFETIME_MS: i64 = 300_000;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_PEER_BYTES: usize = 128;
pub const MAX_ACTION_BYTES: usize = 64;
pub const MAX_TARGET_BYTES: usize = 256;
pub const MAX_ENVELOPE_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandState { Pending, Accepted, Running, Succeeded, Failed, Cancelled, Expired }

impl CommandState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending", Self::Accepted => "accepted", Self::Running => "running",
            Self::Succeeded => "succeeded", Self::Failed => "failed",
            Self::Cancelled => "cancelled", Self::Expired => "expired",
        }
    }
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Self::Pending, "accepted" => Self::Accepted, "running" => Self::Running,
            "succeeded" => Self::Succeeded, "failed" => Self::Failed,
            "cancelled" => Self::Cancelled, "expired" => Self::Expired,
            _ => return None,
        })
    }
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled | Self::Expired)
    }
    /// Same transition table as `command_lifecycle.py`.
    pub fn may_become(self, next: Self) -> bool {
        use CommandState::*;
        matches!((self, next),
            (Pending, Accepted | Cancelled | Expired)
            | (Accepted, Running | Cancelled | Expired)
            | (Running, Succeeded | Failed | Cancelled | Expired))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRecord {
    pub peer: String,
    pub command_id: String,
    pub action: String,
    pub target: String,
    pub deadline_ms: i64,
    pub state: CommandState,
    pub accepted_at_ms: i64,
    pub updated_at_ms: i64,
}

impl CommandRecord {
    /// Reply payload: byte-identical to the Python reference.
    pub fn reply_payload(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "command_id": self.command_id, "state": self.state.as_str()
        })).expect("serializable reply")
    }
}

fn rejected(message: &str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, message.to_owned()) }
fn corrupted(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message.to_owned()) }
fn database(error: rusqlite::Error) -> io::Error { io::Error::other(format!("lifecycle database error: {error}")) }

fn valid_text(value: &str, limit: usize) -> bool { !value.is_empty() && value.len() <= limit }

const SELECT: &str = "SELECT peer, command_id, action, target, deadline_ms, state, accepted_at_ms, \
                      updated_at_ms FROM mrp_commands";

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<(CommandRecord, Option<String>)> {
    let state_text: String = row.get(5)?;
    let state = CommandState::parse(&state_text);
    let record = CommandRecord {
        peer: row.get(0)?, command_id: row.get(1)?, action: row.get(2)?, target: row.get(3)?,
        deadline_ms: row.get(4)?, state: state.unwrap_or(CommandState::Failed),
        accepted_at_ms: row.get(6)?, updated_at_ms: row.get(7)?,
    };
    Ok((record, if state.is_none() { Some(state_text) } else { None }))
}

fn checked((record, bad_state): (CommandRecord, Option<String>)) -> io::Result<CommandRecord> {
    if bad_state.is_some() { return Err(corrupted("unknown persisted command state")); }
    if record.deadline_ms < 0 || record.accepted_at_ms < 0 || record.updated_at_ms < 0 {
        return Err(corrupted("invalid persisted timestamps"));
    }
    Ok(record)
}

pub struct CommandLedger { db: Mutex<Connection>, capacity: i64 }

impl CommandLedger {
    pub fn open(path: &Path, capacity: i64, now_ms: i64) -> io::Result<Self> {
        if capacity <= 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "capacity must be positive")); }
        if now_ms < 0 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid clock")); }
        let db = Connection::open(path).map_err(database)?;
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(database)?;
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|_| corrupted("ledger unreadable"))?;
        if integrity != "ok" { return Err(corrupted("ledger integrity check failed")); }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS mrp_commands (
                peer TEXT NOT NULL, command_id TEXT NOT NULL,
                action TEXT NOT NULL, target TEXT NOT NULL,
                deadline_ms INTEGER NOT NULL, state TEXT NOT NULL,
                accepted_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY(peer, command_id));
             CREATE TABLE IF NOT EXISTS mrp_clock (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                last_seen_ms INTEGER NOT NULL);"
        ).map_err(|_| corrupted("ledger unreadable"))?;
        let ledger = Self { db: Mutex::new(db), capacity };
        ledger.recover(now_ms)?;
        Ok(ledger)
    }

    fn transaction<T>(&self, now_ms: i64,
                      body: impl FnOnce(&rusqlite::Transaction<'_>) -> io::Result<T>) -> io::Result<T> {
        if now_ms < 0 { return Err(rejected("invalid clock")); }
        let mut db = self.db.lock().map_err(|_| io::Error::other("lifecycle mutex poisoned"))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(database)?;
        let last: Option<i64> = tx.query_row("SELECT last_seen_ms FROM mrp_clock WHERE singleton = 1",
                                             [], |r| r.get(0)).optional().map_err(database)?;
        if last.is_some_and(|previous| now_ms < previous) { return Err(rejected("clock rollback detected")); }
        tx.execute("INSERT INTO mrp_clock(singleton, last_seen_ms) VALUES (1, ?1) \
                    ON CONFLICT(singleton) DO UPDATE SET last_seen_ms = excluded.last_seen_ms",
                   params![now_ms]).map_err(database)?;
        let result = body(&tx)?;
        tx.commit().map_err(database)?;
        Ok(result)
    }

    fn load(tx: &rusqlite::Transaction<'_>, peer: &str, command_id: &str) -> io::Result<Option<CommandRecord>> {
        tx.query_row(&format!("{SELECT} WHERE peer = ?1 AND command_id = ?2"),
                     params![peer, command_id], row_to_record)
            .optional().map_err(database)?.map(checked).transpose()
    }

    fn store(tx: &rusqlite::Transaction<'_>, mut record: CommandRecord, state: CommandState,
             now_ms: i64) -> io::Result<CommandRecord> {
        tx.execute("UPDATE mrp_commands SET state = ?1, updated_at_ms = ?2 WHERE peer = ?3 AND command_id = ?4",
                   params![state.as_str(), now_ms, record.peer, record.command_id]).map_err(database)?;
        record.state = state;
        record.updated_at_ms = now_ms;
        Ok(record)
    }

    fn expire_if_due(tx: &rusqlite::Transaction<'_>, record: CommandRecord, now_ms: i64) -> io::Result<CommandRecord> {
        if !record.state.is_terminal() && now_ms >= record.deadline_ms {
            return Self::store(tx, record, CommandState::Expired, now_ms);
        }
        Ok(record)
    }

    fn recover(&self, now_ms: i64) -> io::Result<()> {
        self.transaction(now_ms, |tx| {
            let rows: Vec<_> = {
                let mut stmt = tx.prepare(SELECT).map_err(database)?;
                let mapped = stmt.query_map([], row_to_record).map_err(database)?;
                mapped.collect::<Result<_, _>>().map_err(database)?
            };
            for row in rows {
                let record = Self::expire_if_due(tx, checked(row)?, now_ms)?;
                if record.state == CommandState::Running {
                    // Outcome unknown after an interruption: never report success.
                    Self::store(tx, record, CommandState::Failed, now_ms)?;
                }
            }
            Ok(())
        })
    }

    /// Atomically claim the ID and record the command as `accepted`.
    pub fn submit(&self, peer: &str, command_id: &str, action: &str, target: &str,
                  deadline_ms: i64, now_ms: i64) -> io::Result<CommandRecord> {
        if !(valid_text(peer, MAX_PEER_BYTES) && valid_text(command_id, MAX_ID_BYTES)
            && valid_text(action, MAX_ACTION_BYTES) && valid_text(target, MAX_TARGET_BYTES))
            || now_ms < 0 || deadline_ms <= now_ms
            || deadline_ms - now_ms > MAX_COMMAND_LIFETIME_MS {
            return Err(rejected("invalid or expired command"));
        }
        self.transaction(now_ms, |tx| {
            if Self::load(tx, peer, command_id)?.is_some() { return Err(rejected("duplicate command")); }
            let count: i64 = tx.query_row("SELECT COUNT(*) FROM mrp_commands", [], |r| r.get(0))
                .map_err(database)?;
            if count >= self.capacity { return Err(rejected("ledger capacity exhausted")); }
            tx.execute("INSERT INTO mrp_commands(peer, command_id, action, target, deadline_ms, state, \
                        accepted_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                       params![peer, command_id, action, target, deadline_ms,
                               CommandState::Accepted.as_str(), now_ms]).map_err(database)?;
            Self::load(tx, peer, command_id)?.ok_or_else(|| io::Error::other("insert vanished"))
        })
    }

    /// The caller's own command; another peer's command is indistinguishable from a missing one.
    pub fn status(&self, peer: &str, command_id: &str, now_ms: i64) -> io::Result<CommandRecord> {
        self.transaction(now_ms, |tx| {
            let record = Self::load(tx, peer, command_id)?.ok_or_else(|| rejected("unknown command"))?;
            Self::expire_if_due(tx, record, now_ms)
        })
    }

    pub fn transition(&self, peer: &str, command_id: &str, next: CommandState,
                      now_ms: i64) -> io::Result<CommandRecord> {
        let result = self.transaction(now_ms, |tx| {
            let record = Self::load(tx, peer, command_id)?.ok_or_else(|| rejected("unknown command"))?;
            let record = Self::expire_if_due(tx, record, now_ms)?;
            if !record.state.may_become(next)
                || (now_ms >= record.deadline_ms && next != CommandState::Expired) {
                return Err(rejected("transition rejected"));
            }
            Self::store(tx, record, next, now_ms)
        });
        if result.is_err() {
            // An expiry discovered during a rejected transition must still persist.
            let _ = self.status(peer, command_id, now_ms);
        }
        result
    }

    pub fn cancel(&self, peer: &str, command_id: &str, now_ms: i64) -> io::Result<CommandRecord> {
        self.transition(peer, command_id, CommandState::Cancelled, now_ms)
    }
}

/// A validated lifecycle request envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    Submit { command_id: String, deadline_ms: i64, action: String, target: String },
    Status { command_id: String },
    Cancel { command_id: String },
}

impl Envelope {
    /// Canonical JSON array used by the Python/Rust differential conformance suite.
    pub fn canonical(&self) -> serde_json::Value {
        match self {
            Self::Submit { command_id, deadline_ms, action, target } =>
                serde_json::json!(["submit", command_id, deadline_ms, action, target]),
            Self::Status { command_id } => serde_json::json!(["status", command_id]),
            Self::Cancel { command_id } => serde_json::json!(["cancel", command_id]),
        }
    }
}

/// JSON value that rejects duplicate object keys at any depth, so a payload can
/// never be read differently by two parsers (last-wins vs first-wins).
struct UniqueKeys(serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("JSON") }
            fn visit_bool<E>(self, v: bool) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_i64<E>(self, v: i64) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_u64<E>(self, v: u64) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_f64<E>(self, v: f64) -> Result<UniqueKeys, E> {
                Ok(UniqueKeys(serde_json::Number::from_f64(v).map_or(serde_json::Value::Null, Into::into)))
            }
            fn visit_str<E>(self, v: &str) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_string<E>(self, v: String) -> Result<UniqueKeys, E> { Ok(UniqueKeys(v.into())) }
            fn visit_unit<E>(self) -> Result<UniqueKeys, E> { Ok(UniqueKeys(serde_json::Value::Null)) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<UniqueKeys, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueKeys(item)) = seq.next_element()? { items.push(item); }
                Ok(UniqueKeys(items.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
                let mut out = serde_json::Map::new();
                while let Some((key, UniqueKeys(value))) = map.next_entry::<String, UniqueKeys>()? {
                    if out.insert(key, value).is_some() { return Err(A::Error::custom("duplicate key")); }
                }
                Ok(UniqueKeys(out.into()))
            }
        }
        d.deserialize_any(V)
    }
}

/// Strict envelope parser; identical acceptance to `lifecycle_server.parse_envelope`.
pub fn parse_envelope(payload: &[u8]) -> io::Result<Envelope> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_owned());
    if payload.len() > MAX_ENVELOPE_BYTES { return Err(bad("envelope too large")); }
    let UniqueKeys(value) = serde_json::from_slice(payload).map_err(|_| bad("malformed envelope"))?;
    let obj = value.as_object().ok_or_else(|| bad("object required"))?;
    let op = obj.get("op").and_then(|v| v.as_str()).ok_or_else(|| bad("op required"))?;
    let expected: &[&str] = match op {
        "submit" => &["action", "command_id", "deadline_ms", "op"],
        "status" | "cancel" => &["command_id", "op"],
        _ => return Err(bad("unknown op")),
    };
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != expected { return Err(bad("invalid envelope fields")); }
    let command_id = obj["command_id"].as_str().ok_or_else(|| bad("invalid command id"))?;
    if !valid_text(command_id, MAX_ID_BYTES) { return Err(bad("invalid command id")); }
    let command_id = command_id.to_owned();
    Ok(match op {
        "status" => Envelope::Status { command_id },
        "cancel" => Envelope::Cancel { command_id },
        _ => {
            let deadline_ms = match &obj["deadline_ms"] {
                serde_json::Value::Number(n) if n.is_i64() || n.is_u64() =>
                    n.as_i64().filter(|v| *v >= 0).ok_or_else(|| bad("deadline out of range"))?,
                _ => return Err(bad("integer deadline required")),
            };
            let action = obj["action"].as_object().ok_or_else(|| bad("invalid action fields"))?;
            let mut action_keys: Vec<&str> = action.keys().map(String::as_str).collect();
            action_keys.sort_unstable();
            if action_keys != ["name", "target"] { return Err(bad("invalid action fields")); }
            let name = action["name"].as_str().ok_or_else(|| bad("unsupported action"))?;
            let target = action["target"].as_str().ok_or_else(|| bad("unsupported action"))?;
            if !matches!(name, "inspect" | "stop") || !valid_text(target, MAX_TARGET_BYTES) {
                return Err(bad("unsupported action"));
            }
            Envelope::Submit { command_id, deadline_ms, action: name.to_owned(), target: target.to_owned() }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 1_000_000;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mpcc-lifecycle-{tag}-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()))
    }

    fn submit(l: &CommandLedger, id: &str, deadline: i64, now: i64) -> io::Result<CommandRecord> {
        l.submit("peer-a", id, "inspect", "sim-room", deadline, now)
    }

    #[test]
    fn full_success_path_and_terminal_immutability() {
        let l = CommandLedger::open(Path::new(":memory:"), 3, NOW).unwrap();
        assert_eq!(submit(&l, "c", NOW + 60_000, NOW).unwrap().state, CommandState::Accepted);
        assert!(submit(&l, "c", NOW + 60_000, NOW).is_err());
        l.transition("peer-a", "c", CommandState::Running, NOW + 1).unwrap();
        l.transition("peer-a", "c", CommandState::Succeeded, NOW + 2).unwrap();
        assert!(l.cancel("peer-a", "c", NOW + 3).is_err());
        assert_eq!(l.status("peer-a", "c", NOW + 3).unwrap().state, CommandState::Succeeded);
    }

    #[test]
    fn peers_are_isolated() {
        let l = CommandLedger::open(Path::new(":memory:"), 3, NOW).unwrap();
        submit(&l, "c", NOW + 60_000, NOW).unwrap();
        assert!(l.status("peer-b", "c", NOW).is_err());
        assert!(l.cancel("peer-b", "c", NOW).is_err());
        l.submit("peer-b", "c", "inspect", "sim-room", NOW + 60_000, NOW).unwrap();
    }

    #[test]
    fn deadline_bounds_and_tombstones() {
        let l = CommandLedger::open(Path::new(":memory:"), 3, NOW).unwrap();
        for d in [NOW, NOW - 1, NOW + MAX_COMMAND_LIFETIME_MS + 1] {
            assert!(submit(&l, "x", d, NOW).is_err());
        }
        submit(&l, "x", NOW + 10, NOW).unwrap();
        assert_eq!(l.status("peer-a", "x", NOW + 10).unwrap().state, CommandState::Expired);
        assert!(submit(&l, "x", NOW + 60_000, NOW + 100).is_err());
        assert!(l.cancel("peer-a", "x", NOW + 101).is_err());
    }

    #[test]
    fn capacity_and_clock_rollback_fail_closed() {
        let path = temp_path("cap");
        {
            let l = CommandLedger::open(&path, 2, NOW).unwrap();
            submit(&l, "1", NOW + 10, NOW).unwrap();
            submit(&l, "2", NOW + 600, NOW + 500).unwrap();
            assert!(submit(&l, "3", NOW + 60_000, NOW + 1000).is_err());
            assert!(submit(&l, "4", NOW + 60_000, NOW + 400).is_err());
        }
        assert!(CommandLedger::open(&path, 2, NOW + 100).is_err());
        CommandLedger::open(&path, 2, NOW + 2000).unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn restart_keeps_accepted_fails_running_expires_overdue() {
        let path = temp_path("restart");
        {
            let l = CommandLedger::open(&path, 10, NOW).unwrap();
            submit(&l, "queued", NOW + 60_000, NOW).unwrap();
            submit(&l, "active", NOW + 60_000, NOW).unwrap();
            submit(&l, "short", NOW + 10, NOW).unwrap();
            l.transition("peer-a", "active", CommandState::Running, NOW + 1).unwrap();
        }
        let l = CommandLedger::open(&path, 10, NOW + 20).unwrap();
        assert_eq!(l.status("peer-a", "queued", NOW + 20).unwrap().state, CommandState::Accepted);
        assert_eq!(l.status("peer-a", "active", NOW + 20).unwrap().state, CommandState::Failed);
        assert_eq!(l.status("peer-a", "short", NOW + 20).unwrap().state, CommandState::Expired);
        assert_eq!(l.cancel("peer-a", "queued", NOW + 21).unwrap().state, CommandState::Cancelled);
        drop(l);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn corrupted_state_and_garbage_files_fail_closed() {
        let path = temp_path("corrupt");
        {
            let l = CommandLedger::open(&path, 10, NOW).unwrap();
            submit(&l, "c", NOW + 60_000, NOW).unwrap();
        }
        Connection::open(&path).unwrap()
            .execute("UPDATE mrp_commands SET state = 'teleporting'", []).unwrap();
        assert_eq!(CommandLedger::open(&path, 10, NOW + 1).err().unwrap().kind(), io::ErrorKind::InvalidData);
        std::fs::write(&path, b"not a sqlite database".repeat(100)).unwrap();
        assert!(CommandLedger::open(&path, 10, NOW + 1).is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn transition_table_matches_reference() {
        use CommandState::*;
        let all = [Pending, Accepted, Running, Succeeded, Failed, Cancelled, Expired];
        let allowed = all.iter().flat_map(|a| all.iter().map(move |b| (*a, *b)))
            .filter(|(a, b)| a.may_become(*b)).count();
        assert_eq!(allowed, 10);
        for s in all { assert_eq!(CommandState::parse(s.as_str()), Some(s)); }
        for s in [Succeeded, Failed, Cancelled, Expired] {
            assert!(all.iter().all(|n| !s.may_become(*n)));
        }
    }

    #[test]
    fn envelope_parser_is_strict() {
        let ok = parse_envelope(br#"{"op":"submit","command_id":"a","deadline_ms":5,"action":{"name":"stop","target":"t"}}"#);
        assert_eq!(ok.unwrap().canonical(), serde_json::json!(["submit", "a", 5, "stop", "t"]));
        for bad in [
            &br#"{"op":"status","command_id":"a","x":1}"#[..],
            br#"{"op":"execute","command_id":"a"}"#,
            br#"{"op":"status","command_id":""}"#,
            br#"{"op":"submit","command_id":"a","deadline_ms":5.0,"action":{"name":"stop","target":"t"}}"#,
            br#"{"op":"submit","command_id":"a","deadline_ms":-1,"action":{"name":"stop","target":"t"}}"#,
            br#"{"op":"submit","command_id":"a","deadline_ms":true,"action":{"name":"stop","target":"t"}}"#,
            br#"{"op":"submit","command_id":"a","deadline_ms":5,"action":{"name":"move","target":"t"}}"#,
            br#"[1]"#,
            br#"{"op":"status","command_id":"a","command_id":"b"}"#,
            br#"{"op":"submit","command_id":"a","deadline_ms":5,"action":{"name":"stop","name":"inspect","target":"t"}}"#,
        ] {
            assert!(parse_envelope(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn reply_payload_is_compact_json() {
        let record = CommandRecord { peer: "p".into(), command_id: "c".into(), action: "inspect".into(),
            target: "t".into(), deadline_ms: 1, state: CommandState::Cancelled, accepted_at_ms: 0, updated_at_ms: 0 };
        assert_eq!(record.reply_payload(), br#"{"command_id":"c","state":"cancelled"}"#);
    }
}
