//! Power-loss fault injection for the durable MRP command ledger.
//!
//! A workload runs against [`CommandLedger`] on the recording VFS. Every
//! operation's committed database state is snapshotted, then the run is cut
//! at every (or a chosen) point in the I/O log and the surviving disk image
//! is reopened. Checked properties:
//!
//! 1. The image always opens (SQLite recovery never leaves it unreadable).
//! 2. Atomicity and durability: the recovered rows and clock equal the state
//!    after the last acknowledged operation, or after the one in flight.
//!    Nothing acknowledged is lost, nothing is half-applied.
//! 3. Recovery semantics: reopening with `CommandLedger::open` turns `running`
//!    into `failed`, expires overdue commands, and changes nothing else.
use crate::simvfs::{self, Chooser, Event};
use mpcc_quic::lifecycle::CommandLedger;
use rusqlite::{types::Value, Connection, OpenFlags};
use std::{collections::BTreeMap, path::Path};

pub const START_MS: i64 = 1_000_000;
pub const CAPACITY: i64 = 6;
const PEERS: [&str; 2] = ["peer-a", "peer-b"];

#[derive(Clone, Copy, Debug)]
pub enum OpKind { Submit, Status, Cancel, Run, Succeed, Fail, Restart }

#[derive(Clone, Copy, Debug)]
pub struct Op { pub kind: OpKind, pub peer: usize, pub id: u8, pub advance_ms: i64, pub lifetime_ms: i64 }

/// Three bytes per operation; any byte string decodes to a valid workload.
pub fn decode_ops(data: &[u8]) -> Vec<Op> {
    data.as_chunks::<3>().0.iter().map(|c| Op {
        kind: match c[0] % 8 {
            0 | 1 => OpKind::Submit, 2 => OpKind::Status, 3 => OpKind::Cancel,
            4 => OpKind::Run, 5 => OpKind::Succeed, 6 => OpKind::Fail, _ => OpKind::Restart,
        },
        peer: (c[1] & 1) as usize,
        id: (c[1] >> 1) % 6,
        advance_ms: (c[0] >> 3) as i64 * 997,
        lifetime_ms: c[2] as i64 * 1200 + 1,
    }).collect()
}

/// Rows of `mrp_commands` (every column, as SQLite stores it) plus the clock.
#[derive(Clone, Debug, PartialEq)]
pub struct Dump { pub rows: Vec<Vec<Value>>, pub clock: Option<Value> }

impl Dump {
    pub fn empty() -> Self { Dump { rows: Vec::new(), clock: None } }

    /// What `CommandLedger::open(.., now)` must turn this state into.
    pub fn recovered(&self, now: i64) -> Self {
        let rows = self.rows.iter().map(|row| {
            let mut row = row.clone();
            let state = match &row[5] { Value::Text(s) => s.clone(), _ => String::new() };
            let deadline = match row[4] { Value::Integer(d) => d, _ => i64::MAX };
            let terminal = matches!(state.as_str(), "succeeded" | "failed" | "cancelled" | "expired");
            let next = if !terminal && now >= deadline { Some("expired") }
                       else if state == "running" { Some("failed") } else { None };
            if let Some(next) = next {
                row[5] = Value::Text(next.into());
                row[7] = Value::Integer(now);
            }
            row
        }).collect();
        Dump { rows, clock: Some(Value::Integer(now)) }
    }
}

fn read_dump(db: &Connection) -> rusqlite::Result<Dump> {
    let has_table: bool = db.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'mrp_commands'", [], |r| r.get::<_, i64>(0))? > 0;
    if !has_table { return Ok(Dump::empty()); }
    let mut stmt = db.prepare("SELECT peer, command_id, action, target, deadline_ms, state, \
                               accepted_at_ms, updated_at_ms FROM mrp_commands ORDER BY peer, command_id")?;
    let rows = stmt.query_map([], |r| (0..8).map(|i| r.get::<_, Value>(i)).collect())?
        .collect::<rusqlite::Result<Vec<Vec<Value>>>>()?;
    let has_clock: bool = db.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'mrp_clock'", [], |r| r.get::<_, i64>(0))? > 0;
    let clock = if !has_clock { None } else {
        db.query_row("SELECT last_seen_ms FROM mrp_clock WHERE singleton = 1", [], |r| r.get(0))
            .map(Some).or_else(|e| if e == rusqlite::Error::QueryReturnedNoRows { Ok(None) } else { Err(e) })?
    };
    Ok(Dump { rows, clock })
}

/// Dump through the simulated VFS. Opening a crash image runs SQLite's
/// hot-journal rollback, exactly as any later open would.
pub fn dump(path: &str) -> Result<Dump, String> {
    let volume = path.trim_start_matches('/').split('/').next().unwrap_or_default();
    if !simvfs::files(volume).contains_key(path) { return Ok(Dump::empty()); }
    let db = Connection::open_with_flags(simvfs::uri(path),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI)
        .map_err(|e| format!("open failed: {e}"))?;
    let check: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    if check != "ok" { return Err(format!("integrity check: {check}")); }
    read_dump(&db).map_err(|e| format!("dump failed: {e}"))
}

pub struct Recorded {
    pub path: String,
    pub log: Vec<Event>,
    /// `snapshots[0]` is the state before the ledger was first opened;
    /// `snapshots[i + 1]` is the committed state after operation `i` returned.
    pub snapshots: Vec<Dump>,
    pub final_ms: i64,
}

/// Run `ops` against a fresh ledger in `volume`, recording all I/O.
pub fn record(volume: &str, ops: &[Op]) -> Recorded {
    simvfs::register();
    simvfs::reset(volume);
    let path = format!("/{volume}/ledger.db");
    let open = |now| CommandLedger::open(Path::new(&simvfs::uri(&path)), CAPACITY, now);
    let mut snapshots = vec![Dump::empty()];
    let mut now = START_MS;
    let mut ledger = Some(open(now).expect("fresh ledger opens"));
    snapshots.push(dump(&path).expect("live dump"));
    simvfs::mark(volume, 0);
    for (n, op) in ops.iter().enumerate() {
        now += op.advance_ms;
        let id = format!("cmd-{}", op.id);
        let peer = PEERS[op.peer];
        let l = ledger.as_ref().expect("ledger open");
        use mpcc_quic::lifecycle::CommandState as S;
        let _ = match op.kind {
            OpKind::Submit => l.submit(peer, &id, "inspect", "sim-room", now + op.lifetime_ms, now).map(|_| ()),
            OpKind::Status => l.status(peer, &id, now).map(|_| ()),
            OpKind::Cancel => l.cancel(peer, &id, now).map(|_| ()),
            OpKind::Run => l.transition(peer, &id, S::Running, now).map(|_| ()),
            OpKind::Succeed => l.transition(peer, &id, S::Succeeded, now).map(|_| ()),
            OpKind::Fail => l.transition(peer, &id, S::Failed, now).map(|_| ()),
            OpKind::Restart => {
                drop(ledger.take());
                ledger = Some(open(now).expect("clean restart opens"));
                Ok(())
            }
        };
        snapshots.push(dump(&path).expect("live dump"));
        simvfs::mark(volume, n + 1);
    }
    drop(ledger);
    Recorded { path, log: simvfs::log(volume), snapshots, final_ms: now + 1 }
}

/// Cut power just before log event `cut` and check the surviving image.
pub fn check_cut(rec: &Recorded, cut: usize, chooser: &mut dyn Chooser, scratch_volume: &str) -> Result<(), String> {
    let acked = rec.log[..cut].iter().filter(|e| matches!(e, Event::Mark(_))).count();
    // snapshots[acked] = last acknowledged state; snapshots[acked + 1] = in-flight op applied.
    let allowed = &rec.snapshots[acked..(acked + 2).min(rec.snapshots.len())];
    let from = rec.path.trim_start_matches('/').split('/').next().unwrap_or_default().to_owned();
    let image = simvfs::rebase(simvfs::crash_image(&rec.log, cut, chooser), &from, scratch_volume);
    let path = format!("/{scratch_volume}/ledger.db");
    simvfs::install(scratch_volume, image);
    let recovered = dump(&path).map_err(|e| format!("cut {cut}: image unreadable after power loss: {e}"))?;
    let Some(base) = allowed.iter().find(|s| **s == recovered) else {
        return Err(format!(
            "cut {cut}: recovered state matches neither the last acknowledged operation ({}) nor the one in flight\n\
             recovered: {recovered:?}\nacknowledged: {:?}", acked.saturating_sub(1), allowed[0]));
    };
    let reopened = CommandLedger::open(Path::new(&simvfs::uri(&path)), CAPACITY, rec.final_ms)
        .map_err(|e| format!("cut {cut}: ledger refused to reopen a recoverable image: {e}"))?;
    drop(reopened);
    let after = dump(&path).map_err(|e| format!("cut {cut}: unreadable after recovery: {e}"))?;
    let expected = base.recovered(rec.final_ms);
    if after != expected {
        return Err(format!("cut {cut}: recovery semantics violated\nexpected: {expected:?}\nactual:   {after:?}"));
    }
    simvfs::reset(scratch_volume);
    Ok(())
}

/// Small deterministic PRNG so the stable test suite needs no extra crates.
pub struct SplitMix(pub u64);
impl SplitMix {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}
impl Chooser for SplitMix { fn next(&mut self) -> u8 { self.next_u64() as u8 } }

/// Chooser fed from fuzzer bytes; zero once exhausted (i.e. "lost").
pub struct Bytes<'a>(pub &'a [u8]);
impl Chooser for Bytes<'_> {
    fn next(&mut self) -> u8 {
        match self.0.split_first() { Some((b, rest)) => { self.0 = rest; *b } None => 0 }
    }
}

/// Map a raw rows dump to a stable textual form (for exporting images).
pub fn rows_as_strings(d: &Dump) -> Vec<Vec<String>> {
    d.rows.iter().map(|r| r.iter().map(|v| format!("{v:?}")).collect()).collect()
}

pub type Image = BTreeMap<String, Vec<u8>>;
