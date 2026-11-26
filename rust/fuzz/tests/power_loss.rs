//! Deterministic power-loss fault injection on stable Rust.
//! The `power_loss` cargo-fuzz target explores the same oracle with coverage guidance.
use mpcc_fuzz::crashcheck::{check_cut, decode_ops, record, Op, OpKind, SplitMix};
use mpcc_fuzz::simvfs::{self, Everything, Nothing};

fn op(kind: OpKind, peer: usize, id: u8, advance_ms: i64, lifetime_ms: i64) -> Op {
    Op { kind, peer, id, advance_ms, lifetime_ms }
}

/// Covers submit, run, succeed, cancel, expiry, restart (running -> failed),
/// a duplicate and a capacity rejection.
fn scripted() -> Vec<Op> {
    use OpKind::*;
    vec![
        op(Submit, 0, 0, 10, 60_000), op(Submit, 0, 1, 10, 60_000), op(Submit, 1, 0, 10, 50),
        op(Run, 0, 0, 10, 0), op(Submit, 0, 0, 10, 60_000), op(Succeed, 0, 0, 10, 0),
        op(Run, 0, 1, 10, 0), op(Cancel, 1, 0, 100, 0), op(Submit, 0, 2, 10, 60_000),
        op(Restart, 0, 0, 10, 0), op(Status, 0, 1, 10, 0), op(Submit, 1, 3, 10, 60_000),
        op(Submit, 1, 4, 10, 60_000), op(Submit, 1, 5, 10, 60_000), op(Cancel, 0, 2, 10, 0),
        op(Status, 1, 0, 10, 0),
    ]
}

/// Cut at every I/O event of the scripted workload, with the harshest
/// (nothing unsynced survives), the gentlest (everything survives: a process
/// crash) and several random torn/reordered outcomes per cut.
#[test]
fn every_cut_point_recovers_acknowledged_state() {
    let rec = record("pl-scripted", &scripted());
    assert!(rec.log.len() > 100, "workload too small: {}", rec.log.len());
    let syncs = rec.log.iter().filter(|e| matches!(e, simvfs::Event::Sync(_))).count();
    assert!(syncs > 10, "workload issued too few syncs: {syncs}");
    let mut failures = Vec::new();
    for cut in 0..=rec.log.len() {
        let mut outcomes: Vec<Box<dyn mpcc_fuzz::simvfs::Chooser>> = vec![Box::new(Nothing), Box::new(Everything)];
        for seed in 0..6u64 { outcomes.push(Box::new(SplitMix(seed * 7919 + cut as u64))); }
        for chooser in outcomes.iter_mut() {
            if let Err(e) = check_cut(&rec, cut, chooser.as_mut(), "pl-scripted-crash") {
                failures.push(e);
            }
        }
    }
    assert!(failures.is_empty(), "{} power-loss violations; first:\n{}", failures.len(), failures[0]);
}

/// Random workloads, random cut points, random survival of unsynced writes.
#[test]
fn random_workloads_survive_random_power_cuts() {
    let mut rng = SplitMix(0x4D52_5021);
    for round in 0..40 {
        let bytes: Vec<u8> = (0..3 * 18).map(|_| rng.next_u64() as u8).collect();
        let rec = record("pl-random", &decode_ops(&bytes));
        for _ in 0..25 {
            let cut = (rng.next_u64() as usize) % (rec.log.len() + 1);
            let mut chooser = SplitMix(rng.next_u64());
            check_cut(&rec, cut, &mut chooser, "pl-random-crash")
                .unwrap_or_else(|e| panic!("round {round}: {e}"));
        }
    }
}

/// The simulator must be able to catch a real durability bug: with SQLite's
/// default `synchronous=FULL` in rollback-journal mode, the journal unlink
/// that commits a transaction is not fsynced, so a power cut right after the
/// commit can resurrect the journal and roll back an acknowledged write.
/// `synchronous=EXTRA` (what the ledgers now use) closes that window.
#[test]
fn simulator_detects_unsynced_journal_delete() {
    use rusqlite::Connection;
    simvfs::register();
    let lost_with = |mode: &str| -> bool {
        let volume = format!("sync-{mode}");
        simvfs::reset(&volume);
        let path = format!("/{volume}/db");
        let db = Connection::open(simvfs::uri(&path)).unwrap();
        db.execute_batch(&format!("PRAGMA synchronous={mode}; CREATE TABLE t(x INTEGER);")).unwrap();
        db.execute("INSERT INTO t VALUES (1)", []).unwrap(); // acknowledged
        let log = simvfs::log(&volume);
        drop(db);
        // Power cut immediately after the commit returned; nothing unsynced survives.
        let image = simvfs::rebase(simvfs::crash_image(&log, log.len(), &mut Nothing), &volume, &format!("{volume}-c"));
        simvfs::install(&format!("{volume}-c"), image);
        let db = Connection::open(simvfs::uri(&format!("/{volume}-c/db"))).unwrap();
        let rows: i64 = db.query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0)).unwrap_or(0);
        rows == 0
    };
    assert!(lost_with("FULL"), "simulator failed to model a non-durable journal delete");
    assert!(!lost_with("EXTRA"), "synchronous=EXTRA lost an acknowledged commit");
}

/// Cut every I/O event of a run that admits commands into the QUIC replay
/// ledger and accepts MSP observations; after recovery every acknowledged
/// command ID must still be refused and the stream high-water mark must be
/// exactly the last acknowledged sequence or the one in flight.
#[test]
fn replay_ledger_and_observation_store_survive_every_cut() {
    use mpcc_core::Frame;
    use mpcc_quic::msp::{ObservationReceiver, ObservationStore, OBSERVATION};
    use mpcc_quic::replay::ReplayLedger;
    use std::path::Path;
    simvfs::register();
    let volume = "pl-stores";
    simvfs::reset(volume);
    let replay_path = format!("/{volume}/replay.db");
    let msp_path = format!("/{volume}/msp.db");
    let grants = || [(("peer".to_owned(), 9), "temp".to_owned())];
    {
        let replay = ReplayLedger::open(Path::new(&simvfs::uri(&replay_path)), 100).unwrap();
        let store = ObservationStore::open(Path::new(&simvfs::uri(&msp_path))).unwrap();
        let receiver = ObservationReceiver::new(grants(), Some(store)).unwrap();
        simvfs::mark(volume, 0);
        for n in 1..=8u64 {
            replay.accept_simulated_command("peer", &format!("id-{n}"), 10_000, 1_000 + n as i64, "inspect", "sim").unwrap();
            simvfs::mark(volume, (2 * n - 1) as usize);
            let payload = format!(r#"{{"sensor":"temp","value":{n},"unit":"Cel","timestamp_ms":{n}}}"#);
            receiver.accept("peer", &Frame { kind: OBSERVATION, stream_id: 9, sequence: n * 3, payload: payload.into_bytes() }).unwrap();
            simvfs::mark(volume, (2 * n) as usize);
        }
    }
    let log = simvfs::log(volume);
    let mut checked = 0;
    for cut in 0..=log.len() {
        let acked = log[..cut].iter().filter_map(|e| match e { simvfs::Event::Mark(m) => Some(*m), _ => None }).next_back();
        let Some(acked) = acked else { continue }; // stores not fully opened yet
        for seed in 0..4u64 {
            let mut chooser = SplitMix(seed ^ (cut as u64) << 8);
            let scratch = "pl-stores-crash";
            simvfs::install(scratch, simvfs::rebase(simvfs::crash_image(&log, cut, &mut chooser), volume, scratch));
            let claims = acked.div_ceil(2) as u64;     // command admissions acknowledged
            let samples = (acked / 2) as u64;          // observations acknowledged
            let replay = ReplayLedger::open(Path::new(&simvfs::uri(&format!("/{scratch}/replay.db"))), 100)
                .unwrap_or_else(|e| panic!("cut {cut}: replay ledger unreadable: {e}"));
            for n in 1..=claims {
                assert!(replay.claim("peer", &format!("id-{n}"), 20_000, 5_000).is_err(),
                        "cut {cut}: acknowledged command id-{n} can be replayed after power loss");
            }
            replay.claim("peer", "fresh", 20_000, 5_000)
                .unwrap_or_else(|e| panic!("cut {cut}: recovered replay ledger refuses new IDs: {e}"));
            let store = ObservationStore::open(Path::new(&simvfs::uri(&format!("/{scratch}/msp.db"))))
                .unwrap_or_else(|e| panic!("cut {cut}: observation store unreadable: {e}"));
            let seq = store.load("peer", 9).unwrap().and_then(|s| s.last_sequence).unwrap_or(0);
            let in_flight = if acked % 2 == 1 { samples + 1 } else { samples };
            assert!(seq == samples * 3 || seq == in_flight * 3,
                    "cut {cut}: high-water {seq} but {samples} observations acknowledged");
            drop((replay, store));
            simvfs::reset(scratch);
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
}
