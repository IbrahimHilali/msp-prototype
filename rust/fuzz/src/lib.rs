//! Fuzz oracles shared by the cargo-fuzz targets (nightly, coverage-guided)
//! and by `tests/corpus_replay.rs`, which replays the committed corpus and
//! crash regressions on stable so every finding stays fixed.
//!
//! Each `check_*` function panics when an invariant is violated; returning
//! normally means the input was handled correctly (accepted or rejected).
pub mod crashcheck;
pub mod simvfs;

use mpcc_core::{decode, encode, Frame, HEADER_SIZE, MAX_PAYLOAD};
use mpcc_quic::lifecycle::{parse_envelope, CommandLedger, CommandState, Envelope, MAX_ENVELOPE_BYTES};
use mpcc_quic::msp::{parse_observation, SensorStream, StreamStatus, OBSERVATION};
use std::collections::HashMap;
use std::path::Path;

/// MPCC frame codec: decode never panics, and anything accepted re-encodes
/// to exactly the input bytes (one canonical encoding per frame).
pub fn check_frame(data: &[u8]) {
    match decode(data) {
        Ok(frame) => {
            assert!((1..=4).contains(&frame.kind));
            assert!(frame.payload.len() <= MAX_PAYLOAD);
            assert_eq!(data.len(), HEADER_SIZE + frame.payload.len());
            assert_eq!(encode(&frame).expect("accepted frame must re-encode"), data);
        }
        Err(_) => {
            // Rejection must not depend on bytes past the declared frame: a
            // well-formed header plus exact payload is always accepted.
            if data.len() >= HEADER_SIZE && &data[..4] == b"MPCC" && data[4] == 1 && (1..=4).contains(&data[5]) {
                let size = u32::from_be_bytes(data[18..22].try_into().unwrap()) as usize;
                assert!(size > MAX_PAYLOAD || data.len() != HEADER_SIZE + size, "valid frame rejected");
            }
        }
    }
}

fn envelope_json(envelope: &Envelope) -> serde_json::Value {
    match envelope {
        Envelope::Submit { command_id, deadline_ms, action, target } => serde_json::json!({
            "op": "submit", "command_id": command_id, "deadline_ms": deadline_ms,
            "action": {"name": action, "target": target}}),
        Envelope::Status { command_id } => serde_json::json!({"op": "status", "command_id": command_id}),
        Envelope::Cancel { command_id } => serde_json::json!({"op": "cancel", "command_id": command_id}),
    }
}

/// MRP lifecycle envelope parser: no panic, bounded acceptance, and the parse
/// is stable (re-serializing an accepted envelope parses to the same value).
pub fn check_envelope(data: &[u8]) {
    let Ok(envelope) = parse_envelope(data) else { return };
    assert!(data.len() <= MAX_ENVELOPE_BYTES);
    let (Envelope::Submit { command_id, .. } | Envelope::Status { command_id } | Envelope::Cancel { command_id }) = &envelope;
    assert!(!command_id.is_empty() && command_id.len() <= 128);
    if let Envelope::Submit { deadline_ms, action, target, .. } = &envelope {
        assert!(*deadline_ms >= 0);
        assert!(action == "inspect" || action == "stop");
        assert!(!target.is_empty() && target.len() <= 256);
    }
    let again = serde_json::to_vec(&envelope_json(&envelope)).unwrap();
    if again.len() <= MAX_ENVELOPE_BYTES {
        assert_eq!(parse_envelope(&again).expect("canonical envelope must parse"), envelope);
    }
}

/// MSP observation parser: no panic, finite values, bounded fields, stable parse.
pub fn check_observation(data: &[u8]) {
    let Ok(obs) = parse_observation(data) else { return };
    assert!(obs.value.is_finite());
    assert!(obs.timestamp_ms >= 0);
    assert!(!obs.sensor.is_empty() && obs.sensor.len() <= 128);
    assert!(!obs.unit.is_empty() && obs.unit.len() <= 32);
    let again = serde_json::to_vec(&serde_json::json!({
        "sensor": obs.sensor, "value": obs.value, "unit": obs.unit, "timestamp_ms": obs.timestamp_ms})).unwrap();
    let reparsed = parse_observation(&again).expect("canonical observation must parse");
    assert_eq!(reparsed.value.to_bits(), obs.value.to_bits());
    assert_eq!(reparsed, obs);
}

/// Sensor stream state machine against a reference model: accepted sequences
/// strictly increase, timestamps never regress, gaps are bounded and counted,
/// and a rejected frame never changes state.
pub fn check_sensor_stream(data: &[u8]) {
    let mut stream = SensorStream::new(7);
    let mut model = StreamStatus::default();
    for chunk in data.as_chunks::<6>().0 {
        let sequence = u64::from(chunk[0]) * 300 + u64::from(chunk[1]);
        let sequence = if chunk[0] == 255 { u64::MAX - u64::from(chunk[1]) } else { sequence };
        let timestamp = i64::from(chunk[2]) * 10 - 20;
        let stream_id = if chunk[3] & 0x80 != 0 { 8 } else { 7 };
        let kind = if chunk[3] & 0x40 != 0 { 2 } else { OBSERVATION };
        let sensor = if chunk[4] & 1 == 1 { "temp" } else { "pressure" };
        let payload = match chunk[5] % 4 {
            0 => format!(r#"{{"sensor":"{sensor}","value":{},"unit":"Cel","timestamp_ms":{timestamp}}}"#, chunk[5]),
            1 => format!(r#"{{"sensor":"{sensor}","value":1.5,"unit":"Cel","timestamp_ms":{timestamp}.0}}"#),
            2 => format!(r#"{{"sensor":"{sensor}","value":1,"unit":"Cel","timestamp_ms":{timestamp},"x":1}}"#),
            _ => format!(r#"{{"sensor":"{sensor}","value":-0,"unit":"Cel","timestamp_ms":{timestamp}}}"#),
        };
        let frame = Frame { kind, stream_id, sequence, payload: payload.into_bytes() };
        let before = stream.status();
        // Reference model of the acceptance rules.
        let parsed_ok = chunk[5] % 4 != 1 && chunk[5] % 4 != 2 && timestamp >= 0;
        let expect = (|| {
            if kind != OBSERVATION || stream_id != 7 || !parsed_ok || sensor != "temp" { return None; }
            let gap = match model.last_sequence {
                Some(last) if sequence <= last => return None,
                Some(last) => sequence - last - 1,
                None => 0,
            };
            if gap > stream.max_gap { return None; }
            if model.last_timestamp_ms.is_some_and(|t| timestamp < t) { return None; }
            Some(StreamStatus { accepted: model.accepted + 1, gaps: model.gaps + gap,
                                last_sequence: Some(sequence), last_timestamp_ms: Some(timestamp) })
        })();
        match (stream.accept(&frame, Some("temp")), expect) {
            (Ok(_), Some(next)) => { model = next; assert_eq!(stream.status(), model); }
            (Err(_), None) => assert_eq!(stream.status(), before, "rejected frame changed state"),
            (got, want) => panic!("stream disagrees with model: got {got:?}, want {want:?} for {frame:?}"),
        }
    }
}

/// Reference model of the durable lifecycle ledger (spec, not implementation).
#[derive(Clone, Copy, Debug, PartialEq)]
struct ModelCommand { state: CommandState, deadline: i64 }

/// Transition table written out from the spec, independent of `CommandState::may_become`.
fn spec_allows(from: CommandState, to: CommandState) -> bool {
    use CommandState::*;
    const TABLE: [(CommandState, CommandState); 10] = [
        (Pending, Accepted), (Pending, Cancelled), (Pending, Expired),
        (Accepted, Running), (Accepted, Cancelled), (Accepted, Expired),
        (Running, Succeeded), (Running, Failed), (Running, Cancelled), (Running, Expired),
    ];
    TABLE.contains(&(from, to))
}

fn spec_terminal(state: CommandState) -> bool {
    matches!(state, CommandState::Succeeded | CommandState::Failed | CommandState::Cancelled | CommandState::Expired)
}

/// Drive `CommandLedger` with arbitrary operations, restarts and clock
/// rollbacks included, and compare every result with an independent model of
/// `docs/spec/mrp-lifecycle-v0.1.md`.
pub fn check_ledger_ops(data: &[u8]) {
    use crashcheck::{decode_ops, OpKind, CAPACITY, START_MS};
    simvfs::register();
    let volume = format!("ops{}", std::process::id());
    simvfs::reset(&volume);
    let uri = simvfs::uri(&format!("/{volume}/ledger.db"));
    let open = |now| CommandLedger::open(Path::new(&uri), CAPACITY, now);
    let mut now = START_MS;
    // Clock marks (spec: "MRP lifecycle", clock high-water mark). `persisted`
    // is written only by transactions that change state (and at open);
    // `process` is advanced by every accepted request, reads included, and is
    // lost on restart. Requests are checked against both; open only against
    // `persisted`.
    let mut persisted = START_MS;
    let mut process = START_MS;
    let mut ledger = open(now).expect("ledger opens");
    let mut model: HashMap<(usize, String), ModelCommand> = HashMap::new();
    fn expire(m: &mut ModelCommand, now: i64) {
        if !spec_terminal(m.state) && now >= m.deadline { m.state = CommandState::Expired; }
    }
    for (n, op) in decode_ops(data).into_iter().enumerate() {
        now += op.advance_ms;
        let t = if n % 5 == 4 && op.advance_ms % 2 == 1 { now - 5_000 } else { now };
        let rollback = t < persisted.max(process);
        let peer = ["peer-a", "peer-b"][op.peer];
        let id = format!("cmd-{}", op.id);
        let key = (op.peer, id.clone());
        match op.kind {
            OpKind::Restart => {
                drop(ledger);
                let at = if t < persisted {
                    assert!(open(t).is_err(), "clock rollback accepted at open");
                    now
                } else { t };
                ledger = open(at).expect("ledger reopens");
                persisted = at;
                process = at;
                for m in model.values_mut() {
                    expire(m, at);
                    if m.state == CommandState::Running { m.state = CommandState::Failed; }
                }
            }
            OpKind::Submit => {
                let deadline = t + op.lifetime_ms;
                let got = ledger.submit(peer, &id, "inspect", "sim-room", deadline, t);
                let ok = !rollback && op.lifetime_ms <= 300_000 && !model.contains_key(&key)
                    && (model.len() as i64) < CAPACITY;
                assert_eq!(got.is_ok(), ok, "submit {key:?} at {t}: {got:?}");
                if ok {
                    persisted = t;
                    process = t;
                    assert_eq!(got.unwrap().state, CommandState::Accepted);
                    model.insert(key, ModelCommand { state: CommandState::Accepted, deadline });
                }
            }
            OpKind::Status => {
                let got = ledger.status(peer, &id, t);
                match model.get_mut(&key) {
                    Some(m) if !rollback => {
                        let before = m.state;
                        expire(m, t);
                        process = t;
                        if m.state != before { persisted = t; }
                        assert_eq!(got.expect("own command visible").state, m.state);
                    }
                    _ => assert!(got.is_err(), "status leaked {key:?}: {got:?}"),
                }
            }
            OpKind::Cancel | OpKind::Run | OpKind::Succeed | OpKind::Fail => {
                let next = match op.kind {
                    OpKind::Cancel => CommandState::Cancelled, OpKind::Run => CommandState::Running,
                    OpKind::Succeed => CommandState::Succeeded, _ => CommandState::Failed,
                };
                let got = ledger.transition(peer, &id, next, t);
                match model.get_mut(&key) {
                    Some(m) if !rollback => {
                        let before = m.state;
                        expire(m, t);
                        process = t;
                        // A discovered expiry persists even when the transition is rejected.
                        if m.state != before { persisted = t; }
                        if spec_allows(m.state, next) && t < m.deadline {
                            persisted = t;
                            m.state = next;
                            assert_eq!(got.expect("legal transition").state, next);
                        } else {
                            assert!(got.is_err(), "illegal transition {:?} -> {next:?} accepted", m.state);
                        }
                    }
                    _ => assert!(got.is_err(), "transition on unknown/rolled-back {key:?}: {got:?}"),
                }
            }
        }
        // Cross-check every command the model knows, at the current time.
        for ((p, id), m) in model.iter_mut() {
            let before = m.state;
            expire(m, now);
            let got = ledger.status(["peer-a", "peer-b"][*p], id, now).expect("known command");
            assert_eq!(got.state, m.state, "state drift for {p}/{id}");
            process = now;
            if m.state != before { persisted = now; }
        }
        let other = ledger.status("peer-c", "cmd-0", now);
        assert!(other.is_err(), "unknown peer sees a command");
    }
    drop(ledger);
    simvfs::reset(&volume);
}

/// Arbitrary bytes as a ledger database file: opening must either fail
/// closed or yield a ledger whose every operation is well-behaved.
pub fn check_ledger_file(data: &[u8]) {
    simvfs::register();
    let volume = format!("file{}", std::process::id());
    let path = format!("/{volume}/ledger.db");
    simvfs::install(&volume, [(path.clone(), data.to_vec())].into_iter().collect());
    if let Ok(ledger) = CommandLedger::open(Path::new(&simvfs::uri(&path)), 4, i64::MAX / 4) {
        let now = i64::MAX / 4 + 1;
        for id in ["a", "cmd-0", "cmd-1"] {
            if let Ok(r) = ledger.status("peer-a", id, now) {
                assert!(r.deadline_ms >= 0 && r.accepted_at_ms >= 0 && r.updated_at_ms >= 0);
            }
            let _ = ledger.cancel("peer-a", id, now);
        }
        let _ = ledger.submit("peer-a", "fresh", "inspect", "sim", now + 1000, now);
    }
    simvfs::reset(&volume);
}

/// One fuzzer input = workload bytes, then a cut position, then chooser bytes.
pub fn check_power_loss(data: &[u8]) {
    use crashcheck::{check_cut, decode_ops, record, Bytes};
    if data.len() < 4 { return; }
    let n_ops = (data[0] as usize % 24).min((data.len() - 3) / 3);
    let ops = decode_ops(&data[3..3 + 3 * n_ops]);
    let pid = std::process::id();
    let rec = record(&format!("pl{pid}"), &ops);
    let cut = (usize::from(data[1]) << 8 | usize::from(data[2])) % (rec.log.len() + 1);
    let mut chooser = Bytes(&data[3 + 3 * n_ops..]);
    if let Err(e) = check_cut(&rec, cut, &mut chooser, &format!("plc{pid}")) {
        panic!("{e}");
    }
    simvfs::reset(&format!("pl{pid}"));
}
