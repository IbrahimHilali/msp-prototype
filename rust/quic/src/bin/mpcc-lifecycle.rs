//! Python/Rust differential helper for the MRP lifecycle (simulation only).
//!
//! Usage:
//!   mpcc-lifecycle parse HEX_PAYLOAD
//!       stdout: canonical JSON array of the envelope; exit 2 if rejected.
//!   mpcc-lifecycle parse-stdin
//!       one hex payload per line; prints the canonical array or "null" per line.
//!   mpcc-lifecycle observation-stdin
//!       one hex MSP observation payload per line; canonical array or "null" per line.
//!   mpcc-lifecycle msp DB PEER STREAM_ID [SEQUENCE HEX_PAYLOAD]
//!       restore the stream (granted sensor "temperature") from DB, optionally accept
//!       one frame, print its status.
//!   mpcc-lifecycle ledger DB NOW_MS submit PEER ID ACTION TARGET DEADLINE_MS
//!   mpcc-lifecycle ledger DB NOW_MS status|cancel PEER ID
//!   mpcc-lifecycle ledger DB NOW_MS transition PEER ID STATE
//!       stdout: {"command_id","state"}; exit 2 if rejected, 3 if the ledger is unusable.
use mpcc_quic::lifecycle::{parse_envelope, CommandLedger, CommandState};
use mpcc_quic::msp::{parse_observation, ObservationReceiver, ObservationStore, OBSERVATION};
use std::{io, path::Path, process::exit};

fn hex(input: &str) -> Result<Vec<u8>, String> {
    if !input.len().is_multiple_of(2) { return Err("odd hex length".into()); }
    (0..input.len()).step_by(2)
        .map(|i| u8::from_str_radix(input.get(i..i + 2).ok_or("bad hex")?, 16).map_err(|e| e.to_string()))
        .collect()
}

fn fail(code: i32, message: impl std::fmt::Display) -> ! {
    eprintln!("{message}");
    exit(code)
}

fn int(value: &str) -> i64 { value.parse().unwrap_or_else(|_| fail(64, "integer argument required")) }

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["parse", payload] => {
            let bytes = hex(payload).unwrap_or_else(|e| fail(64, e));
            match parse_envelope(&bytes) {
                Ok(envelope) => println!("{}", envelope.canonical()),
                Err(e) => fail(2, e),
            }
        }
        ["parse-stdin"] => {
            use std::io::{BufRead, Write};
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            for line in io::stdin().lock().lines() {
                let line = line.unwrap_or_else(|e| fail(64, e));
                let parsed = hex(line.trim()).ok().and_then(|b| parse_envelope(&b).ok());
                let text = parsed.map_or_else(|| "null".to_owned(), |e| e.canonical().to_string());
                writeln!(out, "{text}").unwrap_or_else(|e| fail(64, e));
            }
        }
        ["observation-stdin"] => {
            use std::io::{BufRead, Write};
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            for line in io::stdin().lock().lines() {
                let line = line.unwrap_or_else(|e| fail(64, e));
                let parsed = hex(line.trim()).ok().and_then(|b| parse_observation(&b).ok());
                let text = parsed.map_or_else(|| "null".to_owned(), |o| o.canonical().to_string());
                writeln!(out, "{text}").unwrap_or_else(|e| fail(64, e));
            }
        }
        ["msp", db, peer, stream, rest @ ..] => {
            let stream: u32 = stream.parse().unwrap_or_else(|_| fail(64, "stream id"));
            let store = ObservationStore::open(Path::new(db)).unwrap_or_else(|e| fail(3, e));
            let receiver = ObservationReceiver::new([((peer.to_string(), stream), "temperature".to_owned())], Some(store))
                .unwrap_or_else(|e| fail(3, e));
            if let [sequence, payload] = rest {
                let frame = mpcc_core::Frame { kind: OBSERVATION, stream_id: stream,
                    sequence: sequence.parse().unwrap_or_else(|_| fail(64, "sequence")),
                    payload: hex(payload).unwrap_or_else(|e| fail(64, e)) };
                if let Err(e) = receiver.accept(peer, &frame) { fail(2, e) }
            }
            let s = receiver.status(peer, stream).unwrap_or_default();
            println!("{}", serde_json::json!({"accepted": s.accepted, "gaps": s.gaps,
                "last_sequence": s.last_sequence, "last_timestamp_ms": s.last_timestamp_ms}));
        }
        ["ledger", db, now, rest @ ..] => {
            let now = int(now);
            let ledger = CommandLedger::open(Path::new(db), 10_000, now).unwrap_or_else(|e| fail(3, e));
            let result: io::Result<_> = match rest {
                ["submit", peer, id, action, target, deadline] =>
                    ledger.submit(peer, id, action, target, int(deadline), now),
                ["status", peer, id] => ledger.status(peer, id, now),
                ["cancel", peer, id] => ledger.cancel(peer, id, now),
                ["transition", peer, id, state] => {
                    let next = CommandState::parse(state).unwrap_or_else(|| fail(64, "unknown state"));
                    ledger.transition(peer, id, next, now)
                }
                _ => fail(64, "unknown ledger command"),
            };
            match result {
                Ok(record) => println!("{}", String::from_utf8(record.reply_payload()).unwrap()),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => fail(2, e),
                Err(e) => fail(3, e),
            }
        }
        _ => fail(64, "usage: mpcc-lifecycle parse HEX | ledger DB NOW_MS OP ..."),
    }
}
