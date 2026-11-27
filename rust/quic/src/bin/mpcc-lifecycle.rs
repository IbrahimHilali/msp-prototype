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
//!   mpcc-lifecycle serve-unix SOCKET DB
//!       serve the lifecycle on a Unix socket for this process's UID (grant: inspect sim-room);
//!       prints "ready" once listening and exits when stdin closes.
//!   mpcc-lifecycle client-unix SOCKET HEX_ENVELOPE...
//!       send the envelopes on one Unix socket connection; print each reply, or "null"
//!       and stop once the server closes without a reply.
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
        #[cfg(unix)]
        ["serve-unix", socket, db] => serve_unix(Path::new(socket), Path::new(db)),
        #[cfg(unix)]
        ["client-unix", socket, envelopes @ ..] => client_unix(Path::new(socket), envelopes),
        _ => fail(64, "usage: mpcc-lifecycle parse HEX | ledger DB NOW_MS OP ..."),
    }
}

#[cfg(unix)]
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| fail(3, e))
}

#[cfg(unix)]
fn serve_unix(socket: &Path, db: &Path) {
    use mpcc_quic::{uds::{handle_lifecycle_unix, unix_identity, UnixPeerPolicy, UnixSocketServer}, Capabilities, Grant};
    use std::{io::{Read, Write}, sync::Arc};
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let now = mpcc_quic::replay::unix_time_ms().unwrap_or_else(|e| fail(3, e));
    let ledger = Arc::new(CommandLedger::open(db, 10_000, now).unwrap_or_else(|e| fail(3, e)));
    let policy = Arc::new(Capabilities::new([Grant {
        certificate_sha256: unix_identity(uid), action: "inspect".into(), target: "sim-room".into() }]));
    let peers = Arc::new(UnixPeerPolicy::new([uid]).unwrap_or_else(|e| fail(3, e)));
    let rt = runtime();
    let server = rt.block_on(async { UnixSocketServer::bind(socket) }).unwrap_or_else(|e| fail(3, e));
    rt.spawn(async move {
        while let Ok(stream) = server.accept().await {
            let (p, l, peers) = (Arc::clone(&policy), Arc::clone(&ledger), Arc::clone(&peers));
            tokio::spawn(async move { let _ = handle_lifecycle_unix(stream, &peers, &p, &l).await; });
        }
    });
    println!("ready");
    io::stdout().flush().unwrap_or_else(|e| fail(3, e));
    let _ = io::stdin().read_to_end(&mut Vec::new());
    rt.shutdown_timeout(std::time::Duration::from_secs(5)); // drops the listener, removing the socket
}

#[cfg(unix)]
fn client_unix(socket: &Path, envelopes: &[&str]) {
    use mpcc_quic::uds::{read_frame, write_frame};
    runtime().block_on(async {
        let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap_or_else(|e| fail(3, e));
        for (seq, payload) in envelopes.iter().enumerate() {
            let frame = mpcc_core::Frame { kind: 2, stream_id: 1, sequence: seq as u64 + 1,
                                           payload: hex(payload).unwrap_or_else(|e| fail(64, e)) };
            let reply = match write_frame(&mut stream, &frame).await {
                Ok(()) => read_frame(&mut stream).await.ok().flatten(),
                Err(_) => None,
            };
            match reply {
                Some(r) if r.kind == 3 && r.sequence == frame.sequence =>
                    println!("{}", String::from_utf8_lossy(&r.payload)),
                _ => { println!("null"); break; }
            }
        }
    });
}
