//! Loopback benchmark for the authenticated QUIC transport (simulation only).
//!
//! Usage: `mpcc-quic-bench [--quick]`. Needs the `openssl` CLI to mint
//! disposable certificates in a temporary directory. Prints one JSON object
//! per line with suite `rust-quic`. Latencies are wall-clock percentiles in
//! microseconds over sequential requests; nothing here is a capacity claim.
use mpcc_core::Frame;
use mpcc_quic::lifecycle::{parse_envelope, CommandLedger};
use mpcc_quic::msp::{parse_observation, ObservationReceiver, ObservationStore, OBSERVATION};
use mpcc_quic::replay::unix_time_ms;
use mpcc_quic::{client_config, client_endpoint, connect, handle_lifecycle_connection,
                handle_observation_connection, listen, receive_frame, send_frame, send_frames, server_config,
                Capabilities, Grant, MAX_FRAMES_PER_STREAM, MAX_OBSERVATIONS_PER_CONNECTION,
                MAX_REQUESTS_PER_CONNECTION};
use sha2::{Digest, Sha256};
use std::hint::black_box;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Certs { root: PathBuf }

impl Certs {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("mpcc-quic-bench-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temp dir");
        let certs = Self { root };
        certs.openssl(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=ca",
                        "-keyout", "ca.key", "-out", "ca.pem"]);
        for (name, ext) in [("server", "subjectAltName=DNS:localhost\n"), ("client", "extendedKeyUsage=clientAuth\n")] {
            certs.openssl(&["req", "-newkey", "rsa:2048", "-nodes", "-subj", &format!("/CN={name}"),
                            "-keyout", &format!("{name}.key"), "-out", &format!("{name}.csr")]);
            std::fs::write(certs.p(&format!("{name}.ext")), ext).expect("ext file");
            certs.openssl(&["x509", "-req", "-in", &format!("{name}.csr"), "-CA", "ca.pem", "-CAkey", "ca.key",
                            "-CAcreateserial", "-days", "1", "-out", &format!("{name}.pem"),
                            "-extfile", &format!("{name}.ext")]);
        }
        certs
    }
    fn p(&self, name: &str) -> PathBuf { self.root.join(name) }
    fn openssl(&self, args: &[&str]) {
        let out = Command::new("openssl").args(args).current_dir(&self.root).output().expect("openssl");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    fn fingerprint(&self, name: &str) -> String {
        let out = Command::new("openssl").args(["x509", "-in", name, "-outform", "DER"])
            .current_dir(&self.root).output().expect("openssl");
        format!("{:x}", Sha256::digest(out.stdout))
    }
}

impl Drop for Certs { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.root); } }

fn percentile(sorted: &[f64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn report_latency(name: &str, mut micros: Vec<f64>) {
    micros.sort_by(|a, b| a.total_cmp(b));
    println!("{{\"suite\":\"rust-quic\",\"name\":\"{name}\",\"samples\":{},\"p50_us\":{:.1},\
              \"p95_us\":{:.1},\"p99_us\":{:.1}}}", micros.len(), percentile(&micros, 0.5),
             percentile(&micros, 0.95), percentile(&micros, 0.99));
}

fn report_ns(name: &str, ns: f64) {
    println!("{{\"suite\":\"rust-quic\",\"name\":\"{name}\",\"ns_per_op\":{ns:.1}}}");
}

fn time_ns(iterations: u64, mut op: impl FnMut(u64)) -> f64 {
    let start = Instant::now();
    for i in 0..iterations { op(i); }
    start.elapsed().as_nanos() as f64 / iterations as f64
}

fn submit_json(id: &str, deadline: i64) -> Vec<u8> {
    format!("{{\"op\":\"submit\",\"command_id\":\"{id}\",\"deadline_ms\":{deadline},\
             \"action\":{{\"name\":\"inspect\",\"target\":\"sim-room\"}}}}").into_bytes()
}

fn observation_json(value: f64, ts: i64) -> Vec<u8> {
    format!("{{\"sensor\":\"temperature\",\"value\":{value},\"unit\":\"Cel\",\"timestamp_ms\":{ts}}}").into_bytes()
}

fn parsers(quick: bool) {
    let n = if quick { 20_000 } else { 500_000 };
    let obs = observation_json(21.5, 1_700_000_000_000);
    report_ns("parse_observation", time_ns(n, |_| { black_box(parse_observation(black_box(&obs)).unwrap()); }));
    let env = submit_json("cmd-1", 1_700_000_000_000);
    report_ns("parse_envelope_submit", time_ns(n, |_| { black_box(parse_envelope(black_box(&env)).unwrap()); }));
}

fn ledger(certs: &Certs, quick: bool) {
    let n = if quick { 200 } else { 2000 };
    let now = unix_time_ms().unwrap();
    let ledger = CommandLedger::open(&certs.p("bench-ledger.sqlite"), 1_000_000, now).unwrap();
    let ns = time_ns(n, |i| { ledger.submit("peer", &format!("c{i}"), "inspect", "sim-room", now + 60_000, now).unwrap(); });
    report_ns(&format!("ledger_submit_durable_n{n}"), ns);
    report_ns("ledger_status_same_clock", time_ns(n, |i| { ledger.status("peer", &format!("c{i}"), now).unwrap(); }));
    // Production clocks advance, so every status read persists a new clock high-water mark.
    report_ns("ledger_status_advancing_clock",
              time_ns(n, |i| { ledger.status("peer", &format!("c{i}"), now + 1 + i as i64).unwrap(); }));
}

fn start_lifecycle(certs: &Certs) -> (SocketAddr, quinn::Endpoint) {
    let peer = certs.fingerprint("client.pem");
    let policy = Arc::new(Capabilities::new([Grant { certificate_sha256: peer, action: "inspect".into(), target: "sim-room".into() }]));
    let ledger = Arc::new(CommandLedger::open(&certs.p("quic-ledger.sqlite"), 1_000_000, unix_time_ms().unwrap()).unwrap());
    let endpoint = listen("127.0.0.1:0".parse().unwrap(),
        server_config(&certs.p("server.pem"), &certs.p("server.key"), &certs.p("ca.pem")).unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let ep = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let (p, l) = (Arc::clone(&policy), Arc::clone(&ledger));
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await { let _ = handle_lifecycle_connection(&conn, &p, &l).await; }
            });
        }
    });
    (addr, endpoint)
}

async fn lifecycle(certs: &Certs, quick: bool) {
    let (addr, server) = start_lifecycle(certs);
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&certs.p("client.pem"), &certs.p("client.key"), &certs.p("ca.pem")).unwrap()).unwrap();
    let handshakes = if quick { 10 } else { 100 };
    let mut handshake = Vec::new();
    for _ in 0..handshakes {
        let start = Instant::now();
        let conn = connect(&client, addr, "localhost").await.unwrap();
        handshake.push(start.elapsed().as_secs_f64() * 1e6);
        conn.close(0u8.into(), b"done");
    }
    report_latency("quic_mtls_handshake", handshake);

    let requests = if quick { 60 } else { 1000 };
    let deadline = unix_time_ms().unwrap() + 250_000;
    let (mut submit, mut status) = (Vec::new(), Vec::new());
    let mut conn = None;
    let mut used = 0;
    let mut seq = 0u64;
    for i in 0..requests {
        for (kind, payload) in [("submit", submit_json(&format!("q{i}"), deadline)),
                                ("status", format!("{{\"op\":\"status\",\"command_id\":\"q{i}\"}}").into_bytes())] {
            if conn.is_none() || used == MAX_REQUESTS_PER_CONNECTION {
                if let Some(old) = conn.take() { quinn::Connection::close(&old, 0u8.into(), b"rotate"); }
                conn = Some(connect(&client, addr, "localhost").await.unwrap());
                used = 0;
            }
            let c = conn.as_ref().unwrap();
            seq += 1;
            let start = Instant::now();
            send_frame(c, &Frame { kind: 2, stream_id: 1, sequence: seq, payload }).await.unwrap();
            let reply = receive_frame(c).await.unwrap();
            let micros = start.elapsed().as_secs_f64() * 1e6;
            assert_eq!(reply.sequence, seq);
            used += 1;
            if kind == "submit" { submit.push(micros) } else { status.push(micros) }
        }
    }
    if let Some(c) = conn { c.close(0u8.into(), b"done"); }
    report_latency("quic_lifecycle_submit_rtt", submit);
    report_latency("quic_lifecycle_status_rtt", status);
    client.wait_idle().await;
    server.close(0u8.into(), b"done");
}

/// `batch` frames per QUIC stream (1 = the original one-frame-per-stream pattern).
async fn observations(certs: &Certs, quick: bool, durable: bool, batch: usize) {
    let peer = certs.fingerprint("client.pem");
    let store = if durable {
        Some(ObservationStore::open(&certs.p(&format!("msp-{}-{batch}.sqlite", std::process::id()))).unwrap())
    } else { None };
    let receiver = Arc::new(ObservationReceiver::new([((peer.clone(), 7), "temperature".to_owned())], store).unwrap());
    let endpoint = listen("127.0.0.1:0".parse().unwrap(),
        server_config(&certs.p("server.pem"), &certs.p("server.key"), &certs.p("ca.pem")).unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (ep, r) = (endpoint.clone(), Arc::clone(&receiver));
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let r = Arc::clone(&r);
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await { let _ = handle_observation_connection(&conn, &r).await; }
            });
        }
    });
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&certs.p("client.pem"), &certs.p("client.key"), &certs.p("ca.pem")).unwrap()).unwrap();
    let total: u64 = match (quick, durable, batch) {
        (true, _, 1) => 100, (false, _, 1) => 400,
        (true, _, _) => 2000, (false, true, _) => 20_000, (false, false, _) => 100_000,
    };
    let start = Instant::now();
    let mut seq = 0u64;
    while seq < total {
        let conn = connect(&client, addr, "localhost").await.unwrap();
        let mut on_connection = 0;
        while on_connection < MAX_OBSERVATIONS_PER_CONNECTION && seq < total {
            let n = batch.min(MAX_OBSERVATIONS_PER_CONNECTION - on_connection).min((total - seq) as usize);
            let frames: Vec<Frame> = (1..=n as u64).map(|i| Frame {
                kind: OBSERVATION, stream_id: 7, sequence: seq + i,
                payload: observation_json((seq + i) as f64, (seq + i) as i64) }).collect();
            if n == 1 { send_frame(&conn, &frames[0]).await.unwrap(); }
            else { send_frames(&conn, &frames).await.unwrap(); }
            seq += n as u64;
            on_connection += n;
        }
        // Wait until the receiver has accepted everything sent on this connection.
        let wait = Instant::now();
        while receiver.status(&peer, 7).and_then(|s| s.last_sequence) != Some(seq) {
            assert!(wait.elapsed() < Duration::from_secs(30), "receiver stalled");
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        conn.close(0u8.into(), b"done");
    }
    let secs = start.elapsed().as_secs_f64();
    let name = match (durable, batch) {
        (false, 1) => "quic_observations_single_frame_streams",
        (true, 1) => "quic_observations_single_frame_streams_durable",
        (false, _) => "quic_observations_memory",
        (true, _) => "quic_observations_durable",
    };
    println!("{{\"suite\":\"rust-quic\",\"name\":\"{name}\",\"observations\":{total},\
              \"frames_per_stream\":{batch},\"per_s\":{:.0}}}", total as f64 / secs);
    client.wait_idle().await;
    endpoint.close(0u8.into(), b"done");
}

#[tokio::main]
async fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let certs = Certs::new();
    parsers(quick);
    ledger(&certs, quick);
    lifecycle(&certs, quick).await;
    observations(&certs, quick, false, 1).await;
    observations(&certs, quick, true, 1).await;
    observations(&certs, quick, false, MAX_FRAMES_PER_STREAM).await;
    observations(&certs, quick, true, MAX_FRAMES_PER_STREAM).await;
}
