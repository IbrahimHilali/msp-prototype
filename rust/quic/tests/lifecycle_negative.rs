//! Negative security tests for the QUIC lifecycle endpoint: transport identity,
//! ALPN, framing abuse and per-connection request bounds. Simulation only.
mod common;
use std::{fs::File, io::BufReader, net::SocketAddr, sync::Arc, time::Duration};
use common::Fixture;
use mpcc_core::{encode, Frame};
use mpcc_quic::{Capabilities, Grant, LIFECYCLE_REQUEST_LIMIT, MAX_REQUESTS_PER_CONNECTION, client_config, client_endpoint, connect,
                handle_lifecycle_connection, listen, receive_frame, send_frame, server_config};
use mpcc_quic::lifecycle::CommandLedger;
use mpcc_quic::replay::unix_time_ms;
use quinn::crypto::rustls::QuicClientConfig;
use serde_json::json;

type Outcome = tokio::sync::mpsc::UnboundedReceiver<std::io::Result<usize>>;

fn start(f: &Fixture) -> (SocketAddr, Arc<CommandLedger>, Outcome) {
    let policy = Arc::new(Capabilities::new([Grant { certificate_sha256: f.fingerprint("client.pem"),
        action: "inspect".into(), target: "sim-room".into() }]));
    let ledger = Arc::new(CommandLedger::open(&f.p("neg.sqlite"), 1000, unix_time_ms().unwrap()).unwrap());
    let endpoint = listen("127.0.0.1:0".parse().unwrap(),
        server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let l = Arc::clone(&ledger);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let (p, l, tx) = (Arc::clone(&policy), Arc::clone(&l), tx.clone());
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = tx.send(handle_lifecycle_connection(&conn, &p, &l).await);
                }
            });
        }
    });
    (addr, ledger, rx)
}

fn client(f: &Fixture, who: &str) -> quinn::Endpoint {
    client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p(&format!("{who}.pem")), &f.p(&format!("{who}.key")), &f.p("ca.pem")).unwrap()).unwrap()
}

fn status(id: &str) -> Vec<u8> { serde_json::to_vec(&json!({"op": "status", "command_id": id})).unwrap() }
fn submit(id: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"op": "submit", "command_id": id, "deadline_ms": unix_time_ms().unwrap() + 60_000,
                               "action": {"name": "inspect", "target": "sim-room"}})).unwrap()
}

async fn outcome(rx: &mut Outcome) -> std::io::Result<usize> {
    tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap()
}

#[tokio::test]
async fn client_from_untrusted_ca_never_reaches_the_ledger() {
    let f = Fixture::new();
    f.add_rogue_client();
    let (addr, ledger, _rx) = start(&f);
    let rogue = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p("rogueclient.pem"), &f.p("rogueclient.key"), &f.p("ca.pem")).unwrap()).unwrap();
    // TLS 1.3 client auth completes after the client's view of the handshake, so
    // the failure can surface either at connect or at the first exchange.
    if let Ok(conn) = connect(&rogue, addr, "localhost").await {
        let _ = send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 1, payload: submit("rogue") }).await;
        assert!(receive_frame(&conn).await.is_err());
    }
    let peer = f.fingerprint("rogueclient.pem");
    assert!(ledger.status(&peer, "rogue", unix_time_ms().unwrap()).is_err());
}

#[tokio::test]
async fn wrong_alpn_is_refused() {
    let f = Fixture::new();
    let (addr, _ledger, _rx) = start(&f);
    let read_certs = |name: &str| rustls_pemfile::certs(&mut BufReader::new(File::open(f.p(name)).unwrap()))
        .collect::<Result<Vec<_>, _>>().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in read_certs("ca.pem") { roots.add(cert).unwrap(); }
    let key = rustls_pemfile::private_key(&mut BufReader::new(File::open(f.p("client.key")).unwrap()))
        .unwrap().unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(read_certs("client.pem"), key).unwrap();
    tls.alpn_protocols = vec![b"mpcc/9.9".to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    assert!(connect(&endpoint, addr, "localhost").await.is_err());
}

#[tokio::test]
async fn request_bound_per_connection_is_enforced() {
    let f = Fixture::new();
    let (addr, _ledger, mut rx) = start(&f);
    let endpoint = client(&f, "client");
    let conn = connect(&endpoint, addr, "localhost").await.unwrap();
    send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 0, payload: submit("bounded") }).await.unwrap();
    receive_frame(&conn).await.unwrap();
    for seq in 1..MAX_REQUESTS_PER_CONNECTION as u64 {
        send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: seq, payload: status("bounded") }).await.unwrap();
        receive_frame(&conn).await.unwrap();
    }
    // The server stops serving: a further request gets no reply, and the
    // connection is closed with the request-limit code.
    let extra = async {
        send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 99, payload: status("bounded") }).await?;
        receive_frame(&conn).await
    };
    assert!(tokio::time::timeout(Duration::from_secs(8), extra).await.map_or(true, |r| r.is_err()));
    let reason = tokio::time::timeout(Duration::from_secs(8), conn.closed()).await.unwrap();
    assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(ref c)
        if c.error_code == LIFECYCLE_REQUEST_LIMIT.into()), "{reason:?}");
    assert_eq!(outcome(&mut rx).await.unwrap(), MAX_REQUESTS_PER_CONNECTION);
}

#[tokio::test]
async fn framing_abuse_closes_the_connection() {
    let f = Fixture::new();
    let (addr, ledger, mut rx) = start(&f);
    let endpoint = client(&f, "client");
    let valid = encode(&Frame { kind: 2, stream_id: 1, sequence: 1, payload: submit("abuse") }).unwrap();
    let mut oversized_header = encode(&Frame { kind: 2, stream_id: 1, sequence: 1, payload: vec![] }).unwrap();
    oversized_header[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut bad_magic = valid.clone();
    bad_magic[0] = b'X';
    let mut wrong_kind = valid.clone();
    wrong_kind[5] = 1; // OBSERVATION on the command endpoint
    let mut trailing = valid.clone();
    trailing.push(0);
    for raw in [oversized_header, bad_magic, wrong_kind, trailing, valid[..valid.len() - 1].to_vec()] {
        let conn = connect(&endpoint, addr, "localhost").await.unwrap();
        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        tx.write_all(&raw).await.unwrap();
        tx.finish().unwrap();
        assert!(outcome(&mut rx).await.is_err());
        let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.unwrap();
        assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(_)), "{reason:?}");
    }
    let peer = f.fingerprint("client.pem");
    assert!(ledger.status(&peer, "abuse", unix_time_ms().unwrap()).is_err());
}

#[tokio::test]
async fn trickled_request_is_cut_off_after_one_io_timeout() {
    // One byte per second never trips a per-read timeout; the whole-frame
    // deadline must end the connection after about IO_TIMEOUT.
    let f = Fixture::new();
    let (addr, _ledger, mut rx) = start(&f);
    let conn = connect(&client(&f, "client"), addr, "localhost").await.unwrap();
    let frame = encode(&Frame { kind: 2, stream_id: 1, sequence: 1, payload: status("slow") }).unwrap();
    let (mut tx, _recv) = conn.open_bi().await.unwrap();
    let started = std::time::Instant::now();
    let trickle = tokio::spawn(async move {
        for byte in frame {
            if tx.write_all(&[byte]).await.is_err() { return; }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    assert!(outcome(&mut rx).await.is_err());
    let elapsed = started.elapsed();
    assert!(elapsed < mpcc_quic::IO_TIMEOUT + Duration::from_secs(3), "{elapsed:?}");
    trickle.abort();
}
