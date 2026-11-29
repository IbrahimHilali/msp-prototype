//! Authenticated MSP observations over real QUIC: grants, reconnect and restart recovery.
mod common;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use common::Fixture;
use mpcc_core::Frame;
use mpcc_quic::{client_config, client_endpoint, connect, handle_observation_connection, listen,
                send_frame, send_frames, server_config, MAX_FRAMES_PER_STREAM};
use mpcc_quic::msp::{ObservationReceiver, ObservationStore, OBSERVATION};

type Outcomes = tokio::sync::mpsc::UnboundedReceiver<(SocketAddr, std::io::Result<usize>)>;

async fn outcome_for(rx: &mut Outcomes, remote: SocketAddr) -> std::io::Result<usize> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (addr, result) = rx.recv().await.expect("server outcome channel closed");
            if addr == remote { return result; }
        }
    }).await.expect("timed out waiting for matching connection outcome")
}

fn start(f: &Fixture, receiver: &Arc<ObservationReceiver>) -> (SocketAddr, quinn::Endpoint, Outcomes) {
    let endpoint = listen("127.0.0.1:0".parse().unwrap(),
        server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (ep, r) = (endpoint.clone(), Arc::clone(receiver));
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let (r, tx) = (Arc::clone(&r), tx.clone());
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let remote = conn.remote_address();
                    let _ = tx.send((remote, handle_observation_connection(&conn, &r).await));
                }
            });
        }
    });
    (addr, endpoint, rx)
}

fn receiver(f: &Fixture) -> Arc<ObservationReceiver> {
    let grants = [((f.fingerprint("client.pem"), 7), "temperature".to_owned())];
    Arc::new(ObservationReceiver::new(grants, Some(ObservationStore::open(&f.p("msp.sqlite")).unwrap())).unwrap())
}

fn sample(sequence: u64, value: f64, ts: i64, sensor: &str, stream_id: u32) -> Frame {
    Frame { kind: OBSERVATION, stream_id, sequence, payload: serde_json::to_vec(&serde_json::json!(
        {"sensor": sensor, "value": value, "unit": "Cel", "timestamp_ms": ts})).unwrap() }
}

/// Publish frames on one connection and return the server's outcome for it.
async fn publish(f: &Fixture, who: &str, addr: SocketAddr, rx: &mut Outcomes, frames: &[Frame]) -> std::io::Result<usize> {
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p(&format!("{who}.pem")), &f.p(&format!("{who}.key")), &f.p("ca.pem")).unwrap()).unwrap();
    let remote = client.local_addr().unwrap();
    let conn = connect(&client, addr, "localhost").await.unwrap();
    for frame in frames {
        if send_frame(&conn, frame).await.is_err() { break; }
        // One bidirectional stream at a time: wait for the server to take the next one.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    outcome_for(rx, remote).await
}

#[tokio::test]
async fn sequence_state_survives_reconnect_and_restart() {
    let f = Fixture::new();
    let peer = f.fingerprint("client.pem");
    let r = receiver(&f);
    let (addr, endpoint, mut rx) = start(&f, &r);
    assert_eq!(publish(&f, "client", addr, &mut rx, &[sample(5, 20.0, 1000, "temperature", 7),
                                                       sample(6, 21.0, 1001, "temperature", 7)]).await.unwrap(), 2);
    // Reconnect: a replayed sequence is rejected and closes the connection.
    assert!(publish(&f, "client", addr, &mut rx, &[sample(6, 99.0, 1002, "temperature", 7)]).await.is_err());
    assert_eq!(r.latest(&peer, 7).unwrap().value, 21.0);
    endpoint.close(0u8.into(), b"restart");
    endpoint.wait_idle().await;
    drop(r);

    let r = receiver(&f);
    let (addr, _endpoint, mut rx) = start(&f, &r);
    assert_eq!(r.status(&peer, 7).unwrap().last_sequence, Some(6));
    assert!(r.latest(&peer, 7).is_none());
    assert!(publish(&f, "client", addr, &mut rx, &[sample(6, 99.0, 1002, "temperature", 7)]).await.is_err());
    assert!(publish(&f, "client", addr, &mut rx, &[sample(7, 99.0, 900, "temperature", 7)]).await.is_err());
    assert_eq!(publish(&f, "client", addr, &mut rx, &[sample(9, 22.0, 1003, "temperature", 7)]).await.unwrap(), 1);
    let status = r.status(&peer, 7).unwrap();
    assert_eq!((status.accepted, status.gaps, status.last_sequence), (3, 2, Some(9)));
}

#[tokio::test]
async fn grants_bind_certificate_stream_and_sensor() {
    let f = Fixture::new();
    let peer = f.fingerprint("client.pem");
    let r = receiver(&f);
    let (addr, _endpoint, mut rx) = start(&f, &r);
    for (who, frame) in [
        ("outsider", sample(1, 1.0, 1, "temperature", 7)),
        ("client", sample(1, 1.0, 1, "pressure", 7)),
        ("client", sample(1, 1.0, 1, "temperature", 8)),
        ("client", Frame { kind: 2, ..sample(1, 1.0, 1, "temperature", 7) }),
        ("client", Frame { payload: br#"{"sensor":"temperature","value":1,"unit":"Cel"}"#.to_vec(),
                           ..sample(1, 1.0, 1, "temperature", 7) }),
    ] {
        assert!(publish(&f, who, addr, &mut rx, &[frame]).await.is_err());
    }
    assert!(r.latest(&peer, 7).is_none());
    assert_eq!(publish(&f, "client", addr, &mut rx, &[sample(1, 1.0, 1, "temperature", 7)]).await.unwrap(), 1);
}

#[tokio::test]
async fn revoked_publisher_is_refused() {
    let f = Fixture::new();
    let peer = f.fingerprint("client.pem");
    let r = receiver(&f);
    let (addr, _endpoint, mut rx) = start(&f, &r);
    assert_eq!(publish(&f, "client", addr, &mut rx, &[sample(1, 1.0, 1, "temperature", 7)]).await.unwrap(), 1);
    r.revoke(&peer).unwrap();
    assert!(publish(&f, "client", addr, &mut rx, &[sample(2, 2.0, 2, "temperature", 7)]).await.is_err());
    assert_eq!(r.latest(&peer, 7).unwrap().value, 1.0);
}

/// Write raw bytes as streams on one connection (each entry is one finished stream).
async fn publish_raw(f: &Fixture, addr: SocketAddr, rx: &mut Outcomes, streams: &[Vec<u8>]) -> std::io::Result<usize> {
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p("client.pem"), &f.p("client.key"), &f.p("ca.pem")).unwrap()).unwrap();
    let remote = client.local_addr().unwrap();
    let conn = connect(&client, addr, "localhost").await.unwrap();
    for bytes in streams {
        let Ok((mut tx, _rx)) = conn.open_bi().await else { break };
        if tx.write_all(bytes).await.is_err() || tx.finish().is_err() { break; }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    outcome_for(rx, remote).await
}

fn wire(frames: &[Frame]) -> Vec<u8> {
    frames.iter().flat_map(|frame| mpcc_core::encode(frame).unwrap()).collect()
}

#[tokio::test]
async fn batched_stream_keeps_order_and_replay_rules() {
    let f = Fixture::new();
    let peer = f.fingerprint("client.pem");
    let r = receiver(&f);
    let (addr, _endpoint, mut rx) = start(&f, &r);
    let batch: Vec<Frame> = (1..=5).map(|i| sample(i, i as f64, 100 + i as i64, "temperature", 7)).collect();
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p("client.pem"), &f.p("client.key"), &f.p("ca.pem")).unwrap()).unwrap();
    let remote = client.local_addr().unwrap();
    let conn = connect(&client, addr, "localhost").await.unwrap();
    send_frames(&conn, &batch[..3]).await.unwrap();
    send_frames(&conn, &batch[3..]).await.unwrap();
    // The client API refuses empty and oversized batches before sending.
    assert!(send_frames(&conn, &[]).await.is_err());
    assert!(send_frames(&conn, &vec![batch[0].clone(); MAX_FRAMES_PER_STREAM + 1]).await.is_err());
    tokio::time::sleep(Duration::from_millis(200)).await;
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    assert_eq!(outcome_for(&mut rx, remote).await.unwrap(), 5);
    assert_eq!(r.latest(&peer, 7).unwrap().value, 5.0);

    // Replay inside a batch: frames before it stay accepted, the replay closes the connection.
    let replay = wire(&[sample(6, 6.0, 106, "temperature", 7), sample(6, 66.0, 107, "temperature", 7),
                        sample(7, 7.0, 108, "temperature", 7)]);
    assert!(publish_raw(&f, addr, &mut rx, &[replay]).await.is_err());
    assert_eq!(r.status(&peer, 7).unwrap().last_sequence, Some(6));
    // Out-of-order inside a batch is rejected the same way.
    let reordered = wire(&[sample(9, 9.0, 110, "temperature", 7), sample(8, 8.0, 111, "temperature", 7)]);
    assert!(publish_raw(&f, addr, &mut rx, &[reordered]).await.is_err());
    assert_eq!(r.status(&peer, 7).unwrap().last_sequence, Some(9));
}

#[tokio::test]
async fn malformed_batches_are_rejected() {
    let f = Fixture::new();
    let peer = f.fingerprint("client.pem");
    let r = receiver(&f);
    let (addr, _endpoint, mut rx) = start(&f, &r);
    // A complete frame followed by a truncated one.
    let mut truncated = wire(&[sample(1, 1.0, 1, "temperature", 7), sample(2, 2.0, 2, "temperature", 7)]);
    truncated.truncate(truncated.len() - 3);
    assert!(publish_raw(&f, addr, &mut rx, &[truncated]).await.is_err());
    assert_eq!(r.status(&peer, 7).unwrap().last_sequence, Some(1));
    // An empty stream.
    assert!(publish_raw(&f, addr, &mut rx, &[Vec::new()]).await.is_err());
    // More frames on one stream than the per-stream bound.
    let long: Vec<Frame> = (0..=MAX_FRAMES_PER_STREAM as u64)
        .map(|i| sample(10 + i, 1.0, 10 + i as i64, "temperature", 7)).collect();
    assert!(publish_raw(&f, addr, &mut rx, &[wire(&long)]).await.is_err());
    assert_eq!(r.status(&peer, 7).unwrap().last_sequence, Some(10 + MAX_FRAMES_PER_STREAM as u64 - 1));
}
