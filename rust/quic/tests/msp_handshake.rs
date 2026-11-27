//! Authenticated MSP observations over real QUIC: grants, reconnect and restart recovery.
mod common;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use common::Fixture;
use mpcc_core::Frame;
use mpcc_quic::{client_config, client_endpoint, connect, handle_observation_connection, listen,
                send_frame, server_config};
use mpcc_quic::msp::{ObservationReceiver, ObservationStore, OBSERVATION};

type Outcomes = tokio::sync::mpsc::UnboundedReceiver<std::io::Result<usize>>;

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
                    let _ = tx.send(handle_observation_connection(&conn, &r).await);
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
    let conn = connect(&client, addr, "localhost").await.unwrap();
    for frame in frames {
        if send_frame(&conn, frame).await.is_err() { break; }
        // One bidirectional stream at a time: wait for the server to take the next one.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap()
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
