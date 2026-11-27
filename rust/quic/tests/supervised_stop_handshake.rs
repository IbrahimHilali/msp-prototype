//! MRP `stop` over real QUIC/TLS 1.3 reaches the safety supervisor before the ledger.
//! Simulated actuators only; no hardware is touched.
mod common;
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
use common::Fixture;
use mpcc_core::Frame;
use mpcc_quic::{Capabilities, Grant, client_config, client_endpoint, connect,
                handle_supervised_lifecycle_connection, listen, receive_frame, send_frame, server_config};
use mpcc_quic::lifecycle::CommandLedger;
use mpcc_quic::replay::unix_time_ms;
use mpcc_quic::safety::{simulated::SimulatedActuator, AxisLimits, Clock, SafetyConfig, SafetySupervisor,
                        StopRouter, monotonic_ms};
use serde_json::{json, Value};

fn supervisor() -> Arc<SafetySupervisor> {
    let clock: Clock = Arc::new(monotonic_ms);
    let device = Arc::new(SimulatedActuator::new(&["joint"], Arc::clone(&clock), &[]));
    let limits = BTreeMap::from([("joint".to_owned(), AxisLimits::new(-1.0, 1.0, 1.0, 0.1).unwrap())]);
    let mut config = SafetyConfig::new(limits, vec![]).unwrap();
    config.heartbeat_timeout_ms = 60_000;
    config.feedback_timeout_ms = 60_000;
    let sup = Arc::new(SafetySupervisor::new(device, config, clock).unwrap());
    sup.heartbeat();
    sup.reset("test-operator").unwrap();
    sup
}

fn grant(f: &Fixture, action: &str, target: &str) -> Grant {
    Grant { certificate_sha256: f.fingerprint("client.pem"), action: action.into(), target: target.into() }
}

fn submit(id: &str, name: &str, target: &str) -> Value {
    json!({"op": "submit", "command_id": id, "deadline_ms": unix_time_ms().unwrap() + 60_000,
           "action": {"name": name, "target": target}})
}

/// Send one envelope on a fresh connection; `None` when the server closed it without a reply.
async fn request(f: &Fixture, addr: SocketAddr, who: &str, envelope: &Value) -> Option<Value> {
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p(&format!("{who}.pem")), &f.p(&format!("{who}.key")), &f.p("ca.pem")).unwrap()).unwrap();
    let conn = connect(&client, addr, "localhost").await.unwrap();
    let reply = async {
        send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 1,
                                   payload: serde_json::to_vec(envelope).unwrap() }).await.ok()?;
        let reply = receive_frame(&conn).await.ok()?;
        serde_json::from_slice::<Value>(&reply.payload).ok()
    }.await;
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    reply
}

#[tokio::test]
async fn authorized_stop_trips_supervisor_even_when_ledger_rejects() {
    let f = Fixture::new();
    let policy = Arc::new(Capabilities::new([grant(&f, "stop", "arm-1"), grant(&f, "stop", "everything"),
                                             grant(&f, "inspect", "arm-1")]));
    // Capacity 2: the ledger fills up during the test.
    let ledger = Arc::new(CommandLedger::open(&f.p("lifecycle.sqlite"), 2, unix_time_ms().unwrap()).unwrap());
    let (arm1, arm2) = (supervisor(), supervisor());
    let router = Arc::new(StopRouter::new([("arm-1".to_owned(), Arc::clone(&arm1)),
                                           ("arm-2".to_owned(), Arc::clone(&arm2))]));
    let endpoint = listen("127.0.0.1:0".parse().unwrap(),
        server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (ep, p, l, r) = (endpoint.clone(), Arc::clone(&policy), Arc::clone(&ledger), Arc::clone(&router));
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let (p, l, r) = (Arc::clone(&p), Arc::clone(&l), Arc::clone(&r));
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = handle_supervised_lifecycle_connection(&conn, &p, &l, &r).await;
                }
            });
        }
    });

    // Inspect never stops anything.
    let reply = request(&f, addr, "client", &submit("i1", "inspect", "arm-1")).await.unwrap();
    assert_eq!(reply["state"], "accepted");
    assert!(arm1.armed() && arm2.armed());

    // An outsider without a stop grant is refused before any device is touched.
    assert!(request(&f, addr, "outsider", &submit("x1", "stop", "arm-1")).await.is_none());
    assert!(arm1.armed() && arm2.armed());

    // Authorized stop: only arm-1 latches, and the ledger records it.
    let reply = request(&f, addr, "client", &submit("s1", "stop", "arm-1")).await.unwrap();
    assert_eq!(reply["state"], "accepted");
    assert!(!arm1.armed() && arm2.armed());
    assert!(arm1.trip_reasons().iter().any(|r| r.starts_with("estop:mrp:") && r.ends_with(":arm-1")));

    // Re-arm, then replay the same command ID: the ledger rejects it as a duplicate
    // (and is full), but the stop has already reached the supervisor.
    arm1.heartbeat();
    arm1.reset("test-operator").unwrap();
    assert!(request(&f, addr, "client", &submit("s1", "stop", "arm-1")).await.is_none());
    assert!(!arm1.armed(), "a ledger rejection must not block a stop");

    // Unknown target stops every device, even with a full ledger.
    arm1.heartbeat();
    arm1.reset("test-operator").unwrap();
    assert!(request(&f, addr, "client", &submit("s2", "stop", "everything")).await.is_none());
    assert!(!arm1.armed() && !arm2.armed());

    // A revoked certificate cannot stop anything.
    for sup in [&arm1, &arm2] { sup.heartbeat(); sup.reset("test-operator").unwrap(); }
    policy.revoke(&f.fingerprint("client.pem")).unwrap();
    assert!(request(&f, addr, "client", &submit("s3", "stop", "arm-1")).await.is_none());
    assert!(arm1.armed() && arm2.armed());

    endpoint.close(0u8.into(), b"done");
    endpoint.wait_idle().await;
    task.abort();
}
