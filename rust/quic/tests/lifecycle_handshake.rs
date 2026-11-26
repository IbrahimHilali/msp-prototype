//! Authenticated MRP lifecycle over real QUIC/TLS 1.3: reconnect, restart and recovery.
mod common;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use common::Fixture;
use mpcc_core::Frame;
use mpcc_quic::{Capabilities, Grant, LIFECYCLE_REJECTED, client_config, client_endpoint, connect,
                handle_lifecycle_connection, listen, receive_frame, send_frame, server_config};
use mpcc_quic::lifecycle::{CommandLedger, CommandState};
use mpcc_quic::replay::unix_time_ms;
use serde_json::{json, Value};

struct Server {
    addr: SocketAddr,
    ledger: Arc<CommandLedger>,
    task: tokio::task::JoinHandle<()>,
    endpoint: quinn::Endpoint,
}

impl Server {
    fn start(f: &Fixture, policy: &Arc<Capabilities>) -> Self {
        let ledger = Arc::new(CommandLedger::open(&f.p("lifecycle.sqlite"), 100, unix_time_ms().unwrap()).unwrap());
        let endpoint = listen("127.0.0.1:0".parse().unwrap(),
            server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (ep, p, l) = (endpoint.clone(), Arc::clone(policy), Arc::clone(&ledger));
        let task = tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let (p, l) = (Arc::clone(&p), Arc::clone(&l));
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let _ = handle_lifecycle_connection(&conn, &p, &l).await;
                    }
                });
            }
        });
        Self { addr, ledger, task, endpoint }
    }
    async fn stop(self) {
        self.endpoint.close(0u8.into(), b"restart");
        self.endpoint.wait_idle().await;
        self.task.abort();
        let _ = self.task.await;
        drop(self.ledger);
    }
}

/// Send each envelope on one connection; `None` marks the point where the server closed it.
async fn session(f: &Fixture, addr: SocketAddr, who: &str, envelopes: &[Value]) -> Vec<Option<Value>> {
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p(&format!("{who}.pem")), &f.p(&format!("{who}.key")), &f.p("ca.pem")).unwrap()).unwrap();
    let conn = connect(&client, addr, "localhost").await.unwrap();
    let mut replies = Vec::new();
    for (seq, envelope) in envelopes.iter().enumerate() {
        let frame = Frame { kind: 2, stream_id: 1, sequence: seq as u64 + 1,
                            payload: serde_json::to_vec(envelope).unwrap() };
        let reply = async {
            send_frame(&conn, &frame).await.ok()?;
            let reply = receive_frame(&conn).await.ok()?;
            assert_eq!((reply.kind, reply.sequence), (3, seq as u64 + 1));
            serde_json::from_slice::<Value>(&reply.payload).ok()
        }.await;
        let closed = reply.is_none();
        replies.push(reply);
        if closed {
            let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.unwrap();
            assert!(matches!(reason, quinn::ConnectionError::ApplicationClosed(ref c)
                if c.error_code == LIFECYCLE_REJECTED.into()), "{reason:?}");
            break;
        }
    }
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    replies
}

fn submit(id: &str) -> Value { submit_with(id, unix_time_ms().unwrap() + 60_000, "inspect", "sim-room") }
fn submit_with(id: &str, deadline: i64, name: &str, target: &str) -> Value {
    json!({"op": "submit", "command_id": id, "deadline_ms": deadline, "action": {"name": name, "target": target}})
}
fn op(kind: &str, id: &str) -> Value { json!({"op": kind, "command_id": id}) }
fn state(reply: &Option<Value>) -> &str { reply.as_ref().unwrap()["state"].as_str().unwrap() }

fn setup() -> (Fixture, Arc<Capabilities>, String) {
    let f = Fixture::new();
    let peer = f.fingerprint("client.pem");
    let policy = Arc::new(Capabilities::new([Grant {
        certificate_sha256: peer.clone(), action: "inspect".into(), target: "sim-room".into() }]));
    (f, policy, peer)
}

#[tokio::test]
async fn submit_status_cancel_on_one_connection() {
    let (f, policy, _) = setup();
    let s = Server::start(&f, &policy);
    let r = session(&f, s.addr, "client", &[submit("a"), op("status", "a"), op("cancel", "a"), op("status", "a")]).await;
    assert_eq!(r.iter().map(state).collect::<Vec<_>>(), ["accepted", "accepted", "cancelled", "cancelled"]);
    s.stop().await;
}

#[tokio::test]
async fn state_survives_reconnect_and_replay_is_rejected() {
    let (f, policy, peer) = setup();
    let s = Server::start(&f, &policy);
    assert_eq!(state(&session(&f, s.addr, "client", &[submit("b")]).await[0]), "accepted");
    s.ledger.transition(&peer, "b", CommandState::Running, unix_time_ms().unwrap()).unwrap();
    assert_eq!(state(&session(&f, s.addr, "client", &[op("status", "b")]).await[0]), "running");
    s.ledger.transition(&peer, "b", CommandState::Succeeded, unix_time_ms().unwrap()).unwrap();
    assert_eq!(session(&f, s.addr, "client", &[submit("b")]).await, [None]);
    assert_eq!(state(&session(&f, s.addr, "client", &[op("status", "b")]).await[0]), "succeeded");
    s.stop().await;
}

#[tokio::test]
async fn state_restored_after_server_restart() {
    let (f, policy, peer) = setup();
    let s = Server::start(&f, &policy);
    session(&f, s.addr, "client", &[submit("queued"), submit("active")]).await;
    s.ledger.transition(&peer, "active", CommandState::Running, unix_time_ms().unwrap()).unwrap();
    s.stop().await;

    let s = Server::start(&f, &policy);
    let r = session(&f, s.addr, "client", &[op("status", "queued"), op("status", "active")]).await;
    assert_eq!(r.iter().map(state).collect::<Vec<_>>(), ["accepted", "failed"]);
    assert_eq!(session(&f, s.addr, "client", &[submit("queued")]).await, [None]);
    assert_eq!(state(&session(&f, s.addr, "client", &[op("cancel", "queued")]).await[0]), "cancelled");
    s.stop().await;
}

#[tokio::test]
async fn other_certificate_cannot_observe_cancel_or_submit() {
    let (f, policy, _) = setup();
    let s = Server::start(&f, &policy);
    session(&f, s.addr, "client", &[submit("mine")]).await;
    for envelope in [op("status", "mine"), op("cancel", "mine"), submit("theirs")] {
        assert_eq!(session(&f, s.addr, "outsider", &[envelope]).await, [None]);
    }
    assert_eq!(state(&session(&f, s.addr, "client", &[op("status", "mine")]).await[0]), "accepted");
    s.stop().await;
}

#[tokio::test]
async fn rejections_close_without_reply_and_consume_nothing() {
    let (f, policy, _) = setup();
    let s = Server::start(&f, &policy);
    let now = unix_time_ms().unwrap();
    for envelope in [
        submit_with("x", now + 60_000, "stop", "sim-room"),
        submit_with("x", now + 60_000, "inspect", "other-room"),
        submit_with("x", now - 1, "inspect", "sim-room"),
        submit_with("x", now + 3_600_000, "inspect", "sim-room"),
        json!({"op": "execute", "command_id": "x"}),
        json!({"op": "status", "command_id": "x", "extra": 1}),
        op("status", "never-submitted"),
    ] {
        assert_eq!(session(&f, s.addr, "client", &[envelope]).await, [None]);
    }
    let r = session(&f, s.addr, "client", &[submit("x"), submit("x"), op("status", "x")]).await;
    assert_eq!(r.len(), 2);
    assert_eq!(state(&r[0]), "accepted");
    assert!(r[1].is_none());
    assert_eq!(state(&session(&f, s.addr, "client", &[op("status", "x")]).await[0]), "accepted");
    s.stop().await;
}

#[tokio::test]
async fn expiry_is_observed_after_reconnect() {
    let (f, policy, _) = setup();
    let s = Server::start(&f, &policy);
    session(&f, s.addr, "client", &[submit_with("short", unix_time_ms().unwrap() + 300, "inspect", "sim-room")]).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(state(&session(&f, s.addr, "client", &[op("status", "short")]).await[0]), "expired");
    assert_eq!(session(&f, s.addr, "client", &[op("cancel", "short")]).await, [None]);
    s.stop().await;
}

#[tokio::test]
async fn revocation_applies_to_open_connections_and_all_operations() {
    let (f, policy, peer) = setup();
    let s = Server::start(&f, &policy);
    let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
        client_config(&f.p("client.pem"), &f.p("client.key"), &f.p("ca.pem")).unwrap()).unwrap();
    let conn = connect(&client, s.addr, "localhost").await.unwrap();
    send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 1, payload: serde_json::to_vec(&submit("r")).unwrap() })
        .await.unwrap();
    assert_eq!(receive_frame(&conn).await.unwrap().kind, 3);
    policy.revoke(&peer).unwrap();
    // Same, still-open connection: the next request is refused and the connection closed.
    send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 2,
        payload: serde_json::to_vec(&op("status", "r")).unwrap() }).await.unwrap();
    assert!(receive_frame(&conn).await.is_err());
    for envelope in [op("status", "r"), op("cancel", "r"), submit("r2")] {
        assert_eq!(session(&f, s.addr, "client", &[envelope]).await, [None]);
    }
    assert_eq!(s.ledger.status(&peer, "r", unix_time_ms().unwrap()).unwrap().state, CommandState::Accepted);
    s.stop().await;
}
