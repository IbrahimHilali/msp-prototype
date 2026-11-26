//! Opt-in non-loopback QUIC: the authenticated lifecycle over a real host address.
//! Skips (with a message) when the host has no non-loopback IPv4 address.
mod common;
use std::{net::{IpAddr, SocketAddr, UdpSocket}, sync::{atomic::{AtomicUsize, Ordering}, Arc}};
use common::Fixture;
use mpcc_core::Frame;
use mpcc_quic::{Capabilities, Grant, client_config, handle_lifecycle_connection, receive_frame, send_frame, server_config};
use mpcc_quic::lifecycle::CommandLedger;
use mpcc_quic::network::{admit, client_endpoint_scoped, connect_scoped, listen_scoped, Admission, Cidr, NetworkScope};
use mpcc_quic::replay::unix_time_ms;
use serde_json::{json, Value};

/// The host's primary non-loopback IPv4 address (a routing lookup; no packet is sent).
fn host_ip() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("203.0.113.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

fn host_net(ip: IpAddr) -> Cidr { Cidr::new(ip, 32).unwrap() }

struct Server { addr: SocketAddr, endpoint: quinn::Endpoint, retries: Arc<AtomicUsize>, refused: Arc<AtomicUsize> }

fn start(f: &Fixture, ip: IpAddr, scope: NetworkScope, policy: Arc<Capabilities>) -> Server {
    let ledger = Arc::new(CommandLedger::open(&f.p("net.sqlite"), 100, unix_time_ms().unwrap()).unwrap());
    let config = server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap();
    let endpoint = listen_scoped(SocketAddr::new(ip, 0), config, &scope).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (retries, refused) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (ep, r, x) = (endpoint.clone(), Arc::clone(&retries), Arc::clone(&refused));
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            match admit(incoming, &scope) {
                Ok(incoming) => {
                    let (p, l) = (Arc::clone(&policy), Arc::clone(&ledger));
                    tokio::spawn(async move {
                        if let Ok(conn) = incoming.await { let _ = handle_lifecycle_connection(&conn, &p, &l).await; }
                    });
                }
                Err(Admission::RetrySent) => { r.fetch_add(1, Ordering::SeqCst); }
                Err(Admission::Refused) => { x.fetch_add(1, Ordering::SeqCst); }
            }
        }
    });
    Server { addr, endpoint, retries, refused }
}

async fn request(f: &Fixture, ip: IpAddr, server: SocketAddr, scope: &NetworkScope, envelopes: &[Value]) -> std::io::Result<Vec<Value>> {
    let client = client_endpoint_scoped(SocketAddr::new(ip, 0),
        client_config(&f.p("client.pem"), &f.p("client.key"), &f.p("ca.pem")).unwrap())?;
    let conn = connect_scoped(&client, server, "localhost", scope).await?;
    let mut replies = Vec::new();
    for (seq, envelope) in envelopes.iter().enumerate() {
        send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: seq as u64 + 1,
                                   payload: serde_json::to_vec(envelope).unwrap() }).await?;
        replies.push(serde_json::from_slice(&receive_frame(&conn).await?.payload).unwrap());
    }
    conn.close(0u8.into(), b"done");
    client.wait_idle().await;
    Ok(replies)
}

fn setup() -> (Fixture, Arc<Capabilities>) {
    let f = Fixture::new();
    let policy = Arc::new(Capabilities::new([Grant { certificate_sha256: f.fingerprint("client.pem"),
        action: "inspect".into(), target: "sim-room".into() }]));
    (f, policy)
}

#[tokio::test]
async fn lifecycle_over_allowed_host_address_with_retry_validation() {
    let Some(ip) = host_ip() else { eprintln!("skipped: no non-loopback IPv4 address"); return };
    let (f, policy) = setup();
    let scope = NetworkScope::allow([host_net(ip)]).unwrap();
    let server = start(&f, ip, scope.clone(), policy);
    assert!(!server.addr.ip().is_loopback());
    let deadline = unix_time_ms().unwrap() + 60_000;
    let replies = request(&f, ip, server.addr, &scope, &[
        json!({"op": "submit", "command_id": "net", "deadline_ms": deadline, "action": {"name": "inspect", "target": "sim-room"}}),
        json!({"op": "status", "command_id": "net"}),
        json!({"op": "cancel", "command_id": "net"}),
    ]).await.unwrap();
    let states: Vec<&str> = replies.iter().map(|r| r["state"].as_str().unwrap()).collect();
    assert_eq!(states, ["accepted", "accepted", "cancelled"]);
    assert_eq!(server.retries.load(Ordering::SeqCst), 1, "source address validated with one Retry");
    assert_eq!(server.refused.load(Ordering::SeqCst), 0);
    server.endpoint.close(0u8.into(), b"done");
}

#[tokio::test]
async fn peer_outside_scope_is_refused_before_tls() {
    let Some(ip) = host_ip() else { eprintln!("skipped: no non-loopback IPv4 address"); return };
    let (f, policy) = setup();
    let elsewhere: Cidr = "198.51.100.0/24".parse().unwrap();
    let server = start(&f, ip, NetworkScope::allow([elsewhere]).unwrap(), policy);
    let client_scope = NetworkScope::allow([host_net(ip)]).unwrap();
    assert!(request(&f, ip, server.addr, &client_scope, &[json!({"op": "status", "command_id": "x"})]).await.is_err());
    assert_eq!(server.refused.load(Ordering::SeqCst), 1);
    assert_eq!(server.retries.load(Ordering::SeqCst), 0);
    server.endpoint.close(0u8.into(), b"done");
}

#[tokio::test]
async fn scoped_setup_fails_closed() {
    let (f, _) = setup();
    let config = || server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap();
    let lan = NetworkScope::allow(["192.0.2.0/24".parse().unwrap()]).unwrap();
    // Wildcard binds are refused even with a scope.
    assert!(listen_scoped("0.0.0.0:0".parse().unwrap(), config(), &lan).is_err());
    assert!(listen_scoped("[::]:0".parse().unwrap(), config(), &lan).is_err());
    // Loopback still works with the default scope.
    assert!(listen_scoped("127.0.0.1:0".parse().unwrap(), config(), &NetworkScope::loopback()).is_ok());
    if let Some(ip) = host_ip() {
        // A non-loopback listener needs an explicit scope.
        assert!(listen_scoped(SocketAddr::new(ip, 0), config(), &NetworkScope::loopback()).is_err());
        // The client refuses a remote outside its own scope without sending anything.
        let client = client_endpoint_scoped(SocketAddr::new(ip, 0),
            client_config(&f.p("client.pem"), &f.p("client.key"), &f.p("ca.pem")).unwrap()).unwrap();
        let err = connect_scoped(&client, "198.51.100.7:4433".parse().unwrap(), "localhost", &lan).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
