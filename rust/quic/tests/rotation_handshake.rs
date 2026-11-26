//! Key rotation, X.509 CRLs and durable revocation over real QUIC/TLS 1.3.
mod common;
use std::{fs, net::SocketAddr, sync::Arc, time::Duration};
use common::Fixture;
use mpcc_core::Frame;
use mpcc_quic::{Capabilities, Grant, client_config, client_endpoint, connect,
                handle_lifecycle_connection, listen, receive_frame, send_frame};
use mpcc_quic::credentials::CredentialStore;
use mpcc_quic::lifecycle::CommandLedger;
use mpcc_quic::replay::unix_time_ms;
use mpcc_quic::rotation::{reload_server, verify_client_chain, TlsMaterial};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Extra PKI on top of the shared fixture: a CA database for CRLs, a second
/// client key for the same peer, and a second CA with its own server cert.
fn pki() -> Fixture {
    let f = Fixture::new();
    fs::write(f.p("ca.cnf"), "[ca]\ndefault_ca = d\n[d]\ndatabase = index.txt\ncrlnumber = crlnumber\n\
                              default_md = sha256\ndefault_crl_days = 1\n").unwrap();
    fs::write(f.p("index.txt"), "").unwrap();
    fs::write(f.p("crlnumber"), "01\n").unwrap();
    issue(&f, "client2", "ca", "extendedKeyUsage=clientAuth\n");
    f.run(&["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=ca2","-keyout","ca2.key","-out","ca2.pem"]);
    issue(&f, "server2", "ca2", "subjectAltName=DNS:localhost\n");
    issue(&f, "client_ca2", "ca2", "extendedKeyUsage=clientAuth\n");
    fs::write(f.p("both.pem"), [fs::read(f.p("ca.pem")).unwrap(), fs::read(f.p("ca2.pem")).unwrap()].concat()).unwrap();
    publish_crl(&f, &[]);
    f
}

fn issue(f: &Fixture, name: &str, ca: &str, ext: &str) {
    f.run(&["req","-newkey","rsa:2048","-nodes","-subj",&format!("/CN={name}"),"-keyout",&format!("{name}.key"),"-out",&format!("{name}.csr")]);
    fs::write(f.p(&format!("{name}.ext")), ext).unwrap();
    f.run(&["x509","-req","-in",&format!("{name}.csr"),"-CA",&format!("{ca}.pem"),"-CAkey",&format!("{ca}.key"),
            "-CAcreateserial","-days","1","-out",&format!("{name}.pem"),"-extfile",&format!("{name}.ext")]);
}

fn publish_crl(f: &Fixture, revoke: &[&str]) {
    for name in revoke {
        f.run(&["ca","-config","ca.cnf","-keyfile","ca.key","-cert","ca.pem","-revoke",&format!("{name}.pem")]);
    }
    f.run(&["ca","-config","ca.cnf","-keyfile","ca.key","-cert","ca.pem","-gencrl","-out","ca.crl"]);
}

fn material(f: &Fixture, server: &str, ca: &str) -> TlsMaterial {
    TlsMaterial { cert: f.p(&format!("{server}.pem")), key: f.p(&format!("{server}.key")),
                  ca: f.p(ca), crl: Some(f.p("ca.crl")) }
}

struct Server { addr: SocketAddr, endpoint: quinn::Endpoint, task: tokio::task::JoinHandle<()> }

impl Server {
    fn start(material: &TlsMaterial, policy: &Arc<Capabilities>, ledger: &Arc<CommandLedger>) -> Self {
        let endpoint = listen("127.0.0.1:0".parse().unwrap(), material.server_config().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (ep, p, l) = (endpoint.clone(), Arc::clone(policy), Arc::clone(ledger));
        let task = tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let (p, l) = (Arc::clone(&p), Arc::clone(&l));
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await { let _ = handle_lifecycle_connection(&conn, &p, &l).await; }
                });
            }
        });
        Self { addr, endpoint, task }
    }
    async fn stop(self) {
        self.endpoint.close(0u8.into(), b"stop");
        self.endpoint.wait_idle().await;
        self.task.abort();
        let _ = self.task.await;
    }
}

struct Client { endpoint: quinn::Endpoint, conn: quinn::Connection, seq: u64 }

impl Client {
    async fn connect(f: &Fixture, addr: SocketAddr, who: &str, trust: &str) -> std::io::Result<Self> {
        let endpoint = client_endpoint("127.0.0.1:0".parse().unwrap(),
            client_config(&f.p(&format!("{who}.pem")), &f.p(&format!("{who}.key")), &f.p(trust)).unwrap()).unwrap();
        let conn = connect(&endpoint, addr, "localhost").await?;
        Ok(Self { endpoint, conn, seq: 0 })
    }
    /// One request; `None` when the server refused it (or never completed the handshake).
    async fn call(&mut self, envelope: Value) -> Option<String> {
        self.seq += 1;
        let frame = Frame { kind: 2, stream_id: 1, sequence: self.seq, payload: serde_json::to_vec(&envelope).unwrap() };
        send_frame(&self.conn, &frame).await.ok()?;
        let reply = receive_frame(&self.conn).await.ok()?;
        let value: Value = serde_json::from_slice(&reply.payload).ok()?;
        Some(value["state"].as_str()?.to_owned())
    }
    fn server_fingerprint(&self) -> String {
        let chain = self.conn.peer_identity().unwrap()
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().unwrap();
        format!("{:x}", Sha256::digest(chain[0].as_ref()))
    }
    async fn close(self) {
        self.conn.close(0u8.into(), b"done");
        self.endpoint.wait_idle().await;
    }
}

/// A connection attempt whose first request gets a reply. With TLS 1.3 a
/// client certificate is verified after the client considers the handshake
/// done, so a refused certificate shows up as a failed first request.
async fn accepted(f: &Fixture, addr: SocketAddr, who: &str, trust: &str, envelope: Value) -> Option<String> {
    let mut client = Client::connect(f, addr, who, trust).await.ok()?;
    let reply = tokio::time::timeout(Duration::from_secs(10), client.call(envelope)).await.ok().flatten();
    client.close().await;
    reply
}

fn submit(id: &str) -> Value {
    json!({"op": "submit", "command_id": id, "deadline_ms": unix_time_ms().unwrap() + 60_000,
           "action": {"name": "inspect", "target": "sim-room"}})
}
fn status(id: &str) -> Value { json!({"op": "status", "command_id": id}) }

fn policy(f: &Fixture, store: CredentialStore) -> Arc<Capabilities> {
    Arc::new(Capabilities::with_credentials([Grant { certificate_sha256: f.fingerprint("client.pem"),
        action: "inspect".into(), target: "sim-room".into() }], store))
}

fn ledger(f: &Fixture) -> Arc<CommandLedger> {
    Arc::new(CommandLedger::open(&f.p("lifecycle.sqlite"), 100, unix_time_ms().unwrap()).unwrap())
}

#[tokio::test]
async fn crl_reload_refuses_revoked_client_without_restart() {
    let f = pki();
    let (policy, ledger) = (policy(&f, CredentialStore::in_memory().unwrap()), ledger(&f));
    let s = Server::start(&material(&f, "server", "ca.pem"), &policy, &ledger);
    let mut open = Client::connect(&f, s.addr, "client", "ca.pem").await.unwrap();
    assert_eq!(open.call(submit("before")).await.as_deref(), Some("accepted"));

    publish_crl(&f, &["client"]);
    assert!(verify_client_chain(&f.p("ca.pem"), Some(&f.p("ca.crl")), &f.p("client.pem")).is_err());
    reload_server(&s.endpoint, &material(&f, "server", "ca.pem")).unwrap();

    // The CRL is a handshake check: new connections with the revoked key fail...
    assert_eq!(accepted(&f, s.addr, "client", "ca.pem", status("before")).await, None);
    // ...while unrevoked keys, including the same peer's next key, are unaffected.
    policy.credentials().rotate(&f.fingerprint("client.pem"), &f.fingerprint("client2.pem"), 0,
                                unix_time_ms().unwrap()).unwrap();
    assert_eq!(accepted(&f, s.addr, "client2", "ca.pem", status("before")).await.as_deref(), Some("accepted"));
    // The already-open session was established before the reload; the durable
    // rotation (grace 0) retires its key, so its next request is refused too.
    assert_eq!(open.call(status("before")).await, None);
    open.close().await;
    s.stop().await;
}

#[tokio::test]
async fn missing_or_bad_crl_fails_closed_and_keeps_old_config() {
    let f = pki();
    let (policy, ledger) = (policy(&f, CredentialStore::in_memory().unwrap()), ledger(&f));
    let s = Server::start(&material(&f, "server", "ca.pem"), &policy, &ledger);
    fs::write(f.p("bad.crl"), "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n").unwrap();
    let mut broken = material(&f, "server2", "ca.pem");
    broken.crl = Some(f.p("bad.crl"));
    assert!(reload_server(&s.endpoint, &broken).is_err());
    broken.crl = Some(f.p("missing.crl"));
    assert!(reload_server(&s.endpoint, &broken).is_err());
    // A CRL from a different CA than the client's issuer means unknown status: refused.
    assert!(verify_client_chain(&f.p("both.pem"), None, &f.p("client_ca2.pem")).is_ok());
    assert!(verify_client_chain(&f.p("both.pem"), Some(&f.p("ca.crl")), &f.p("client_ca2.pem")).is_err());
    assert!(verify_client_chain(&f.p("both.pem"), Some(&f.p("ca.crl")), &f.p("client.pem")).is_ok());
    // The previous credentials are still in service.
    let client = Client::connect(&f, s.addr, "client", "ca.pem").await.unwrap();
    assert_eq!(client.server_fingerprint(), f.fingerprint("server.pem"));
    client.close().await;
    s.stop().await;
}

#[tokio::test]
async fn server_certificate_rotates_without_dropping_connections() {
    let f = pki();
    let (policy, ledger) = (policy(&f, CredentialStore::in_memory().unwrap()), ledger(&f));
    let s = Server::start(&material(&f, "server", "ca.pem"), &policy, &ledger);
    let mut old = Client::connect(&f, s.addr, "client", "both.pem").await.unwrap();
    assert_eq!(old.server_fingerprint(), f.fingerprint("server.pem"));
    assert_eq!(old.call(submit("x")).await.as_deref(), Some("accepted"));

    // New server key from a new CA; client CAs unchanged.
    reload_server(&s.endpoint, &material(&f, "server2", "ca.pem")).unwrap();
    assert_eq!(old.call(status("x")).await.as_deref(), Some("accepted"), "open connection survives");
    let fresh = Client::connect(&f, s.addr, "client", "both.pem").await.unwrap();
    assert_eq!(fresh.server_fingerprint(), f.fingerprint("server2.pem"));
    fresh.close().await;
    // A client that never learned the new CA can no longer connect.
    assert!(Client::connect(&f, s.addr, "client", "ca.pem").await.is_err());
    old.close().await;
    s.stop().await;
}

#[tokio::test]
async fn client_key_rotation_keeps_commands_and_survives_restart() {
    let f = pki();
    let store_path = f.p("credentials.sqlite");
    let old_fp = f.fingerprint("client.pem");
    let new_fp = f.fingerprint("client2.pem");
    let ledger = ledger(&f);
    let p = policy(&f, CredentialStore::open(&store_path).unwrap());
    let s = Server::start(&material(&f, "server", "ca.pem"), &p, &ledger);
    assert_eq!(accepted(&f, s.addr, "client", "ca.pem", submit("c1")).await.as_deref(), Some("accepted"));
    // Before rotation the new key has no grant.
    assert_eq!(accepted(&f, s.addr, "client2", "ca.pem", status("c1")).await, None);

    // Rotate through a second handle on the same file (an operator process).
    CredentialStore::open(&store_path).unwrap().rotate(&old_fp, &new_fp, 400, unix_time_ms().unwrap()).unwrap();
    // Overlap: both keys work and the new key sees the commands of the old one.
    assert_eq!(accepted(&f, s.addr, "client2", "ca.pem", status("c1")).await.as_deref(), Some("accepted"));
    assert_eq!(accepted(&f, s.addr, "client", "ca.pem", submit("c2")).await.as_deref(), Some("accepted"));
    assert_eq!(accepted(&f, s.addr, "client2", "ca.pem", submit("c2")).await, None, "same principal: replay");
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(accepted(&f, s.addr, "client", "ca.pem", status("c1")).await, None, "retired");
    s.stop().await;

    // Restart with a fresh process view of the store.
    let p = policy(&f, CredentialStore::open(&store_path).unwrap());
    let s = Server::start(&material(&f, "server", "ca.pem"), &p, &ledger);
    assert_eq!(accepted(&f, s.addr, "client", "ca.pem", status("c1")).await, None);
    let mut open = Client::connect(&f, s.addr, "client2", "ca.pem").await.unwrap();
    assert_eq!(open.call(status("c2")).await.as_deref(), Some("accepted"));
    // Durable revocation by another process applies to the open connection.
    CredentialStore::open(&store_path).unwrap().revoke(&new_fp, unix_time_ms().unwrap(), Some("lost")).unwrap();
    assert_eq!(open.call(status("c2")).await, None);
    open.close().await;
    s.stop().await;
    let p = policy(&f, CredentialStore::open(&store_path).unwrap());
    assert!(p.check_not_revoked(&new_fp).is_err() && p.check_not_revoked(&old_fp).is_err());
}
