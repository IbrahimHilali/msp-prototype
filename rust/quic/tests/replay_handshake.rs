//! Real QUIC reconnect/restart replay integration tests using disposable OpenSSL certs.
use std::{fs, net::SocketAddr, path::PathBuf, process::Command, sync::Arc};
use mpcc_core::Frame;
use mpcc_quic::{Capabilities, Grant, client_config, client_endpoint, connect,
                handle_replay_protected_action, listen, receive_frame, replay::ReplayLedger,
                send_frame, server_config};
use sha2::{Digest, Sha256};

struct Fixture { root: PathBuf }
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("mpcc-quic-replay-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&root).unwrap();
        let this = Self { root };
        this.run(&["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=ca","-keyout","ca.key","-out","ca.pem"]);
        for name in ["server","client","outsider"] {
            this.run(&["req","-newkey","rsa:2048","-nodes",
                "-subj",&format!("/CN={name}"),"-keyout",&format!("{name}.key"),
                "-out",&format!("{name}.csr")]);
            fs::write(this.p(&format!("{name}.ext")),
                if name == "server" { "subjectAltName=DNS:localhost\n" }
                else { "extendedKeyUsage=clientAuth\n" }).unwrap();
            this.run(&["x509","-req","-in",&format!("{name}.csr"),"-CA","ca.pem",
                "-CAkey","ca.key","-CAcreateserial","-days","1",
                "-out",&format!("{name}.pem"),"-extfile",&format!("{name}.ext")]);
        }
        this
    }
    fn p(&self, name: &str) -> PathBuf { self.root.join(name) }
    fn run(&self, args: &[&str]) {
        let result = Command::new("openssl").args(args).current_dir(&self.root).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    }
    fn fingerprint(&self, name: &str) -> String {
        let result = Command::new("openssl").args(["x509","-in",name,"-outform","DER"])
            .current_dir(&self.root).output().unwrap();
        assert!(result.status.success());
        format!("{:x}", Sha256::digest(result.stdout))
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); } }

#[tokio::test]
async fn replay_denied_after_reconnect_and_server_restart() {
    let f = Fixture::new();
    let path = f.p("replay.sqlite");
    let policy = Arc::new(Capabilities::new([Grant {
        certificate_sha256: f.fingerprint("client.pem"),
        action: "inspect".into(), target: "sim-room".into()
    }]));
    // The ledger rejects deadlines more than five minutes ahead, so use a
    // fresh deadline inside that window instead of a far-future constant.
    let deadline_ms = mpcc_quic::replay::unix_time_ms().unwrap() + 240_000;
    let payload = format!(
        r#"{{"command_id":"cmd-1","deadline_ms":{deadline_ms},"action":{{"name":"inspect","target":"sim-room"}}}}"#
    ).into_bytes();
    for iteration in 0..3 {
        // Reopening both server endpoint and database simulates a server restart.
        let ledger = Arc::new(ReplayLedger::open(&path, 100).unwrap());
        let server = listen("127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            server_config(&f.p("server.pem"), &f.p("server.key"), &f.p("ca.pem")).unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let p = Arc::clone(&policy);
        let l = Arc::clone(&ledger);
        let task = tokio::spawn(async move {
            for attempt in 0..if iteration == 0 { 2 } else { 1 } {
                let incoming = tokio::time::timeout(std::time::Duration::from_secs(5),
                    server.accept()).await.unwrap().unwrap();
                let conn = incoming.await.unwrap();
                let result = handle_replay_protected_action(&conn, &p, &l).await;
                if iteration == 0 && attempt == 0 {
                    result.unwrap();
                    tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed()).await.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
                }
            }
        });
        let client = client_endpoint("127.0.0.1:0".parse().unwrap(),
            client_config(&f.p("client.pem"), &f.p("client.key"), &f.p("ca.pem")).unwrap()).unwrap();
        let count = if iteration == 0 { 2 } else { 1 };
        for attempt in 0..count {
            let conn = connect(&client, addr, "localhost").await.unwrap();
            send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 1,
                payload: payload.clone() }).await.unwrap();
            if iteration == 0 && attempt == 0 {
                let reply = receive_frame(&conn).await.unwrap();
                assert_eq!(reply.payload, b"accepted-for-simulation");
            } else {
                assert!(receive_frame(&conn).await.is_err());
            }
            conn.close(0u8.into(), b"done");
        }
        task.await.unwrap();
        let record = ledger.accepted_command(&f.fingerprint("client.pem"), "cmd-1").unwrap().unwrap();
        assert_eq!(record.action, "inspect");
        assert_eq!(record.target, "sim-room");
        assert_eq!(record.deadline_ms, deadline_ms);
        assert!(ledger.accepted_command(&f.fingerprint("outsider.pem"), "cmd-1").unwrap().is_none());
    }
}

#[tokio::test]
async fn ledger_rejects_expired_and_duplicate_without_network() {
    let f = Fixture::new();
    let ledger = ReplayLedger::open(&f.p("ledger.sqlite"), 2).unwrap();
    assert!(ledger.claim("peer", "expired", 10, 10).is_err());
    ledger.claim("peer", "cmd", 2000, 1000).unwrap();
    assert!(ledger.claim("peer", "cmd", 2000, 1000).is_err());
}
