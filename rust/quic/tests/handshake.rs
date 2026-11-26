//! Real localhost QUIC/TLS 1.3 handshake and capability rejection tests.
//! Requires OpenSSL CLI for disposable test certificates.
use std::{fs, net::SocketAddr, path::PathBuf, process::Command, time::Duration};
use mpcc_core::Frame;
use mpcc_quic::{client_config, client_endpoint, connect, handle_simulated_action, listen,
                receive_frame, send_frame, server_config, Capabilities, Grant};
use sha2::{Digest, Sha256};

struct Certs { root: PathBuf }
impl Certs {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("mpcc-quic-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&root).unwrap();
        let s = Self { root };
        s.openssl(&["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=trusted-ca","-keyout","ca.key","-out","ca.pem"]);
        s.openssl(&["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=rogue-ca","-keyout","rogue.key","-out","rogue.pem"]);
        for (name, ca) in [("server","ca"),("client","ca"),("outsider","ca"),("rogueclient","rogue")] {
            s.openssl(&["req","-newkey","rsa:2048","-nodes",
                        "-subj",&format!("/CN={name}"),"-keyout",&format!("{name}.key"),
                        "-out",&format!("{name}.csr")]);
            let ext = format!("{name}.ext");
            fs::write(s.p(&ext), if name == "server" { "subjectAltName=DNS:localhost\n" } else {
                "extendedKeyUsage=clientAuth\n"
            }).unwrap();
            s.openssl(&["x509","-req","-in",&format!("{name}.csr"),"-CA",&format!("{ca}.pem"),
                        "-CAkey",&format!("{ca}.key"),"-CAcreateserial","-days","1",
                        "-out",&format!("{name}.pem"),"-extfile",&ext]);
        }
        s
    }
    fn p(&self, name: &str) -> PathBuf { self.root.join(name) }
    fn openssl(&self, args: &[&str]) {
        let output = Command::new("openssl").args(args).current_dir(&self.root).output().unwrap();
        assert!(output.status.success(), "openssl: {}", String::from_utf8_lossy(&output.stderr));
    }
    fn fingerprint(&self, name: &str) -> String {
        let output = Command::new("openssl").args(["x509","-in",name,"-outform","DER"])
            .current_dir(&self.root).output().unwrap();
        assert!(output.status.success());
        format!("{:x}", Sha256::digest(output.stdout))
    }
}
impl Drop for Certs { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); } }

fn server(c: &Certs) -> quinn::Endpoint {
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    listen(addr, server_config(&c.p("server.pem"), &c.p("server.key"), &c.p("ca.pem")).unwrap()).unwrap()
}
fn client(c: &Certs, name: &str, ca: &str) -> quinn::Endpoint {
    client_endpoint("127.0.0.1:0".parse().unwrap(),
                    client_config(&c.p(&format!("{name}.pem")), &c.p(&format!("{name}.key")),
                                  &c.p(&format!("{ca}.pem"))).unwrap()).unwrap()
}

#[tokio::test]
async fn authorized_action_roundtrip_and_denied_capability() {
    let c = Certs::new();
    let server = server(&c);
    let address = server.local_addr().unwrap();
    let allowed = Capabilities::new([Grant { certificate_sha256: c.fingerprint("client.pem"),
        action: "inspect".into(), target: "sim-room".into() }]);
    let task = tokio::spawn(async move {
        for attempt in 0..3 {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept()).await
                .unwrap().unwrap();
            let connection = incoming.await.unwrap();
            let result = handle_simulated_action(&connection, &allowed).await;
            match attempt {
                0 => {
                    result.unwrap();
                    // Keep the server connection alive until the client reads its response.
                    tokio::time::timeout(Duration::from_secs(5), connection.closed()).await.unwrap();
                }
                1 => assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied),
                _ => assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData),
            }
        }
    });
    let authorized_endpoint = client(&c, "client", "ca");
    let connection = connect(&authorized_endpoint, address, "localhost").await.unwrap();
    send_frame(&connection, &Frame { kind: 2, stream_id: 9, sequence: 7,
        payload: br#"{"name":"inspect","target":"sim-room"}"#.to_vec() }).await.unwrap();
    let response = receive_frame(&connection).await.unwrap();
    assert_eq!(response.kind, 3);
    assert_eq!(response.payload, b"simulated-only");
    connection.close(0u8.into(), b"done");
    let outsider = client(&c, "outsider", "ca");
    let connection = connect(&outsider, address, "localhost").await.unwrap();
    send_frame(&connection, &Frame { kind: 2, stream_id: 1, sequence: 1,
        payload: br#"{"name":"inspect","target":"sim-room"}"#.to_vec() }).await.unwrap();
    assert!(receive_frame(&connection).await.is_err());
    let malformed = client(&c, "client", "ca");
    let connection = connect(&malformed, address, "localhost").await.unwrap();
    send_frame(&connection, &Frame { kind: 2, stream_id: 1, sequence: 2,
        payload: br#"{"name":"inspect","target":"sim-room","subject":"spoof"}"#.to_vec() }).await.unwrap();
    assert!(receive_frame(&connection).await.is_err());
    task.await.unwrap();
}

#[tokio::test]
async fn wrong_hostname_and_untrusted_server_ca_rejected() {
    let c = Certs::new();
    let server = server(&c);
    let address = server.local_addr().unwrap();
    let _acceptor = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let _ = incoming.await;
        }
    });
    let trusted = client(&c, "client", "ca");
    assert!(connect(&trusted, address, "not-localhost").await.is_err());
    let wrong_ca = client(&c, "client", "rogue");
    assert!(connect(&wrong_ca, address, "localhost").await.is_err());
}

#[tokio::test]
async fn unknown_action_and_target_denied() {
    let c = Certs::new();
    let server = server(&c);
    let address = server.local_addr().unwrap();
    let policy = Capabilities::new([Grant {
        certificate_sha256: c.fingerprint("client.pem"),
        action: "inspect".into(), target: "sim-room".into(),
    }]);
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept())
                .await.unwrap().unwrap();
            let conn = incoming.await.unwrap();
            assert!(handle_simulated_action(&conn, &policy).await.is_err());
        }
    });
    let endpoint = client(&c, "client", "ca");
    for payload in [
        br#"{"name":"stop","target":"sim-room"}"#.as_slice(),
        br#"{"name":"inspect","target":"other-room"}"#.as_slice(),
    ] {
        let conn = connect(&endpoint, address, "localhost").await.unwrap();
        send_frame(&conn, &Frame { kind: 2, stream_id: 1, sequence: 1,
            payload: payload.to_vec() }).await.unwrap();
        assert!(receive_frame(&conn).await.is_err());
        conn.close(0u8.into(), b"done");
    }
    task.await.unwrap();
}

#[tokio::test]
async fn untrusted_client_ca_rejected() {
    let c = Certs::new();
    let server = server(&c);
    let address = server.local_addr().unwrap();
    let acceptor = tokio::spawn(async move {
        let incoming = tokio::time::timeout(Duration::from_secs(5), server.accept())
            .await.unwrap().unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(5), incoming.accept().unwrap())
            .await.unwrap().is_err());
    });
    let rogue = client(&c, "rogueclient", "ca");
    match connect(&rogue, address, "localhost").await {
        Err(_) => {},
        Ok(connection) => {
            let result = send_frame(&connection, &Frame { kind: 2, stream_id: 1, sequence: 1,
                payload: br#"{"name":"inspect","target":"sim-room"}"#.to_vec() }).await;
            if result.is_ok() {
                assert!(receive_frame(&connection).await.is_err());
            }
        }
    }
    acceptor.await.unwrap();
}
