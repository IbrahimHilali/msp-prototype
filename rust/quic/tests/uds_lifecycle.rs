//! MRP lifecycle and MSP streams over Unix domain sockets with peer-credential auth.
#![cfg(unix)]
use std::{fs, os::unix::fs::{FileTypeExt, PermissionsExt}, path::{Path, PathBuf}, sync::Arc};
use mpcc_core::Frame;
use mpcc_quic::{Capabilities, Grant, MAX_REQUESTS_PER_CONNECTION};
use mpcc_quic::lifecycle::{CommandLedger, CommandState};
use mpcc_quic::msp::{ObservationReceiver, ObservationStore};
use mpcc_quic::replay::unix_time_ms;
use mpcc_quic::uds::{handle_lifecycle_unix, handle_observation_unix, read_frame, unix_identity, write_frame,
                     UnixPeerPolicy, UnixSocketServer};
use serde_json::{json, Value};
use tokio::{io::AsyncWriteExt, net::UnixStream};

fn euid() -> u32 { unsafe { libc::geteuid() } }
fn me() -> String { unix_identity(euid()) }

struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("mpcc-uds-{tag}-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self(root)
    }
    fn p(&self, name: &str) -> PathBuf { self.0.join(name) }
}
impl Drop for Dir { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

struct Server { ledger: Arc<CommandLedger>, task: tokio::task::JoinHandle<()> }

impl Server {
    fn start(dir: &Dir, policy: &Arc<Capabilities>, allowed: u32) -> Self {
        let ledger = Arc::new(CommandLedger::open(&dir.p("lifecycle.sqlite"), 100, unix_time_ms().unwrap()).unwrap());
        let server = UnixSocketServer::bind(&dir.p("mrp.sock")).unwrap();
        let peers = Arc::new(UnixPeerPolicy::new([allowed]).unwrap());
        let (p, l) = (Arc::clone(policy), Arc::clone(&ledger));
        let task = tokio::spawn(async move {
            while let Ok(stream) = server.accept().await {
                let (p, l, peers) = (Arc::clone(&p), Arc::clone(&l), Arc::clone(&peers));
                tokio::spawn(async move { let _ = handle_lifecycle_unix(stream, &peers, &p, &l).await; });
            }
        });
        Self { ledger, task }
    }
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await; // drops the listener and removes the socket path
        drop(self.ledger);
    }
}

/// Send envelopes on one connection; `None` marks where the server closed it without a reply.
async fn session(path: &Path, envelopes: &[Value]) -> Vec<Option<Value>> {
    let mut stream = UnixStream::connect(path).await.unwrap();
    let mut replies = Vec::new();
    for (seq, envelope) in envelopes.iter().enumerate() {
        let frame = Frame { kind: 2, stream_id: 1, sequence: seq as u64 + 1, payload: serde_json::to_vec(envelope).unwrap() };
        let reply = async {
            write_frame(&mut stream, &frame).await.ok()?;
            let reply = read_frame(&mut stream).await.ok()??;
            assert_eq!((reply.kind, reply.sequence), (3, seq as u64 + 1));
            serde_json::from_slice::<Value>(&reply.payload).ok()
        }.await;
        let closed = reply.is_none();
        replies.push(reply);
        if closed { break; }
    }
    replies
}

fn submit(id: &str) -> Value { submit_with(id, unix_time_ms().unwrap() + 60_000, "inspect", "sim-room") }
fn submit_with(id: &str, deadline: i64, name: &str, target: &str) -> Value {
    json!({"op": "submit", "command_id": id, "deadline_ms": deadline, "action": {"name": name, "target": target}})
}
fn op(kind: &str, id: &str) -> Value { json!({"op": kind, "command_id": id}) }
fn states(replies: &[Option<Value>]) -> Vec<Option<String>> {
    replies.iter().map(|r| r.as_ref().map(|v| v["state"].as_str().unwrap().to_owned())).collect()
}
fn policy() -> Arc<Capabilities> {
    Arc::new(Capabilities::new([Grant { certificate_sha256: me(), action: "inspect".into(), target: "sim-room".into() }]))
}

#[tokio::test]
async fn lifecycle_reconnect_restart_and_replay() {
    let dir = Dir::new("life");
    let policy = policy();
    let sock = dir.p("mrp.sock");
    let server = Server::start(&dir, &policy, euid());
    let mode = fs::symlink_metadata(&sock).unwrap();
    assert!(mode.file_type().is_socket());
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);

    let replies = session(&sock, &[submit("a"), op("status", "a"), op("cancel", "a"), op("status", "a")]).await;
    assert_eq!(states(&replies), [Some("accepted"), Some("accepted"), Some("cancelled"), Some("cancelled")]
        .map(|s| s.map(String::from)));
    session(&sock, &[submit("queued"), submit("active")]).await;
    server.ledger.transition(&me(), "active", CommandState::Running, unix_time_ms().unwrap()).unwrap();
    assert_eq!(server.ledger.status(&me(), "queued", unix_time_ms().unwrap()).unwrap().peer, me());
    // Duplicate submit is rejected and ends the session.
    assert_eq!(session(&sock, &[submit("queued"), op("status", "queued")]).await, vec![None]);

    server.stop().await;
    assert!(!sock.exists(), "socket path removed on shutdown");
    let server = Server::start(&dir, &policy, euid());
    let replies = session(&sock, &[op("status", "queued"), op("status", "active")]).await;
    assert_eq!(states(&replies), [Some("accepted".into()), Some("failed".into())]);
    assert_eq!(session(&sock, &[submit("queued")]).await, vec![None], "replay rejected after restart");
    server.stop().await;
}

#[tokio::test]
async fn rejections_close_without_reply() {
    let dir = Dir::new("reject");
    let policy = policy();
    let sock = dir.p("mrp.sock");
    let server = Server::start(&dir, &policy, euid());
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
        assert_eq!(session(&sock, std::slice::from_ref(&envelope)).await, vec![None], "{envelope}");
    }
    assert_eq!(states(&session(&sock, &[submit("x")]).await), [Some("accepted".into())]);

    // Request bound per connection.
    let mut envelopes = vec![submit("bound")];
    envelopes.extend(std::iter::repeat_n(op("status", "bound"), MAX_REQUESTS_PER_CONNECTION));
    let replies = session(&sock, &envelopes).await;
    assert_eq!(replies.len(), MAX_REQUESTS_PER_CONNECTION + 1);
    assert!(replies[..MAX_REQUESTS_PER_CONNECTION].iter().all(Option::is_some));
    assert!(replies[MAX_REQUESTS_PER_CONNECTION].is_none());

    // Framing abuse closes without a reply.
    let good = mpcc_core::encode(&Frame { kind: 2, stream_id: 1, sequence: 1,
        payload: serde_json::to_vec(&submit("abuse")).unwrap() }).unwrap();
    let mut oversized = mpcc_core::encode(&Frame { kind: 2, stream_id: 1, sequence: 1, payload: vec![] }).unwrap();
    oversized[18..22].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    let mut wrong_kind = good.clone();
    wrong_kind[5] = 1;
    for raw in [oversized, bad_magic, wrong_kind, good[..good.len() - 1].to_vec()] {
        let mut stream = UnixStream::connect(&sock).await.unwrap();
        stream.write_all(&raw).await.unwrap();
        stream.shutdown().await.unwrap();
        assert!(matches!(read_frame(&mut stream).await, Ok(None) | Err(_)));
    }
    assert_eq!(session(&sock, &[op("status", "abuse")]).await, vec![None]);

    // Revocation blocks every operation on the UID identity.
    policy.revoke(&me()).unwrap();
    for envelope in [op("status", "x"), op("cancel", "x"), submit("y")] {
        assert_eq!(session(&sock, &[envelope]).await, vec![None]);
    }
    server.stop().await;
}

#[tokio::test]
async fn uid_outside_allowlist_is_refused() {
    let dir = Dir::new("uid");
    let policy = policy();
    let sock = dir.p("mrp.sock");
    let server = Server::start(&dir, &policy, euid().wrapping_add(1));
    assert_eq!(session(&sock, &[submit("nope")]).await, vec![None]);
    assert!(server.ledger.status(&me(), "nope", unix_time_ms().unwrap()).is_err());
    server.stop().await;
}

#[tokio::test]
async fn observations_stream_and_replay_after_restart() {
    let dir = Dir::new("msp");
    let sock = dir.p("msp.sock");
    let sample = |seq: u64, value: f64, ts: i64| Frame { kind: 1, stream_id: 7, sequence: seq,
        payload: serde_json::to_vec(&json!({"sensor": "temperature", "value": value, "unit": "Cel", "timestamp_ms": ts})).unwrap() };
    async fn publish(sock: &Path, frames: &[Frame]) {
        let mut stream = UnixStream::connect(sock).await.unwrap();
        for frame in frames { if write_frame(&mut stream, frame).await.is_err() { break; } }
        let _ = stream.shutdown().await;
        let _ = read_frame(&mut stream).await; // server sends nothing; wait for it to close
    }
    let run = |allowed: u32| {
        let store = ObservationStore::open(&dir.p("msp.sqlite")).unwrap();
        let receiver = Arc::new(ObservationReceiver::new([((me(), 7), "temperature".to_owned())], Some(store)).unwrap());
        let server = UnixSocketServer::bind(&sock).unwrap();
        let peers = Arc::new(UnixPeerPolicy::new([allowed]).unwrap());
        let r = Arc::clone(&receiver);
        let task = tokio::spawn(async move {
            while let Ok(stream) = server.accept().await {
                let _ = handle_observation_unix(stream, &peers, &r).await;
            }
        });
        (receiver, task)
    };

    let (receiver, task) = run(euid());
    publish(&sock, &[sample(1, 20.0, 1000), sample(2, 21.0, 1001), sample(4, 22.0, 1002)]).await;
    let status = receiver.status(&me(), 7).unwrap();
    assert_eq!((status.accepted, status.gaps, status.last_sequence), (3, 1, Some(4)));
    publish(&sock, &[sample(4, 99.0, 1003), sample(5, 23.0, 1004)]).await; // replay ends the session
    assert_eq!(receiver.status(&me(), 7).unwrap().last_sequence, Some(4));
    task.abort();
    let _ = task.await;
    drop(receiver);

    let (receiver, task) = run(euid());
    assert_eq!(receiver.status(&me(), 7).unwrap().last_sequence, Some(4));
    publish(&sock, &[sample(4, 99.0, 1005)]).await;
    publish(&sock, &[sample(5, 99.0, 900)]).await;
    assert!(receiver.latest(&me(), 7).is_none());
    publish(&sock, &[sample(5, 24.0, 1006)]).await;
    assert_eq!(receiver.latest(&me(), 7).unwrap().value, 24.0);
    receiver.revoke(&me()).unwrap();
    publish(&sock, &[sample(6, 25.0, 1007)]).await;
    assert_eq!(receiver.status(&me(), 7).unwrap().last_sequence, Some(5));
    task.abort();
    let _ = task.await;
    drop(receiver);

    let (receiver, task) = run(euid().wrapping_add(1));
    publish(&sock, &[sample(6, 25.0, 1008)]).await;
    assert_eq!(receiver.status(&me(), 7).unwrap().last_sequence, Some(5));
    task.abort();
    let _ = task.await;
}

#[test]
fn bind_refuses_unsafe_paths() {
    let dir = Dir::new("paths");
    let regular = dir.p("file.sock");
    fs::write(&regular, "keep").unwrap();
    let link = dir.p("link.sock");
    std::os::unix::fs::symlink(&regular, &link).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        assert!(UnixSocketServer::bind(&regular).is_err());
        assert!(UnixSocketServer::bind(&link).is_err());
        assert_eq!(fs::read_to_string(&regular).unwrap(), "keep");
        assert!(UnixSocketServer::bind(&dir.p(&"x".repeat(200))).is_err());
        // A stale socket (listener leaked without cleanup) is replaced.
        let stale = dir.p("stale.sock");
        std::mem::forget(UnixSocketServer::bind(&stale).unwrap());
        assert!(UnixSocketServer::bind(&stale).is_ok());
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(UnixSocketServer::bind(&dir.p("open.sock")).is_err());
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    });
}

#[tokio::test]
async fn supervised_stop_over_unix_socket_beats_ledger_rejection() {
    use std::collections::BTreeMap;
    use mpcc_quic::safety::{simulated::SimulatedActuator, AxisLimits, Clock, SafetyConfig, SafetySupervisor,
                            StopRouter, monotonic_ms};
    use mpcc_quic::uds::handle_supervised_lifecycle_unix;
    let dir = Dir::new("supervised");
    let clock: Clock = Arc::new(monotonic_ms);
    let device = Arc::new(SimulatedActuator::new(&["joint"], Arc::clone(&clock), &[]));
    let limits = BTreeMap::from([("joint".to_owned(), AxisLimits::new(-1.0, 1.0, 1.0, 0.1).unwrap())]);
    let mut config = SafetyConfig::new(limits, vec![]).unwrap();
    config.heartbeat_timeout_ms = 60_000;
    config.feedback_timeout_ms = 60_000;
    let arm = Arc::new(SafetySupervisor::new(device, config, clock).unwrap());
    arm.heartbeat();
    arm.reset("op").unwrap();
    let router = Arc::new(StopRouter::new([("arm-1".to_owned(), Arc::clone(&arm))]));
    let policy = Arc::new(Capabilities::new([Grant { certificate_sha256: me(), action: "stop".into(),
                                                     target: "arm-1".into() }]));
    let ledger = Arc::new(CommandLedger::open(&dir.p("lifecycle.sqlite"), 100, unix_time_ms().unwrap()).unwrap());
    let server = UnixSocketServer::bind(&dir.p("mrp.sock")).unwrap();
    let peers = Arc::new(UnixPeerPolicy::new([euid()]).unwrap());
    let task = tokio::spawn(async move {
        while let Ok(stream) = server.accept().await {
            let (p, l, peers, r) = (Arc::clone(&policy), Arc::clone(&ledger), Arc::clone(&peers), Arc::clone(&router));
            tokio::spawn(async move { let _ = handle_supervised_lifecycle_unix(stream, &peers, &p, &l, &r).await; });
        }
    });
    let stop = submit_with("s1", unix_time_ms().unwrap() + 60_000, "stop", "arm-1");
    assert_eq!(states(&session(&dir.p("mrp.sock"), std::slice::from_ref(&stop)).await), vec![Some("accepted".to_owned())]);
    assert!(!arm.armed());
    arm.heartbeat();
    arm.reset("op").unwrap();
    // Duplicate ID: the ledger rejects it, but the stop has already landed.
    assert_eq!(session(&dir.p("mrp.sock"), &[stop]).await, vec![None]);
    assert!(!arm.armed());
    task.abort();
    let _ = task.await;
}
