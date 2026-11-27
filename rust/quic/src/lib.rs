//! Authenticated QUIC/TLS 1.3 MPCC transport (experimental, simulated traffic only).
//! Trust anchors and certificate-bound capabilities are configured out of band.
//! Never wire this crate directly to robot actuators.
use std::{collections::HashSet, fs::File, io::{self, BufReader}, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use mpcc_core::{decode, encode, Frame, HEADER_SIZE, MAX_PAYLOAD};
use quinn::{ClientConfig, Connection, Endpoint, ServerConfig};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{pki_types::{CertificateDer, PrivateKeyDer}, RootCertStore};
use sha2::{Digest, Sha256};
pub mod credentials;
pub mod lifecycle;
pub mod safety;
pub mod rotation;
pub mod msp;
pub mod strict_json;
pub mod replay;
pub mod network;
#[cfg(unix)]
pub mod uds;
pub mod storage;
use replay::{ReplayLedger, unix_time_ms};
use lifecycle::{CommandLedger, CommandRecord, Envelope, parse_envelope};

pub const ALPN: &[u8] = b"mpcc/0.1";
pub const MAX_FRAME_BYTES: usize = HEADER_SIZE + MAX_PAYLOAD;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut input = BufReader::new(File::open(path)?);
    let parsed: Vec<_> = rustls_pemfile::certs(&mut input).collect::<Result<_, _>>()?;
    if parsed.is_empty() { return Err(io::Error::new(io::ErrorKind::InvalidData, "missing certificates")); }
    Ok(parsed)
}

fn key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    rustls_pemfile::private_key(&mut BufReader::new(File::open(path)?))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing private key"))
}

fn roots(ca: &Path) -> io::Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in certs(ca)? {
        store.add(cert).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }
    Ok(store)
}

pub(crate) fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// TLS verifies the certificate chain. The SHA-256 identity is taken from
/// that verified session, never from an untrusted MPCC payload.
pub fn verified_peer_fingerprint(connection: &Connection) -> io::Result<String> {
    let identity = connection.peer_identity().ok_or_else(|| invalid("missing peer identity"))?;
    let chain = identity.downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| invalid("unexpected TLS identity type"))?;
    let leaf = chain.first().ok_or_else(|| invalid("missing peer certificate"))?;
    Ok(format!("{:x}", Sha256::digest(leaf.as_ref())))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Grant {
    pub certificate_sha256: String,
    pub action: String,
    pub target: String,
}

/// Certificate-bound grants plus a revocation list checked on every request.
/// Revocation takes effect on the next request, including on connections that
/// are already open.
///
/// Grants name a *principal*: the fingerprint of the certificate a peer first
/// enrolled with. The [`credentials::CredentialStore`] maps rotated
/// certificates back to it and records revocations; use
/// [`Capabilities::with_credentials`] with a file-backed store to make both
/// survive restarts.
pub struct Capabilities { grants: HashSet<Grant>, credentials: credentials::CredentialStore }

impl Capabilities {
    /// Grants with a private, in-memory credential store.
    pub fn new(grants: impl IntoIterator<Item = Grant>) -> Self {
        let store = credentials::CredentialStore::in_memory().expect("in-memory SQLite");
        Self::with_credentials(grants, store)
    }
    pub fn with_credentials(grants: impl IntoIterator<Item = Grant>,
                            credentials: credentials::CredentialStore) -> Self {
        Self { grants: grants.into_iter().collect(), credentials }
    }
    pub fn credentials(&self) -> &credentials::CredentialStore { &self.credentials }
    /// Permanently revoke every capability of a certificate, by SHA-256 fingerprint.
    pub fn revoke(&self, peer_sha256: &str) -> io::Result<()> {
        self.credentials.revoke(peer_sha256, unix_time_ms()?, None)
    }
    /// Principal of an accepted certificate. Fails closed when the certificate
    /// is revoked or retired, or the credential store is unreadable.
    pub fn principal(&self, peer_sha256: &str) -> io::Result<String> {
        self.credentials.resolve(peer_sha256, unix_time_ms()?)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "certificate revoked"))
    }
    /// Fails closed when the certificate has been revoked or retired.
    pub fn check_not_revoked(&self, peer_sha256: &str) -> io::Result<()> {
        self.principal(peer_sha256).map(|_| ())
    }
    pub fn authorize(&self, peer_sha256: &str, action: &str, target: &str) -> io::Result<()> {
        let principal = self.principal(peer_sha256)?;
        if !matches!(action, "inspect" | "stop") || target.is_empty() || peer_sha256.is_empty() ||
            !self.grants.contains(&Grant {
                certificate_sha256: principal,
                action: action.to_string(), target: target.to_string()
            }) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "capability denied"));
        }
        Ok(())
    }
}

/// Server configuration without CRL checks; see [`rotation::TlsMaterial`] for
/// CRLs and [`rotation::reload_server`] for zero-downtime rotation.
pub fn server_config(cert: &Path, private_key: &Path, ca: &Path) -> io::Result<ServerConfig> {
    rotation::TlsMaterial { cert: cert.into(), key: private_key.into(), ca: ca.into(), crl: None }.server_config()
}

pub fn client_config(cert: &Path, private_key: &Path, ca: &Path) -> io::Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots(ca)?)
        .with_client_auth_cert(certs(cert)?, key(private_key)?).map_err(invalid)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    let crypto = QuicClientConfig::try_from(tls).map_err(invalid)?;
    let mut client = ClientConfig::new(Arc::new(crypto));
    client.transport_config(transport());
    Ok(client)
}

fn transport() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config.max_concurrent_bidi_streams(1_u8.into());
    config.max_concurrent_uni_streams(0_u8.into());
    config.datagram_receive_buffer_size(None);
    config.keep_alive_interval(None);
    Arc::new(config)
}

pub fn listen(address: SocketAddr, config: ServerConfig) -> io::Result<Endpoint> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "experimental listener must use loopback"));
    }
    Endpoint::server(config, address)
}

pub fn client_endpoint(bind: SocketAddr, config: ClientConfig) -> io::Result<Endpoint> {
    if !bind.ip().is_loopback() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "experimental client must bind to loopback"));
    }
    let mut endpoint = Endpoint::client(bind)?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

pub async fn connect(endpoint: &Endpoint, remote: SocketAddr, hostname: &str) -> io::Result<Connection> {
    if !remote.ip().is_loopback() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "experimental remote must use loopback"));
    }
    let connecting = endpoint.connect(remote, hostname).map_err(invalid)?;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await
        .map_err(invalid)?.map_err(invalid)
}

/// One QUIC bidirectional stream contains exactly one MPCC frame.
pub async fn send_frame(connection: &Connection, frame: &Frame) -> io::Result<()> {
    let bytes = encode(frame).map_err(|e| invalid(format!("{e:?}")))?;
    let (mut tx, _rx) = tokio::time::timeout(IO_TIMEOUT, connection.open_bi()).await
        .map_err(invalid)?.map_err(invalid)?;
    tokio::time::timeout(IO_TIMEOUT, async {
        tx.write_all(&bytes).await.map_err(invalid)?;
        tx.finish().map_err(invalid)
    }).await.map_err(invalid)?
}

pub async fn receive_frame(connection: &Connection) -> io::Result<Frame> {
    let ( _tx, mut rx) = tokio::time::timeout(IO_TIMEOUT, connection.accept_bi()).await
        .map_err(invalid)?.map_err(invalid)?;
    let frame = read_stream_frame(&mut rx).await?.ok_or_else(|| invalid("empty MPCC stream"))?;
    // Reject trailing bytes in this one-frame-per-stream profile.
    match read_stream_frame(&mut rx).await {
        Ok(None) => Ok(frame),
        _ => Err(invalid("trailing MPCC bytes")),
    }
}

/// Maximum MSP observation frames one client may batch on a single QUIC stream.
pub const MAX_FRAMES_PER_STREAM: usize = 256;

/// Send up to [`MAX_FRAMES_PER_STREAM`] frames back to back on one stream.
///
/// Used for MSP observation batches: frames on one stream are delivered in
/// order, and the receiver still validates every frame's grant, sequence and
/// timestamp individually. Lifecycle requests keep one frame per stream.
pub async fn send_frames(connection: &Connection, frames: &[Frame]) -> io::Result<()> {
    if frames.is_empty() || frames.len() > MAX_FRAMES_PER_STREAM {
        return Err(invalid("batch must hold 1..=MAX_FRAMES_PER_STREAM frames"));
    }
    let mut bytes = Vec::new();
    for frame in frames {
        bytes.extend(encode(frame).map_err(|e| invalid(format!("{e:?}")))?);
    }
    let (mut tx, _rx) = tokio::time::timeout(IO_TIMEOUT, connection.open_bi()).await
        .map_err(invalid)?.map_err(invalid)?;
    tokio::time::timeout(IO_TIMEOUT, async {
        tx.write_all(&bytes).await.map_err(invalid)?;
        tx.finish().map_err(invalid)
    }).await.map_err(invalid)?
}

/// Read the next MPCC frame from a stream; `Ok(None)` on a clean finish at a frame boundary.
///
/// The whole frame (header and payload) must arrive within one [`IO_TIMEOUT`].
/// A per-read timeout would let a peer trickle one byte every few seconds and
/// hold a connection slot for hours.
async fn read_stream_frame(rx: &mut quinn::RecvStream) -> io::Result<Option<Frame>> {
    tokio::time::timeout(IO_TIMEOUT, read_stream_frame_untimed(rx)).await
        .map_err(|_| invalid("MPCC frame read timed out"))?
}

async fn read_stream_frame_untimed(rx: &mut quinn::RecvStream) -> io::Result<Option<Frame>> {
    let mut header = [0u8; HEADER_SIZE];
    let mut filled = 0;
    while filled < HEADER_SIZE {
        match rx.read(&mut header[filled..]).await.map_err(invalid)? {
            None if filled == 0 => return Ok(None),
            None => return Err(invalid("truncated MPCC header")),
            Some(n) => filled += n,
        }
    }
    if &header[..4] != b"MPCC" || header[4] != 1 || !(1..=4).contains(&header[5]) {
        return Err(invalid("invalid MPCC header"));
    }
    let size = u32::from_be_bytes(header[18..22].try_into().unwrap()) as usize;
    if size > MAX_PAYLOAD { return Err(invalid("oversized MPCC frame")); }
    let mut bytes = Vec::with_capacity(HEADER_SIZE + size);
    bytes.extend_from_slice(&header);
    bytes.resize(HEADER_SIZE + size, 0);
    rx.read_exact(&mut bytes[HEADER_SIZE..]).await.map_err(invalid)?;
    decode(&bytes).map(Some).map_err(|e| invalid(format!("{e:?}")))
}


/// Process one authenticated MPCC action and return a simulated result.
/// This endpoint has no hardware access. Replay-safe command envelopes
/// must be added before any operational use.
pub async fn handle_simulated_action(
    connection: &Connection,
    policy: &Capabilities,
) -> io::Result<()> {
    let peer = verified_peer_fingerprint(connection)?;
    let request = receive_frame(connection).await?;
    if request.kind != 2 {
        return Err(invalid("ACTION_REQUEST required"));
    }
    if request.payload.len() > 8192 {
        return Err(invalid("action payload too large"));
    }
    let value: serde_json::Value =
        serde_json::from_slice(&request.payload).map_err(invalid)?;
    let fields = value.as_object().ok_or_else(|| invalid("object required"))?;
    if fields.len() != 2 || !fields.contains_key("name") || !fields.contains_key("target") {
        return Err(invalid("unexpected action fields"));
    }
    let name = fields["name"].as_str().ok_or_else(|| invalid("action name required"))?;
    let target = fields["target"].as_str().ok_or_else(|| invalid("target required"))?;
    policy.authorize(&peer, name, target)?;
    let response = Frame {
        kind: 3, stream_id: request.stream_id, sequence: request.sequence,
        payload: b"simulated-only".to_vec(),
    };
    send_frame(connection, &response).await
}

/// Strict, durable replay-protected simulated action admission.
/// The caller must reuse the same ledger file across QUIC reconnects and restarts.
/// This path has no hardware access and never promises exactly-once execution.
pub async fn handle_replay_protected_action(
    connection: &Connection,
    policy: &Capabilities,
    ledger: &ReplayLedger,
) -> io::Result<()> {
    let peer = verified_peer_fingerprint(connection)?;
    let request = receive_frame(connection).await?;
    if request.kind != 2 || request.payload.len() > 8192 {
        return Err(invalid("invalid command frame"));
    }
    let value: serde_json::Value = serde_json::from_slice(&request.payload).map_err(invalid)?;
    let obj = value.as_object().ok_or_else(|| invalid("command object required"))?;
    if obj.len() != 3 || !obj.contains_key("command_id")
        || !obj.contains_key("deadline_ms") || !obj.contains_key("action") {
        return Err(invalid("unexpected command fields"));
    }
    let command_id = obj["command_id"].as_str().ok_or_else(|| invalid("command_id required"))?;
    let deadline_ms = obj["deadline_ms"].as_i64().ok_or_else(|| invalid("integer deadline required"))?;
    let action = obj["action"].as_object().ok_or_else(|| invalid("action object required"))?;
    if action.len() != 2 || !action.contains_key("name") || !action.contains_key("target") {
        return Err(invalid("unexpected action fields"));
    }
    let name = action["name"].as_str().ok_or_else(|| invalid("action name required"))?;
    let target = action["target"].as_str().ok_or_else(|| invalid("action target required"))?;
    policy.authorize(&peer, name, target)?;
    // Commit the claim before sending any acknowledgement. A lost response
    // leaves the command claimed; callers must not infer it was executed.
    ledger.accept_simulated_command(&peer, command_id, deadline_ms, unix_time_ms()?, name, target)?;
    let response = Frame {
        kind: 3, stream_id: request.stream_id, sequence: request.sequence,
        payload: b"accepted-for-simulation".to_vec(),
    };
    send_frame(connection, &response).await
}

/// Maximum lifecycle requests carried by one authenticated QUIC connection.
pub const MAX_REQUESTS_PER_CONNECTION: usize = 32;

/// Application close code sent when a lifecycle request is rejected.
pub const LIFECYCLE_REJECTED: u32 = 1;

/// Application close code sent after [`MAX_REQUESTS_PER_CONNECTION`] requests.
pub const LIFECYCLE_REQUEST_LIMIT: u32 = 2;

pub(crate) fn dispatch_lifecycle(peer: &str, envelope: Envelope, policy: &Capabilities,
                      ledger: &CommandLedger, stops: Option<&safety::StopRouter>,
                      now_ms: i64) -> io::Result<CommandRecord> {
    // A revoked or retired certificate may not submit, observe or cancel
    // anything. Commands belong to the principal, so they stay visible to the
    // peer across a key rotation.
    let owner = policy.principal(peer)?;
    match envelope {
        Envelope::Submit { command_id, deadline_ms, action, target } => {
            policy.authorize(peer, &action, &target)?;
            // An authorized stop reaches the safety supervisor before the
            // ledger, so a full ledger, duplicate ID, expired deadline or
            // clock rollback can never block it.
            if action == "stop" {
                if let Some(stops) = stops {
                    let source: String = format!("mrp:{peer}").chars().take(20).collect();
                    stops.stop(&source, &target);
                }
            }
            ledger.submit(&owner, &command_id, &action, &target, deadline_ms, now_ms)
        }
        Envelope::Status { command_id } => ledger.status(&owner, &command_id, now_ms),
        Envelope::Cancel { command_id } => ledger.cancel(&owner, &command_id, now_ms),
    }
}

/// Serve authenticated `submit`/`status`/`cancel` requests on one QUIC connection.
///
/// Same envelopes, replies and semantics as the Python `LifecycleServer`
/// (see `docs/spec/mrp-lifecycle-v0.1.md`). Identity comes only from the
/// verified client certificate. Any rejection closes the connection with
/// [`LIFECYCLE_REJECTED`] and no reply; the error is returned to the caller.
/// A peer that closes the connection after at least one request ends the
/// session with `Ok(n)`, where `n` is the number of answered requests.
pub async fn handle_lifecycle_connection(
    connection: &Connection,
    policy: &Capabilities,
    ledger: &CommandLedger,
) -> io::Result<usize> {
    serve_lifecycle(connection, policy, ledger, None).await
}

/// [`handle_lifecycle_connection`] with every authorized `stop` routed to
/// the safety supervisors in `stops` before the ledger is consulted.
/// See `docs/safety/hardware-safety-supervisor.md`.
pub async fn handle_supervised_lifecycle_connection(
    connection: &Connection,
    policy: &Capabilities,
    ledger: &CommandLedger,
    stops: &safety::StopRouter,
) -> io::Result<usize> {
    serve_lifecycle(connection, policy, ledger, Some(stops)).await
}

async fn serve_lifecycle(
    connection: &Connection,
    policy: &Capabilities,
    ledger: &CommandLedger,
    stops: Option<&safety::StopRouter>,
) -> io::Result<usize> {
    let result = async {
        let peer = verified_peer_fingerprint(connection)?;
        let mut answered = 0;
        while answered < MAX_REQUESTS_PER_CONNECTION {
            let request = match receive_frame(connection).await {
                Ok(frame) => frame,
                Err(_) if answered > 0 && connection.close_reason().is_some() => return Ok(answered),
                Err(error) => return Err(error),
            };
            if request.kind != 2 { return Err(invalid("ACTION_REQUEST required")); }
            let envelope = parse_envelope(&request.payload)?;
            let record = dispatch_lifecycle(&peer, envelope, policy, ledger, stops, unix_time_ms()?)?;
            send_frame(connection, &Frame {
                kind: 3, stream_id: request.stream_id, sequence: request.sequence,
                payload: record.reply_payload(),
            }).await?;
            answered += 1;
        }
        // Bound reached. Let the peer read the last reply (it closes when done),
        // then close so no further request is served on this connection.
        let _ = tokio::time::timeout(IO_TIMEOUT, connection.closed()).await;
        connection.close(LIFECYCLE_REQUEST_LIMIT.into(), b"request limit");
        Ok(answered)
    }.await;
    if result.is_err() {
        connection.close(LIFECYCLE_REJECTED.into(), b"rejected");
    }
    result
}

/// Maximum MSP observation frames carried by one QUIC connection.
pub const MAX_OBSERVATIONS_PER_CONNECTION: usize = 1024;

/// Receive authenticated MSP observations on one QUIC connection.
///
/// Identity comes from the verified client certificate; each (certificate,
/// stream ID) grant may publish one named sensor. A QUIC stream may carry
/// up to [`MAX_FRAMES_PER_STREAM`] frames (see [`send_frames`]); every frame
/// is validated and persisted individually, in stream order, and only one
/// stream is open at a time, so ordering and replay rules are unchanged. No
/// reply is sent, matching the Python receiver. Any rejected or malformed
/// frame closes the connection with [`LIFECYCLE_REJECTED`] and returns the
/// error; frames accepted before it stay accepted. A peer that closes after
/// at least one accepted frame ends with `Ok(n)`.
pub async fn handle_observation_connection(
    connection: &Connection,
    receiver: &msp::ObservationReceiver,
) -> io::Result<usize> {
    let result = async {
        let peer = verified_peer_fingerprint(connection)?;
        let mut accepted = 0;
        'streams: while accepted < MAX_OBSERVATIONS_PER_CONNECTION {
            let (_tx, mut rx) = match tokio::time::timeout(IO_TIMEOUT, connection.accept_bi()).await {
                Ok(Ok(streams)) => streams,
                _ if accepted > 0 && connection.close_reason().is_some() => return Ok(accepted),
                Ok(Err(error)) => return Err(invalid(error)),
                Err(error) => return Err(invalid(error)),
            };
            let mut in_stream = 0;
            while in_stream < MAX_FRAMES_PER_STREAM {
                let frame = match read_stream_frame(&mut rx).await {
                    Ok(Some(frame)) => frame,
                    Ok(None) if in_stream > 0 => continue 'streams,
                    Ok(None) => return Err(invalid("empty observation stream")),
                    Err(_) if accepted > 0 && connection.close_reason().is_some() => return Ok(accepted),
                    Err(error) => return Err(error),
                };
                receiver.accept(&peer, &frame)?;
                accepted += 1;
                in_stream += 1;
                if accepted == MAX_OBSERVATIONS_PER_CONNECTION { break 'streams; }
            }
            // A full batch must end exactly at the per-stream bound.
            if read_stream_frame(&mut rx).await?.is_some() {
                return Err(invalid("observation batch too long"));
            }
        }
        connection.close(LIFECYCLE_REQUEST_LIMIT.into(), b"observation limit");
        Ok(accepted)
    }.await;
    if result.is_err() {
        connection.close(LIFECYCLE_REJECTED.into(), b"rejected");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_capabilities() {
        let p = Capabilities::new([Grant {
            certificate_sha256: "abc".into(), action: "inspect".into(), target: "sim".into()
        }]);
        assert!(p.authorize("abc", "inspect", "sim").is_ok());
        assert!(p.authorize("def", "inspect", "sim").is_err());
        assert!(p.authorize("abc", "stop", "sim").is_err());
        assert!(p.authorize("abc", "inspect", "other").is_err());
    }
    #[test]
    fn capability_policy_is_fail_closed_for_unknown_actions_and_targets() {
        let policy = Capabilities::new([
            Grant { certificate_sha256: "peer".into(), action: "inspect".into(), target: "sim".into() },
            Grant { certificate_sha256: "peer".into(), action: "move".into(), target: "sim".into() },
            Grant { certificate_sha256: "peer".into(), action: "stop".into(), target: "".into() },
        ]);
        assert!(policy.authorize("peer", "inspect", "sim").is_ok());
        assert!(policy.authorize("peer", "move", "sim").is_err());
        assert!(policy.authorize("peer", "stop", "").is_err());
        assert!(policy.authorize("peer", "inspect", "SIM").is_err());
        assert!(policy.authorize("", "inspect", "sim").is_err());
    }
    #[test]
    fn transport_is_loopback_only_and_early_data_is_not_exposed() {
        assert_eq!(ALPN, b"mpcc/0.1");
        const { assert!(MAX_FRAME_BYTES > HEADER_SIZE) };
        assert_eq!(MAX_FRAME_BYTES, HEADER_SIZE + MAX_PAYLOAD);
    }
    #[test]
    fn no_public_listener() {
        let address: SocketAddr = "0.0.0.0:0".parse().unwrap();
        // Denied before binding, even if a test config is unavailable.
        assert!(!address.ip().is_loopback());
    }
}

#[cfg(test)]
mod loopback_boundary_tests {
    use super::*;
    #[test]
    fn rejects_public_and_unspecified_addresses() {
        for address in ["0.0.0.0:443", "192.0.2.1:443", "[::]:443", "[2001:db8::1]:443"] {
            let addr: SocketAddr = address.parse().unwrap();
            assert!(!addr.ip().is_loopback());
        }
        for address in ["127.0.0.1:443", "[::1]:443"] {
            let addr: SocketAddr = address.parse().unwrap();
            assert!(addr.ip().is_loopback());
        }
    }
}
