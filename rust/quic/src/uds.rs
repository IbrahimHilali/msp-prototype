//! Local MPCC sessions over Unix domain sockets, authenticated by kernel peer credentials.
//!
//! Same envelopes, replies, bounds and fail-closed behaviour as the QUIC
//! lifecycle and MSP handlers, and the same as the Python
//! `physical_protocols.unix_transport`. There is no TLS: identity is the
//! kernel-reported UID of the connecting process (`SO_PEERCRED` /
//! `getpeereid`), which must be in an explicit allowlist. The policy identity
//! is `unix-uid:<uid>`, a namespace that cannot collide with the 64-hex-digit
//! certificate fingerprints of the QUIC transport.
//!
//! Frames are sent back to back on one stream socket. A rejected request
//! closes the socket without a reply. The socket file is created with mode
//! 0600 inside a directory that must be owned by this user (or root) and not
//! writable by group or others. Simulation only; never wire this to actuators.
use std::{collections::HashSet, fs, io, os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
          path::{Path, PathBuf}};
use mpcc_core::{decode, encode, Frame, HEADER_SIZE, MAX_PAYLOAD};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{UnixListener, UnixStream}};
use crate::{Capabilities, IO_TIMEOUT, MAX_OBSERVATIONS_PER_CONNECTION, MAX_REQUESTS_PER_CONNECTION,
            dispatch_lifecycle, invalid, lifecycle::{parse_envelope, CommandLedger}, msp::ObservationReceiver,
            replay::unix_time_ms, safety::StopRouter};

pub const UNIX_IDENTITY_PREFIX: &str = "unix-uid:";
/// `sockaddr_un.sun_path` is 108 bytes on Linux, including the terminating NUL.
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

/// Policy identity for a local UID (the subject to use in grants and ledgers).
pub fn unix_identity(uid: u32) -> String { format!("{UNIX_IDENTITY_PREFIX}{uid}") }

fn denied(message: &str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, message) }

/// Explicit allowlist of local UIDs that may connect at all.
#[derive(Debug, Clone)]
pub struct UnixPeerPolicy { allowed_uids: HashSet<u32> }

impl UnixPeerPolicy {
    pub fn new(allowed_uids: impl IntoIterator<Item = u32>) -> io::Result<Self> {
        let allowed_uids: HashSet<u32> = allowed_uids.into_iter().collect();
        if allowed_uids.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "at least one allowed uid required"));
        }
        Ok(Self { allowed_uids })
    }

    /// Identity of the connected process, from kernel credentials only.
    pub fn identify(&self, stream: &UnixStream) -> io::Result<String> {
        let credentials = stream.peer_cred().map_err(|_| denied("peer credentials unavailable"))?;
        let uid = credentials.uid();
        if !self.allowed_uids.contains(&uid) { return Err(denied("peer uid not allowed")); }
        Ok(unix_identity(uid))
    }
}

fn check_socket_directory(directory: &Path) -> io::Result<()> {
    let meta = fs::metadata(directory)?;
    if !meta.is_dir() { return Err(invalid("socket parent must be a directory")); }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(denied("socket directory must be owned by this user or root"));
    }
    if meta.mode() & 0o022 != 0 { return Err(denied("socket directory must not be group or world writable")); }
    Ok(())
}

/// A listening Unix socket whose path is removed when dropped (if still ours).
pub struct UnixSocketServer { listener: UnixListener, path: PathBuf, inode: u64 }

impl UnixSocketServer {
    /// Bind `path` with mode 0600. A stale socket at `path` is replaced; any
    /// other existing file, including a symlink, is refused rather than removed.
    pub fn bind(path: &Path) -> io::Result<Self> {
        let bytes = path.as_os_str().len();
        if bytes == 0 || bytes > MAX_SOCKET_PATH_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket path empty or too long"));
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => std::env::current_dir()?,
        };
        check_socket_directory(&parent)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path)?,
            Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "refusing to replace a non-socket file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        // umask closes the window between bind and chmod. It is process-wide, so
        // bind sockets during start-up, not while other threads create files.
        // SAFETY: umask has no preconditions and cannot fail.
        let previous = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(path);
        // SAFETY: as above; restores the previous mask.
        unsafe { libc::umask(previous) };
        let listener = bound?;
        let made = (|| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            fs::symlink_metadata(path).map(|m| m.ino())
        })();
        match made {
            Ok(inode) => Ok(Self { listener, path: path.to_path_buf(), inode }),
            Err(e) => { let _ = fs::remove_file(path); Err(e) }
        }
    }

    pub fn path(&self) -> &Path { &self.path }

    pub async fn accept(&self) -> io::Result<UnixStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for UnixSocketServer {
    fn drop(&mut self) {
        // Only remove the socket we created, never a file someone put there since.
        if fs::symlink_metadata(&self.path).map(|m| m.ino() == self.inode).unwrap_or(false) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Read one frame. `Ok(None)` is a clean end of stream between frames.
///
/// The whole frame must arrive within one [`IO_TIMEOUT`], so a slow peer
/// cannot hold the connection by trickling bytes.
pub async fn read_frame(stream: &mut UnixStream) -> io::Result<Option<Frame>> {
    tokio::time::timeout(IO_TIMEOUT, read_frame_untimed(stream)).await
        .map_err(|_| invalid("MPCC frame read timed out"))?
}

async fn read_frame_untimed(stream: &mut UnixStream) -> io::Result<Option<Frame>> {
    let mut header = [0u8; HEADER_SIZE];
    let first = stream.read(&mut header).await?;
    if first == 0 { return Ok(None); }
    stream.read_exact(&mut header[first..]).await?;
    if &header[..4] != b"MPCC" || header[4] != 1 || !(1..=4).contains(&header[5]) {
        return Err(invalid("invalid MPCC header"));
    }
    let size = u32::from_be_bytes(header[18..22].try_into().unwrap()) as usize;
    if size > MAX_PAYLOAD { return Err(invalid("oversized MPCC frame")); }
    let mut bytes = Vec::with_capacity(HEADER_SIZE + size);
    bytes.extend_from_slice(&header);
    bytes.resize(HEADER_SIZE + size, 0);
    stream.read_exact(&mut bytes[HEADER_SIZE..]).await?;
    decode(&bytes).map(Some).map_err(|e| invalid(format!("{e:?}")))
}

pub async fn write_frame(stream: &mut UnixStream, frame: &Frame) -> io::Result<()> {
    let bytes = encode(frame).map_err(|e| invalid(format!("{e:?}")))?;
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&bytes)).await.map_err(invalid)?
}

/// Serve `submit`/`status`/`cancel` on one Unix socket connection.
///
/// Identity is the kernel-reported peer UID. Returns `Ok(n)` when the peer
/// disconnects cleanly after `n` answered requests or the request bound is
/// reached; any rejection shuts the socket without a reply and returns the error.
pub async fn handle_lifecycle_unix(stream: UnixStream, peers: &UnixPeerPolicy,
                                   policy: &Capabilities, ledger: &CommandLedger) -> io::Result<usize> {
    serve_lifecycle_unix(stream, peers, policy, ledger, None).await
}

/// [`handle_lifecycle_unix`] with every authorized `stop` routed to the
/// safety supervisors in `stops` before the ledger is consulted.
pub async fn handle_supervised_lifecycle_unix(stream: UnixStream, peers: &UnixPeerPolicy,
                                              policy: &Capabilities, ledger: &CommandLedger,
                                              stops: &StopRouter) -> io::Result<usize> {
    serve_lifecycle_unix(stream, peers, policy, ledger, Some(stops)).await
}

async fn serve_lifecycle_unix(mut stream: UnixStream, peers: &UnixPeerPolicy, policy: &Capabilities,
                              ledger: &CommandLedger, stops: Option<&StopRouter>) -> io::Result<usize> {
    let result = async {
        let peer = peers.identify(&stream)?;
        let mut answered = 0;
        while answered < MAX_REQUESTS_PER_CONNECTION {
            let Some(request) = read_frame(&mut stream).await? else { return Ok(answered) };
            if request.kind != 2 { return Err(invalid("ACTION_REQUEST required")); }
            let envelope = parse_envelope(&request.payload)?;
            let record = dispatch_lifecycle(&peer, envelope, policy, ledger, stops, unix_time_ms()?)?;
            write_frame(&mut stream, &Frame {
                kind: 3, stream_id: request.stream_id, sequence: request.sequence,
                payload: record.reply_payload(),
            }).await?;
            answered += 1;
        }
        Ok(answered)
    }.await;
    let _ = stream.shutdown().await;
    result
}

/// Receive MSP observations on one Unix socket connection (no replies).
///
/// The first rejected frame closes the socket; frames accepted before it stay accepted.
pub async fn handle_observation_unix(mut stream: UnixStream, peers: &UnixPeerPolicy,
                                     receiver: &ObservationReceiver) -> io::Result<usize> {
    let result = async {
        let peer = peers.identify(&stream)?;
        let mut accepted = 0;
        while accepted < MAX_OBSERVATIONS_PER_CONNECTION {
            let Some(frame) = read_frame(&mut stream).await? else { return Ok(accepted) };
            receiver.accept(&peer, &frame)?;
            accepted += 1;
        }
        Ok(accepted)
    }.await;
    let _ = stream.shutdown().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_namespace_cannot_collide_with_fingerprints() {
        let id = unix_identity(u32::MAX);
        assert_eq!(id, "unix-uid:4294967295");
        assert!(!id.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(UnixPeerPolicy::new([]).is_err());
    }

    #[tokio::test]
    async fn trickled_frame_is_cut_off_after_one_io_timeout() {
        // One byte per second would need 22 s for the header alone; a
        // per-read timeout never fires, a whole-frame deadline does.
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let trickle = tokio::spawn(async move {
            for byte in b"MPCC\x01\x01".iter().cycle().take(HEADER_SIZE) {
                if writer.write_all(&[*byte]).await.is_err() { return; }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
        let started = std::time::Instant::now();
        assert!(read_frame(&mut reader).await.is_err());
        let elapsed = started.elapsed();
        assert!(elapsed >= IO_TIMEOUT && elapsed < IO_TIMEOUT + std::time::Duration::from_secs(2), "{elapsed:?}");
        trickle.abort();
    }
}
