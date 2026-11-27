//! MSP observation streams over authenticated QUIC (simulation only).
//!
//! Same acceptance rules as the Python reference (`profiles.Observation`,
//! `sensor_stream.SensorStream`, `observation_store.ObservationStateStore`)
//! and the same SQLite schema, so stream high-water marks written by either
//! implementation are enforced by the other after a restart.
use std::{collections::HashMap, io, path::Path, sync::Mutex};
use mpcc_core::Frame;
use rusqlite::{params, Connection, OptionalExtension};
use crate::strict_json::UniqueKeys;

pub const OBSERVATION: u8 = 1;
pub const MAX_SENSOR_BYTES: usize = 128;
pub const MAX_UNIT_BYTES: usize = 32;
pub const DEFAULT_MAX_GAP: u64 = 1024;
pub const DEFAULT_MAX_PAYLOAD: usize = 8192;

#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub sensor: String,
    pub value: f64,
    pub unit: String,
    pub timestamp_ms: i64,
}

impl Observation {
    /// Canonical form for the Python/Rust differential suite.
    pub fn canonical(&self) -> serde_json::Value {
        serde_json::json!([self.sensor, self.value, self.unit, self.timestamp_ms])
    }
}

fn bad(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message.to_owned()) }
fn bounded(value: &str, limit: usize) -> bool { !value.is_empty() && value.len() <= limit }

/// Strict observation payload parser: exact fields, unique keys, finite value,
/// integer timestamp in `0..2^63`, bounded non-empty sensor and unit.
pub fn parse_observation(payload: &[u8]) -> io::Result<Observation> {
    let UniqueKeys(value) = serde_json::from_slice(payload).map_err(|_| bad("malformed observation"))?;
    let obj = value.as_object().ok_or_else(|| bad("object required"))?;
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != ["sensor", "timestamp_ms", "unit", "value"] { return Err(bad("invalid observation fields")); }
    let sensor = obj["sensor"].as_str().filter(|s| bounded(s, MAX_SENSOR_BYTES))
        .ok_or_else(|| bad("invalid sensor"))?;
    let unit = obj["unit"].as_str().filter(|s| bounded(s, MAX_UNIT_BYTES))
        .ok_or_else(|| bad("invalid unit"))?;
    let value = match &obj["value"] {
        serde_json::Value::Number(n) => n.as_f64().filter(|v| v.is_finite()).ok_or_else(|| bad("invalid value"))?,
        _ => return Err(bad("invalid value")),
    };
    let timestamp_ms = match &obj["timestamp_ms"] {
        serde_json::Value::Number(n) if !n.is_f64() => n.as_i64().filter(|t| *t >= 0)
            .ok_or_else(|| bad("invalid timestamp"))?,
        _ => return Err(bad("timestamp must be integer milliseconds")),
    };
    Ok(Observation { sensor: sensor.to_owned(), value, unit: unit.to_owned(), timestamp_ms })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamStatus {
    pub accepted: u64,
    pub gaps: u64,
    pub last_sequence: Option<u64>,
    pub last_timestamp_ms: Option<i64>,
}

/// Fail-closed monotonic sequence and timestamp validation for one stream.
#[derive(Debug, Clone)]
pub struct SensorStream {
    pub stream_id: u32,
    pub max_gap: u64,
    pub max_payload: usize,
    status: StreamStatus,
}

impl SensorStream {
    pub fn new(stream_id: u32) -> Self {
        Self { stream_id, max_gap: DEFAULT_MAX_GAP, max_payload: DEFAULT_MAX_PAYLOAD, status: StreamStatus::default() }
    }
    pub fn status(&self) -> StreamStatus { self.status }

    /// Resume from a persisted high-water mark.
    pub fn restore(&mut self, status: StreamStatus) -> io::Result<()> {
        if self.status.last_sequence.is_some() { return Err(bad("stream already has state")); }
        if status.last_sequence.is_none() || status.last_timestamp_ms.is_none_or(|t| t < 0) {
            return Err(bad("invalid persisted stream state"));
        }
        self.status = status;
        Ok(())
    }

    /// Validate without mutating; returns the observation and the status it would produce.
    pub fn check(&self, frame: &Frame, expected_sensor: Option<&str>) -> io::Result<(Observation, StreamStatus)> {
        if frame.kind != OBSERVATION || frame.stream_id != self.stream_id {
            return Err(bad("unexpected stream or message kind"));
        }
        if frame.payload.len() > self.max_payload { return Err(bad("observation payload exceeds profile limit")); }
        let gap = match self.status.last_sequence {
            Some(last) if frame.sequence <= last => return Err(bad("duplicate or out-of-order observation")),
            Some(last) => {
                let gap = frame.sequence - last - 1;
                if gap > self.max_gap { return Err(bad("excessive observation loss")); }
                gap
            }
            None => 0,
        };
        let observation = parse_observation(&frame.payload)?;
        if expected_sensor.is_some_and(|s| s != observation.sensor) { return Err(bad("unexpected sensor for stream")); }
        if self.status.last_timestamp_ms.is_some_and(|t| observation.timestamp_ms < t) {
            return Err(bad("observation timestamp regression"));
        }
        let next = StreamStatus {
            accepted: self.status.accepted + 1, gaps: self.status.gaps + gap,
            last_sequence: Some(frame.sequence), last_timestamp_ms: Some(observation.timestamp_ms),
        };
        Ok((observation, next))
    }

    pub fn accept(&mut self, frame: &Frame, expected_sensor: Option<&str>) -> io::Result<Observation> {
        let (observation, next) = self.check(frame, expected_sensor)?;
        self.status = next;
        Ok(observation)
    }
}

/// Durable per-(certificate, stream) high-water marks; schema shared with Python.
pub struct ObservationStore { db: Mutex<Connection> }

fn database(error: rusqlite::Error) -> io::Error { io::Error::other(format!("observation store error: {error}")) }

impl ObservationStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        let db = Connection::open(path).map_err(database)?;
        db.busy_timeout(std::time::Duration::from_secs(5)).map_err(database)?;
        if !crate::storage::harden(&db).map_err(database)? {
            return Err(io::Error::other("store durability settings refused"));
        }
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|_| bad("store unreadable"))?;
        if integrity != "ok" { return Err(bad("store integrity check failed")); }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS msp_streams (
                peer TEXT NOT NULL, stream_id INTEGER NOT NULL,
                last_sequence TEXT NOT NULL, last_timestamp_ms INTEGER NOT NULL,
                accepted INTEGER NOT NULL, gaps INTEGER NOT NULL,
                PRIMARY KEY(peer, stream_id))").map_err(|_| bad("store unreadable"))?;
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn load(&self, peer: &str, stream_id: u32) -> io::Result<Option<StreamStatus>> {
        let db = self.db.lock().map_err(|_| io::Error::other("store mutex poisoned"))?;
        let row: Option<(String, i64, i64, i64)> = db.query_row(
            "SELECT last_sequence, last_timestamp_ms, accepted, gaps FROM msp_streams \
             WHERE peer = ?1 AND stream_id = ?2", params![peer, stream_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional().map_err(database)?;
        row.map(|(sequence, timestamp, accepted, gaps)| {
            if sequence.is_empty() || !sequence.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("invalid persisted sequence"));
            }
            let sequence = sequence.parse::<u64>().map_err(|_| bad("invalid persisted sequence"))?;
            if timestamp < 0 || accepted < 0 || gaps < 0 { return Err(bad("invalid persisted stream state")); }
            Ok(StreamStatus { accepted: accepted as u64, gaps: gaps as u64,
                              last_sequence: Some(sequence), last_timestamp_ms: Some(timestamp) })
        }).transpose()
    }

    pub fn save(&self, peer: &str, stream_id: u32, status: &StreamStatus) -> io::Result<()> {
        let (Some(sequence), Some(timestamp)) = (status.last_sequence, status.last_timestamp_ms) else {
            return Err(bad("nothing to persist"));
        };
        let accepted = i64::try_from(status.accepted).map_err(|_| bad("counter overflow"))?;
        let gaps = i64::try_from(status.gaps).map_err(|_| bad("counter overflow"))?;
        let db = self.db.lock().map_err(|_| io::Error::other("store mutex poisoned"))?;
        db.execute("INSERT INTO msp_streams(peer, stream_id, last_sequence, last_timestamp_ms, accepted, gaps) \
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(peer, stream_id) DO UPDATE SET \
                    last_sequence = excluded.last_sequence, last_timestamp_ms = excluded.last_timestamp_ms, \
                    accepted = excluded.accepted, gaps = excluded.gaps",
                   params![peer, stream_id, sequence.to_string(), timestamp, accepted, gaps]).map_err(database)?;
        Ok(())
    }
}

/// Granted sensor name, its stream validator and the latest accepted sample.
type GrantedStream = (String, SensorStream, Option<Observation>);

/// Grants map (certificate SHA-256, stream ID) to the one sensor name it may publish.
pub struct ObservationReceiver {
    streams: Mutex<HashMap<(String, u32), GrantedStream>>,
    store: Option<ObservationStore>,
    credentials: crate::credentials::CredentialStore,
}

impl ObservationReceiver {
    pub fn new(grants: impl IntoIterator<Item = ((String, u32), String)>,
               store: Option<ObservationStore>) -> io::Result<Self> {
        let mut streams = HashMap::new();
        for ((peer, stream_id), sensor) in grants {
            if !bounded(&sensor, MAX_SENSOR_BYTES) { return Err(bad("sensor name required")); }
            let mut stream = SensorStream::new(stream_id);
            if let Some(saved) = store.as_ref().map(|s| s.load(&peer, stream_id)).transpose()?.flatten() {
                stream.restore(saved)?;
            }
            streams.insert((peer, stream_id), (sensor, stream, None));
        }
        Ok(Self { streams: Mutex::new(streams), store, credentials: crate::credentials::CredentialStore::in_memory()? })
    }

    /// Use `credentials` (for example a file-backed store shared with the
    /// lifecycle server) for revocation and key rotation. Grants and stream
    /// state are keyed by the publisher's principal.
    pub fn with_credentials(mut self, credentials: crate::credentials::CredentialStore) -> Self {
        self.credentials = credentials;
        self
    }

    /// Permanently revoke a publisher certificate; takes effect on its next frame.
    pub fn revoke(&self, peer: &str) -> io::Result<()> {
        self.credentials.revoke(peer, crate::replay::unix_time_ms()?, None)
    }

    /// Accept one frame from an authenticated peer. State advances only after
    /// the new high-water mark is durably persisted.
    pub fn accept(&self, peer: &str, frame: &Frame) -> io::Result<Observation> {
        let principal = self.credentials.resolve(peer, crate::replay::unix_time_ms()?)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "certificate revoked"))?;
        let peer = principal.as_str();
        let mut streams = self.streams.lock().map_err(|_| io::Error::other("receiver mutex poisoned"))?;
        let (sensor, stream, latest) = streams.get_mut(&(peer.to_owned(), frame.stream_id))
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "no sensor grant"))?;
        let (observation, next) = stream.check(frame, Some(sensor))?;
        if let Some(store) = &self.store { store.save(peer, frame.stream_id, &next)?; }
        stream.accept(frame, Some(sensor))?;
        *latest = Some(observation.clone());
        Ok(observation)
    }

    pub fn latest(&self, peer: &str, stream_id: u32) -> Option<Observation> {
        self.streams.lock().ok()?.get(&(peer.to_owned(), stream_id)).and_then(|(_, _, l)| l.clone())
    }

    pub fn status(&self, peer: &str, stream_id: u32) -> Option<StreamStatus> {
        self.streams.lock().ok()?.get(&(peer.to_owned(), stream_id)).map(|(_, s, _)| s.status())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seq: u64, ts: i64, value: f64) -> Frame {
        Frame { kind: OBSERVATION, stream_id: 3, sequence: seq,
                payload: serde_json::to_vec(&serde_json::json!(
                    {"sensor": "temp", "value": value, "unit": "Cel", "timestamp_ms": ts})).unwrap() }
    }

    #[test]
    fn sequence_gap_and_timestamp_rules() {
        let mut s = SensorStream::new(3);
        s.accept(&frame(10, 100, 1.0), Some("temp")).unwrap();
        assert!(s.accept(&frame(10, 101, 1.0), None).is_err());
        assert!(s.accept(&frame(9, 101, 1.0), None).is_err());
        assert!(s.accept(&frame(11, 99, 1.0), None).is_err());
        assert!(s.accept(&frame(11 + DEFAULT_MAX_GAP + 1, 101, 1.0), None).is_err());
        assert!(s.accept(&frame(11, 101, 1.0), Some("pressure")).is_err());
        s.accept(&frame(13, 100, 2.0), None).unwrap();
        assert_eq!(s.status(), StreamStatus { accepted: 2, gaps: 2, last_sequence: Some(13), last_timestamp_ms: Some(100) });
    }

    #[test]
    fn payload_rules() {
        for bad in [
            &br#"{"sensor":"t","value":1,"unit":"C"}"#[..],
            br#"{"sensor":"t","value":true,"unit":"C","timestamp_ms":1}"#,
            br#"{"sensor":"t","value":"1","unit":"C","timestamp_ms":1}"#,
            br#"{"sensor":"","value":1,"unit":"C","timestamp_ms":1}"#,
            br#"{"sensor":"t","value":1,"unit":"C","timestamp_ms":1.0}"#,
            br#"{"sensor":"t","value":1,"unit":"C","timestamp_ms":-1}"#,
            br#"{"sensor":"t","value":1,"unit":"C","timestamp_ms":9223372036854775808}"#,
            br#"{"sensor":"t","value":1e400,"unit":"C","timestamp_ms":1}"#,
            br#"{"sensor":"t","sensor":"u","value":1,"unit":"C","timestamp_ms":1}"#,
            br#"{"sensor":"t","value":NaN,"unit":"C","timestamp_ms":1}"#,
        ] {
            assert!(parse_observation(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let ok = parse_observation(br#"{"timestamp_ms":5,"unit":"C","value":-0,"sensor":"t"}"#).unwrap();
        assert_eq!(ok.canonical(), serde_json::json!(["t", 0.0, "C", 5]));
    }

    #[test]
    fn receiver_persists_before_advancing_and_restores() {
        let path = std::env::temp_dir().join(format!("mpcc-msp-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let grants = || [(("peer".to_owned(), 3), "temp".to_owned())];
        {
            let r = ObservationReceiver::new(grants(), Some(ObservationStore::open(&path).unwrap())).unwrap();
            r.accept("peer", &frame(u64::MAX - 1, 5, 1.0)).unwrap();
            assert!(r.accept("other", &frame(u64::MAX, 6, 1.0)).is_err());
        }
        let r = ObservationReceiver::new(grants(), Some(ObservationStore::open(&path).unwrap())).unwrap();
        assert_eq!(r.status("peer", 3).unwrap().last_sequence, Some(u64::MAX - 1));
        assert!(r.accept("peer", &frame(u64::MAX - 1, 7, 1.0)).is_err());
        r.accept("peer", &frame(u64::MAX, 7, 2.0)).unwrap();
        drop(r);
        Connection::open(&path).unwrap().execute("UPDATE msp_streams SET last_sequence = '-1'", []).unwrap();
        assert!(ObservationReceiver::new(grants(), Some(ObservationStore::open(&path).unwrap())).is_err());
        let _ = std::fs::remove_file(path);
    }
}
