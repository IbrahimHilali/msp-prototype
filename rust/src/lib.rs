//! Experimental MPCC v0.1 codec. Wire format is provisional.
//! Header: magic[4], version[u8], kind[u8], stream_id[u32 BE],
//! sequence[u64 BE], payload_length[u32 BE]. No transport or security implied.
use std::convert::TryInto;

pub const MAGIC: &[u8; 4] = b"MPCC";
pub const VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 22;
pub const MAX_PAYLOAD: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub stream_id: u32,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedKind,
    Oversized,
    LengthMismatch,
}

fn valid_kind(kind: u8) -> bool {
    (1..=4).contains(&kind)
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>, CodecError> {
    if !valid_kind(frame.kind) {
        return Err(CodecError::UnsupportedKind);
    }
    if frame.payload.len() > MAX_PAYLOAD {
        return Err(CodecError::Oversized);
    }
    let mut bytes = Vec::with_capacity(HEADER_SIZE + frame.payload.len());
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.push(frame.kind);
    bytes.extend_from_slice(&frame.stream_id.to_be_bytes());
    bytes.extend_from_slice(&frame.sequence.to_be_bytes());
    bytes.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&frame.payload);
    Ok(bytes)
}

pub fn decode(bytes: &[u8]) -> Result<Frame, CodecError> {
    if bytes.len() < HEADER_SIZE {
        return Err(CodecError::Truncated);
    }
    if &bytes[..4] != MAGIC {
        return Err(CodecError::InvalidMagic);
    }
    if bytes[4] != VERSION {
        return Err(CodecError::UnsupportedVersion);
    }
    if !valid_kind(bytes[5]) {
        return Err(CodecError::UnsupportedKind);
    }
    let stream_id = u32::from_be_bytes(bytes[6..10].try_into().expect("fixed header"));
    let sequence = u64::from_be_bytes(bytes[10..18].try_into().expect("fixed header"));
    let size = u32::from_be_bytes(bytes[18..22].try_into().expect("fixed header")) as usize;
    if size > MAX_PAYLOAD {
        return Err(CodecError::Oversized);
    }
    if bytes.len() != HEADER_SIZE + size {
        return Err(CodecError::LengthMismatch);
    }
    Ok(Frame {
        kind: bytes[5],
        stream_id,
        sequence,
        payload: bytes[HEADER_SIZE..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let f = Frame { kind: 1, stream_id: 7, sequence: 42, payload: b"hello".to_vec() };
        assert_eq!(decode(&encode(&f).unwrap()).unwrap(), f);
    }

    #[test]
    fn golden_vector() {
        let f = Frame { kind: 1, stream_id: 2, sequence: 3, payload: b"A".to_vec() };
        assert_eq!(
            encode(&f).unwrap(),
            b"MPCC\x01\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x01A"
        );
    }

    #[test]
    fn malformed_input() {
        assert_eq!(decode(b"MPCC"), Err(CodecError::Truncated));
        let mut data = encode(&Frame { kind: 1, stream_id: 0, sequence: 0, payload: vec![] }).unwrap();
        data[0] = b'X';
        assert_eq!(decode(&data), Err(CodecError::InvalidMagic));
    }

    #[test]
    fn shared_vector_empty() {
        let frame = Frame { kind: 4, stream_id: 0, sequence: 0, payload: vec![] };
        assert_eq!(encode(&frame).unwrap(), b"MPCC\x01\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    }

    #[test]
    fn shared_vector_two_bytes() {
        let frame = Frame { kind: 2, stream_id: 1, sequence: 255, payload: vec![0, 255] };
        assert_eq!(encode(&frame).unwrap(), b"MPCC\x01\x02\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xff\x00\x00\x00\x02\x00\xff");
    }
}


#[cfg(test)]
mod security_regression_tests {
    use super::*;

    fn frame() -> Frame {
        Frame { kind: 1, stream_id: 7, sequence: 42, payload: vec![1, 2, 3] }
    }

    #[test]
    fn rejects_all_unsupported_kinds_on_encode_and_decode() {
        for kind in [0u8, 5, 127, 255] {
            let mut input = frame();
            input.kind = kind;
            assert_eq!(encode(&input), Err(CodecError::UnsupportedKind));
            let mut wire = encode(&frame()).unwrap();
            wire[5] = kind;
            assert_eq!(decode(&wire), Err(CodecError::UnsupportedKind));
        }
    }

    #[test]
    fn rejects_oversized_declared_length_without_allocating_payload() {
        let mut wire = encode(&frame()).unwrap();
        wire[18..22].copy_from_slice(&((MAX_PAYLOAD as u32) + 1).to_be_bytes());
        assert_eq!(decode(&wire), Err(CodecError::Oversized));
    }

    #[test]
    fn rejects_trailing_bytes_and_truncated_payload() {
        let wire = encode(&frame()).unwrap();
        let mut extended = wire.clone();
        extended.push(0);
        assert_eq!(decode(&extended), Err(CodecError::LengthMismatch));
        assert_eq!(decode(&wire[..wire.len() - 1]), Err(CodecError::LengthMismatch));
    }

    #[test]
    fn rejects_wrong_version_and_corrupted_magic() {
        let mut wire = encode(&frame()).unwrap();
        wire[4] = VERSION.wrapping_add(1);
        assert_eq!(decode(&wire), Err(CodecError::UnsupportedVersion));
        wire[4] = VERSION;
        wire[3] ^= 1;
        assert_eq!(decode(&wire), Err(CodecError::InvalidMagic));
    }

    #[test]
    fn accepts_maximum_payload_and_rejects_one_byte_over() {
        let mut input = frame();
        input.payload = vec![0xA5; MAX_PAYLOAD];
        let wire = encode(&input).unwrap();
        assert_eq!(decode(&wire).unwrap(), input);
        input.payload.push(0);
        assert_eq!(encode(&input), Err(CodecError::Oversized));
    }
}
