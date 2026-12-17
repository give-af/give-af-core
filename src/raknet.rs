//! RakNet dissector (Minecraft Bedrock, Roblox, GTA V, ...).
//!
//! Datagram classes by first byte:
//! - 0x00..=0x7F: "offline" connection-setup messages, fixed 16-byte magic
//!   right after the id.
//! - 0x80..=0x9F: frame-set datagrams (bit 0x80 set, bits 0x40/0x20 clear):
//!   a uint24le sequence number followed by one or more frames. A fragmented
//!   frame (flag 0x10) carries compound size (u32be), compound id (u16be) and
//!   fragment index (u32be); fragments are reassembled per session with caps.
//! - >= 0xA0 (incl. 0xA0 NACK, 0xC0 ACK): other connected traffic — header
//!   validity only.
//!
//! In-game payloads are encrypted at the application layer; we only enforce
//! header validity, size/rate limits and split caps.

use crate::reassemble::SplitFrag;

/// Magic bytes following the id byte of offline (0x00..=0x7F) datagrams.
pub const OFFLINE_MAGIC: [u8; 16] = [
    0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE, 0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78,
];

pub const OFFLINE_ID_MAX: u8 = 0x7F;
pub const FRAMESET_ID_MIN: u8 = 0x80;
pub const FRAMESET_ID_MAX: u8 = 0x9F;
pub const GAME_ID_MIN: u8 = 0xA0;

/// Frame flags byte: top 3 bits reliability, this bit set when the frame is
/// fragmented and part of a compound.
pub const FLAG_FRAGMENTED: u8 = 0x10;

/// Common offline ids: unconnected ping, open-connection request/reply 1+2,
/// connected ping/pong, disconnect, etc.
pub mod id {
    pub const UNCONNECTED_PING: u8 = 0x01;
    pub const OPEN_CONNECTION_REQUEST_1: u8 = 0x05;
    pub const OPEN_CONNECTION_REPLY_1: u8 = 0x06;
    pub const OPEN_CONNECTION_REQUEST_2: u8 = 0x07;
    pub const OPEN_CONNECTION_REPLY_2: u8 = 0x08;
    pub const CONNECTED_PING: u8 = 0x00;
    pub const DISCONNECT: u8 = 0x15;
}

/// One fragment of a fragmented frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// Number of fragments in the compound.
    pub compound_size: u32,
    /// Identifies which compound this fragment is part of.
    pub compound_id: u16,
    /// Zero-based index of this fragment in the compound.
    pub index: u32,
    /// Fragment payload (the frame body).
    pub body: Vec<u8>,
}

impl SplitFrag for Fragment {
    fn split_key(&self) -> u64 {
        self.compound_id as u64
    }
    fn split_count(&self) -> u32 {
        self.compound_size
    }
    fn split_index(&self) -> u32 {
        self.index
    }
    fn fragment(&self) -> &[u8] {
        &self.body
    }
}

/// A single frame inside a frame-set datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub flags: u8,
    pub fragment: Option<Fragment>,
    pub body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RakPacket {
    /// Offline/connection-setup datagram with a valid magic.
    Offline { id: u8, payload: Vec<u8> },
    /// Offline-range id but bad/missing magic.
    OfflineBadMagic { id: u8 },
    /// Frame-set datagram (id 0x80..=0x9F) with parsed frames.
    FrameSet { header: u8, seq: u32, frames: Vec<Frame> },
    /// Other connected datagram (id >= 0xA0), payload not inspected.
    Game { id: u8, payload: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum RakError {
    TooShort,
    Malformed,
}

pub fn parse_datagram(d: &[u8]) -> Result<RakPacket, RakError> {
    if d.is_empty() {
        return Err(RakError::TooShort);
    }
    let id = d[0];
    if (FRAMESET_ID_MIN..=FRAMESET_ID_MAX).contains(&id) {
        let (seq, frames) = parse_frame_set(d)?;
        return Ok(RakPacket::FrameSet { header: id, seq, frames });
    }
    if id <= OFFLINE_ID_MAX {
        if d.len() < 1 + 16 {
            return Ok(RakPacket::OfflineBadMagic { id });
        }
        if d[1..17] == OFFLINE_MAGIC {
            Ok(RakPacket::Offline { id, payload: d[17..].to_vec() })
        } else {
            Ok(RakPacket::OfflineBadMagic { id })
        }
    } else {
        Ok(RakPacket::Game { id, payload: d[1..].to_vec() })
    }
}

/// Parses a frame-set datagram body (after the header byte): uint24le sequence
/// number, then length-prefixed frames. Reliability-dependent indices are
/// uint24le; a fragmented frame adds compound size (u32be), compound id
/// (u16be) and fragment index (u32be) before its body.
pub fn parse_frame_set(d: &[u8]) -> Result<(u32, Vec<Frame>), RakError> {
    if d.len() < 4 {
        return Err(RakError::Malformed);
    }
    let seq = u32::from_le_bytes([d[1], d[2], d[3], 0]);
    let mut pos = 4usize;
    let mut frames = Vec::new();
    while pos < d.len() {
        let flags = d[pos];
        pos += 1;
        if pos + 2 > d.len() {
            return Err(RakError::Malformed);
        }
        let bit_len = u16::from_be_bytes([d[pos], d[pos + 1]]) as usize;
        pos += 2;
        let rel = flags >> 5;
        if matches!(rel, 2 | 3 | 4) {
            pos += 3; // reliable frame index
        }
        if matches!(rel, 1 | 4) {
            pos += 3; // sequenced frame index
        }
        if matches!(rel, 1 | 3 | 4) {
            pos += 4; // ordered frame index + order channel
        }
        let frag = if flags & FLAG_FRAGMENTED != 0 {
            if pos + 10 > d.len() {
                return Err(RakError::Malformed);
            }
            let compound_size = u32::from_be_bytes(d[pos..pos + 4].try_into().unwrap());
            let compound_id = u16::from_be_bytes(d[pos + 4..pos + 6].try_into().unwrap());
            let index = u32::from_be_bytes(d[pos + 6..pos + 10].try_into().unwrap());
            pos += 10;
            Some((compound_size, compound_id, index))
        } else {
            None
        };
        let n = (bit_len + 7) / 8;
        if pos + n > d.len() {
            return Err(RakError::Malformed);
        }
        let body = d[pos..pos + n].to_vec();
        pos += n;
        let fragment = frag.map(|(compound_size, compound_id, index)| Fragment {
            compound_size,
            compound_id,
            index,
            body: body.clone(),
        });
        frames.push(Frame { flags, fragment, body });
    }
    Ok((seq, frames))
}

/// Maps to the rules engine: offline -> "query" with the RakNet id; frame-set
/// and other connected datagrams -> "play". Bad-magic offline packets map to
/// "query" too (rulesets can drop them via the id allowlist).
pub fn rules_view(p: &RakPacket) -> (&'static str, u32) {
    match p {
        RakPacket::Offline { id, .. } | RakPacket::OfflineBadMagic { id } => ("query", *id as u32),
        RakPacket::FrameSet { header, .. } => ("play", *header as u32),
        RakPacket::Game { id, .. } => ("play", *id as u32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reassemble::{Reassembler, ReassemblyError};

    fn offline(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut d = vec![id];
        d.extend_from_slice(&OFFLINE_MAGIC);
        d.extend_from_slice(payload);
        d
    }

    /// Builds a frame-set datagram with one reliable-ordered frame.
    fn frameset(seq: u32, frag: Option<(u32, u16, u32)>, body: &[u8]) -> Vec<u8> {
        let mut d = vec![0x80u8];
        d.extend_from_slice(&seq.to_le_bytes()[..3]);
        let mut flags = 3u8 << 5; // reliable ordered
        if frag.is_some() {
            flags |= FLAG_FRAGMENTED;
        }
        d.push(flags);
        d.extend_from_slice(&(body.len() as u16 * 8).to_be_bytes());
        d.extend_from_slice(&[0, 0, 1]); // reliable index
        d.extend_from_slice(&[0, 0, 2]); // order index
        d.push(0); // order channel
        if let Some((size, id, idx)) = frag {
            d.extend_from_slice(&size.to_be_bytes());
            d.extend_from_slice(&id.to_be_bytes());
            d.extend_from_slice(&idx.to_be_bytes());
        }
        d.extend_from_slice(body);
        d
    }

    #[test]
    fn parses_offline_with_magic() {
        let d = offline(id::UNCONNECTED_PING, b"rest");
        let p = parse_datagram(&d).unwrap();
        assert_eq!(p, RakPacket::Offline { id: id::UNCONNECTED_PING, payload: b"rest".to_vec() });
        assert_eq!(rules_view(&p), ("query", 0x01));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut d = vec![id::UNCONNECTED_PING];
        d.extend_from_slice(&[0u8; 16]);
        d.push(0xAA);
        let p = parse_datagram(&d).unwrap();
        assert_eq!(p, RakPacket::OfflineBadMagic { id: 0x01 });
        // short offline datagram also counts as bad magic
        let p = parse_datagram(&[0x05, 1, 2, 3]).unwrap();
        assert_eq!(p, RakPacket::OfflineBadMagic { id: 0x05 });
    }

    #[test]
    fn parses_game_packet() {
        // 0xC0 = ACK, not a frame-set id
        let mut d = vec![0xC0u8];
        d.extend_from_slice(&[1, 2, 3]);
        let p = parse_datagram(&d).unwrap();
        assert_eq!(p, RakPacket::Game { id: 0xC0, payload: vec![1, 2, 3] });
        assert_eq!(rules_view(&p), ("play", 0xC0));
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(parse_datagram(&[]).unwrap_err(), RakError::TooShort);
    }

    #[test]
    fn parses_unfragmented_frameset() {
        let d = frameset(7, None, &[0xFE, 1, 2, 3]);
        let p = parse_datagram(&d).unwrap();
        let view = rules_view(&p);
        match p {
            RakPacket::FrameSet { header, seq, frames } => {
                assert_eq!(header, 0x80);
                assert_eq!(seq, 7);
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].body, vec![0xFE, 1, 2, 3]);
                assert!(frames[0].fragment.is_none());
            }
            other => panic!("expected frameset, got {other:?}"),
        }
        assert_eq!(view, ("play", 0x80));
    }

    #[test]
    fn parses_fragmented_frameset() {
        let d = frameset(9, Some((2, 42, 1)), b"world");
        let p = parse_datagram(&d).unwrap();
        match p {
            RakPacket::FrameSet { frames, .. } => {
                let f = frames[0].fragment.as_ref().unwrap();
                assert_eq!(f.compound_size, 2);
                assert_eq!(f.compound_id, 42);
                assert_eq!(f.index, 1);
                assert_eq!(f.body, b"world");
            }
            other => panic!("expected frameset, got {other:?}"),
        }
    }

    #[test]
    fn rejects_malformed_frameset() {
        assert_eq!(parse_datagram(&[0x80, 1, 2]).unwrap_err(), RakError::Malformed);
        // flags + bit length but truncated body
        let d = [0x80u8, 0, 0, 1, 0x60, 0x00, 0x08, 0xAA];
        assert_eq!(parse_datagram(&d).unwrap_err(), RakError::Malformed);
        // fragmented but truncated fragment header
        let d = [0x80u8, 0, 0, 1, 0x70, 0x00, 0x08, 0, 0, 1, 0, 0, 2, 0];
        assert_eq!(parse_datagram(&d).unwrap_err(), RakError::Malformed);
    }

    #[test]
    fn reassembles_fragments_out_of_order() {
        let d0 = frameset(1, Some((2, 7, 0)), b"hello ");
        let d1 = frameset(2, Some((2, 7, 1)), b"world");
        let f0 = match parse_datagram(&d0).unwrap() {
            RakPacket::FrameSet { frames, .. } => frames[0].fragment.clone().unwrap(),
            _ => panic!(),
        };
        let f1 = match parse_datagram(&d1).unwrap() {
            RakPacket::FrameSet { frames, .. } => frames[0].fragment.clone().unwrap(),
            _ => panic!(),
        };
        let mut r = Reassembler::<Fragment>::default();
        assert!(r.add(f0, 100).unwrap().is_none());
        let body = r.add(f1, 101).unwrap().unwrap();
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn reassembly_rejects_bad_fragments() {
        let mk = |size: u32, id: u16, idx: u32, body: &[u8]| Fragment {
            compound_size: size,
            compound_id: id,
            index: idx,
            body: body.to_vec(),
        };
        let mut r = Reassembler::<Fragment>::new(4, 8);
        assert_eq!(r.add(mk(9, 1, 0, b"xx"), 100), Err(ReassemblyError::SplitCountInvalid));
        assert_eq!(r.add(mk(2, 2, 2, b"xx"), 100), Err(ReassemblyError::FragmentIndexInvalid));
        assert!(r.add(mk(2, 3, 0, b"ab"), 100).unwrap().is_none());
        assert_eq!(r.add(mk(2, 3, 0, b"ab"), 101), Err(ReassemblyError::DuplicateFragment));
        assert_eq!(r.add(mk(1, 4, 0, b"123456789"), 100), Err(ReassemblyError::ReassembledTooLarge));
    }
}
