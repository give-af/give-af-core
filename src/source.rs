use crate::reassemble::SplitFrag;

pub use crate::reassemble::{
    Reassembler, ReassemblyError, DEFAULT_MAX_REASSEMBLED, DEFAULT_MAX_SPLIT_FRAGMENTS, MAX_SPLITS_PER_FLOW,
    SPLIT_TIMEOUT_SECS,
};

pub const SINGLE_HEADER: u32 = 0xFFFF_FFFF;
pub const SPLIT_HEADER: u32 = 0xFFFF_FFFE;
pub const A2S_INFO: u8 = 0x54; // 'T'

#[derive(Debug)]
pub struct SinglePacket {
    pub id: u8,
    pub payload: Vec<u8>,
    pub state: &'static str,
}

#[derive(Debug)]
pub struct SplitHeader {
    pub id: u8,
    pub split_id: u16,
    pub split_count: u16,
    pub frag_index: u16,
    pub fragment: Vec<u8>,
}

pub enum DatagramKind {
    Single(SinglePacket),
    Split(SplitHeader),
    Invalid,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DatagramError {
    TooShort,
    SplitRejected,
    UnknownHeader,
}

pub fn parse_datagram_header(d: &[u8]) -> DatagramKind {
    if d.len() < 5 {
        return DatagramKind::Invalid;
    }
    let header = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    match header {
        SINGLE_HEADER => {
            let id = d[4];
            let state = if id == A2S_INFO { "query" } else { "play" };
            DatagramKind::Single(SinglePacket {
                id,
                payload: d[5..].to_vec(),
                state,
            })
        }
        SPLIT_HEADER => {
            if d.len() < 11 {
                return DatagramKind::Invalid;
            }
            DatagramKind::Split(SplitHeader {
                id: d[4],
                split_id: u16::from_le_bytes([d[5], d[6]]),
                split_count: u16::from_le_bytes([d[7], d[8]]),
                frag_index: u16::from_le_bytes([d[9], d[10]]),
                fragment: d[11..].to_vec(),
            })
        }
        _ => DatagramKind::Invalid,
    }
}

pub fn parse_datagram(d: &[u8]) -> Result<SinglePacket, DatagramError> {
    if d.len() < 5 {
        return Err(DatagramError::TooShort);
    }
    if u32::from_le_bytes([d[0], d[1], d[2], d[3]]) == SPLIT_HEADER {
        return Err(DatagramError::SplitRejected);
    }
    match parse_datagram_header(d) {
        DatagramKind::Single(p) => Ok(p),
        DatagramKind::Split(_) => Err(DatagramError::SplitRejected),
        DatagramKind::Invalid => Err(DatagramError::UnknownHeader),
    }
}

impl SplitFrag for SplitHeader {
    fn split_key(&self) -> u64 {
        (self.split_id as u64) << 8 | self.id as u64
    }
    fn split_count(&self) -> u32 {
        self.split_count as u32
    }
    fn split_index(&self) -> u32 {
        self.frag_index as u32
    }
    fn fragment(&self) -> &[u8] {
        &self.fragment
    }
    fn prefix(&self) -> Option<u8> {
        Some(self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split_datagram(id: u8, split_id: u16, count: u16, frag: u16, data: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&SPLIT_HEADER.to_le_bytes());
        d.push(id);
        d.extend_from_slice(&split_id.to_le_bytes());
        d.extend_from_slice(&count.to_le_bytes());
        d.extend_from_slice(&frag.to_le_bytes());
        d.extend_from_slice(data);
        d
    }

    fn header(d: &[u8]) -> SplitHeader {
        match parse_datagram_header(d) {
            DatagramKind::Split(h) => h,
            _ => panic!("expected split"),
        }
    }

    #[test]
    fn parses_single_packet() {
        let d = [0xFF, 0xFF, 0xFF, 0xFF, 0x2A, 1, 2, 3];
        let p = parse_datagram(&d).unwrap();
        assert_eq!(p.id, 0x2A);
        assert_eq!(p.state, "play");
        assert_eq!(p.payload, vec![1, 2, 3]);
    }

    #[test]
    fn a2s_info_maps_to_query() {
        let d = [0xFF, 0xFF, 0xFF, 0xFF, 0x54, b'x'];
        assert_eq!(parse_datagram(&d).unwrap().state, "query");
    }

    #[test]
    fn rejects_short_split_unknown() {
        assert_eq!(parse_datagram(&[0xFF, 0xFF, 0xFF]).unwrap_err(), DatagramError::TooShort);
        assert_eq!(parse_datagram(&[0xFE, 0xFF, 0xFF, 0xFF, 0x00]).unwrap_err(), DatagramError::SplitRejected);
        assert_eq!(parse_datagram(&[0x01, 0x02, 0x03, 0x04, 0x00]).unwrap_err(), DatagramError::UnknownHeader);
    }

    #[test]
    fn reassembler_out_of_order() {
        let mut r = Reassembler::default();
        let f0 = split_datagram(0x2A, 7, 2, 0, b"hello ");
        let f1 = split_datagram(0x2A, 7, 2, 1, b"world");
        assert!(r.add(header(&f0), 100).unwrap().is_none());
        let done = r.add(header(&f1), 101).unwrap().unwrap();
        assert_eq!(done[0], 0x2A);
        assert_eq!(&done[1..], b"hello world");
    }

    #[test]
    fn reassembler_rejects_bad() {
        let mut r = Reassembler::new(4, 8);
        let bad_count = split_datagram(1, 1, 9, 0, b"xx");
        assert_eq!(r.add(header(&bad_count), 100), Err(ReassemblyError::SplitCountInvalid));
        let f = split_datagram(1, 5, 2, 0, b"ab");
        assert!(r.add(header(&f), 100).unwrap().is_none());
        assert_eq!(r.add(header(&f), 101), Err(ReassemblyError::DuplicateFragment));
        let big = split_datagram(1, 6, 1, 0, b"123456789");
        assert_eq!(r.add(header(&big), 100), Err(ReassemblyError::ReassembledTooLarge));
    }
}
