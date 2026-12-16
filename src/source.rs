use std::collections::HashMap;

pub const SINGLE_HEADER: u32 = 0xFFFF_FFFF;
pub const SPLIT_HEADER: u32 = 0xFFFF_FFFE;
pub const A2S_INFO: u8 = 0x54; // 'T'

pub const MAX_SPLITS_PER_FLOW: usize = 8;
pub const DEFAULT_MAX_SPLIT_FRAGMENTS: u16 = 64;
pub const DEFAULT_MAX_REASSEMBLED: usize = 65536;
pub const SPLIT_TIMEOUT_SECS: i64 = 10;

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

struct Split {
    split_id: u16,
    id: u8,
    count: u16,
    have: u64,
    parts: Vec<Vec<u8>>,
    len: usize,
    last_seen: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReassemblyError {
    SplitCountInvalid,
    FragmentIndexInvalid,
    TooManySplits,
    DuplicateFragment,
    ReassembledTooLarge,
}

pub struct Reassembler {
    splits: HashMap<(u16, u8), Split>,
    pub max_count: u16,
    pub max_reassembled: usize,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self { splits: HashMap::new(), max_count: DEFAULT_MAX_SPLIT_FRAGMENTS, max_reassembled: DEFAULT_MAX_REASSEMBLED }
    }
}

impl Reassembler {
    pub fn new(max_count: u16, max_reassembled: usize) -> Self {
        Self { splits: HashMap::new(), max_count, max_reassembled }
    }

    fn sweep(&mut self, now: i64) {
        self.splits.retain(|_, sp| now - sp.last_seen <= SPLIT_TIMEOUT_SECS);
    }

    /// Add a fragment. Returns the reassembled body (packet id byte + payload)
    /// when the split is complete, None otherwise.
    pub fn add(&mut self, h: SplitHeader, now: i64) -> Result<Option<Vec<u8>>, ReassemblyError> {
        if h.split_count == 0 || h.split_count > self.max_count {
            return Err(ReassemblyError::SplitCountInvalid);
        }
        if h.frag_index >= h.split_count {
            return Err(ReassemblyError::FragmentIndexInvalid);
        }
        self.sweep(now);
        let max_reassembled = self.max_reassembled;
        let key = (h.split_id, h.id);
        let sp = match self.splits.get_mut(&key) {
            Some(sp) if sp.count == h.split_count => sp,
            Some(_) => {
                // conflicting count for same split id: drop old, start fresh
                self.splits.remove(&key);
                self.insert_new(key, &h, now)
            }
            None => self.insert_new(key, &h, now),
        };
        sp.last_seen = now;
        let bit = 1u64 << h.frag_index;
        if sp.have & bit != 0 {
            return Err(ReassemblyError::DuplicateFragment);
        }
        if sp.len + h.fragment.len() > max_reassembled {
            return Err(ReassemblyError::ReassembledTooLarge);
        }
        sp.parts[h.frag_index as usize] = h.fragment;
        sp.len += sp.parts[h.frag_index as usize].len();
        sp.have |= bit;
        if sp.have.count_ones() as u16 == sp.count {
            let mut body = Vec::with_capacity(1 + sp.len);
            body.push(sp.id);
            for part in &sp.parts {
                body.extend_from_slice(part);
            }
            self.splits.remove(&key);
            return Ok(Some(body));
        }
        Ok(None)
    }

    fn insert_new(&mut self, key: (u16, u8), h: &SplitHeader, now: i64) -> &mut Split {
        if self.splits.len() >= MAX_SPLITS_PER_FLOW {
            // evict oldest
            if let Some(oldest) = self.splits.iter().min_by_key(|(_, sp)| sp.last_seen).map(|(k, _)| *k) {
                self.splits.remove(&oldest);
            } else {
                // unreachable, but keep the error contract
            }
        }
        let parts = vec![Vec::new(); h.split_count as usize];
        self.splits.insert(key, Split {
            split_id: h.split_id,
            id: h.id,
            count: h.split_count,
            have: 0,
            parts,
            len: 0,
            last_seen: now,
        });
        self.splits.get_mut(&key).unwrap()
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
