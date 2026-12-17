//! Generic UDP split-packet reassembly with hard caps, shared by the
//! protocol dissectors (Source/GoldSrc, RakNet).

use std::collections::HashMap;
use std::marker::PhantomData;

pub const MAX_SPLITS_PER_FLOW: usize = 8;
/// Hard cap on fragments per split (`have` is a u64 bitmask).
pub const MAX_SPLIT_FRAGMENTS: u32 = 64;
pub const DEFAULT_MAX_SPLIT_FRAGMENTS: u32 = 64;
pub const DEFAULT_MAX_REASSEMBLED: usize = 65536;
pub const SPLIT_TIMEOUT_SECS: i64 = 10;

/// A single split fragment as parsed by a protocol dissector.
pub trait SplitFrag {
    /// Session-unique split identifier (e.g. compound/split id).
    fn split_key(&self) -> u64;
    /// Total number of fragments in the split.
    fn split_count(&self) -> u32;
    /// Zero-based index of this fragment.
    fn split_index(&self) -> u32;
    /// Fragment payload.
    fn fragment(&self) -> &[u8];
    /// Optional byte prepended to the reassembled body (e.g. the Source packet id).
    fn prefix(&self) -> Option<u8> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReassemblyError {
    SplitCountInvalid,
    FragmentIndexInvalid,
    DuplicateFragment,
    ReassembledTooLarge,
}

struct Split {
    count: u32,
    have: u64,
    parts: Vec<Vec<u8>>,
    len: usize,
    last_seen: i64,
}

pub struct Reassembler<F: SplitFrag> {
    splits: HashMap<u64, Split>,
    max_count: u32,
    max_reassembled: usize,
    _frag: PhantomData<F>,
}

impl<F: SplitFrag> Default for Reassembler<F> {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SPLIT_FRAGMENTS, DEFAULT_MAX_REASSEMBLED)
    }
}

impl<F: SplitFrag> Reassembler<F> {
    pub fn new(max_count: u32, max_reassembled: usize) -> Self {
        Self {
            splits: HashMap::new(),
            max_count: max_count.min(MAX_SPLIT_FRAGMENTS),
            max_reassembled,
            _frag: PhantomData,
        }
    }

    fn sweep(&mut self, now: i64) {
        self.splits.retain(|_, sp| now - sp.last_seen <= SPLIT_TIMEOUT_SECS);
    }

    /// Add a fragment. Returns the reassembled body (with the optional prefix
    /// byte) when the split is complete, None otherwise.
    pub fn add(&mut self, h: F, now: i64) -> Result<Option<Vec<u8>>, ReassemblyError> {
        let count = h.split_count();
        if count == 0 || count > self.max_count {
            return Err(ReassemblyError::SplitCountInvalid);
        }
        let index = h.split_index();
        if index >= count {
            return Err(ReassemblyError::FragmentIndexInvalid);
        }
        self.sweep(now);
        let max_reassembled = self.max_reassembled;
        let key = h.split_key();
        let sp = match self.splits.get_mut(&key) {
            Some(sp) if sp.count == count => sp,
            Some(_) => {
                // conflicting count for same split id: drop old, start fresh
                self.splits.remove(&key);
                self.insert_new(key, count, now)
            }
            None => self.insert_new(key, count, now),
        };
        sp.last_seen = now;
        let bit = 1u64 << index;
        if sp.have & bit != 0 {
            return Err(ReassemblyError::DuplicateFragment);
        }
        if sp.len + h.fragment().len() > max_reassembled {
            return Err(ReassemblyError::ReassembledTooLarge);
        }
        sp.parts[index as usize] = h.fragment().to_vec();
        sp.len += h.fragment().len();
        sp.have |= bit;
        if sp.have.count_ones() == sp.count {
            let mut body = Vec::with_capacity(sp.len + 1);
            if let Some(p) = h.prefix() {
                body.push(p);
            }
            for part in &sp.parts {
                body.extend_from_slice(part);
            }
            self.splits.remove(&key);
            return Ok(Some(body));
        }
        Ok(None)
    }

    fn insert_new(&mut self, key: u64, count: u32, now: i64) -> &mut Split {
        if self.splits.len() >= MAX_SPLITS_PER_FLOW {
            // evict oldest
            if let Some(oldest) = self.splits.iter().min_by_key(|(_, sp)| sp.last_seen).map(|(k, _)| *k) {
                self.splits.remove(&oldest);
            }
        }
        let parts = vec![Vec::new(); count as usize];
        self.splits.insert(key, Split { count, have: 0, parts, len: 0, last_seen: now });
        self.splits.get_mut(&key).unwrap()
    }
}
