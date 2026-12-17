//! RakNet header-only dissector (Minecraft Bedrock, Roblox, GTA V, ...).
//!
//! Every RakNet datagram starts with a 1-byte packet id. Ids 0x00..=0x8F are
//! "offline" connection-setup messages and carry a fixed 16-byte magic right
//! after the id; ids >= 0x80 are in-game encapsulated traffic (encrypted at
//! the application layer — we only enforce header validity + size/rate).

/// Magic bytes following the id byte of offline (0x00..=0x8F) datagrams.
pub const OFFLINE_MAGIC: [u8; 16] = [
    0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE, 0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78,
];

pub const OFFLINE_ID_MAX: u8 = 0x8F;
pub const GAME_ID_MIN: u8 = 0x80;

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

#[derive(Debug, PartialEq, Eq)]
pub enum RakPacket {
    /// Offline/connection-setup datagram with a valid magic.
    Offline { id: u8, payload: Vec<u8> },
    /// Offline-range id but bad/missing magic.
    OfflineBadMagic { id: u8 },
    /// In-game datagram (id >= 0x80), payload not inspected.
    Game { id: u8, payload: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum RakError {
    TooShort,
}

pub fn parse_datagram(d: &[u8]) -> Result<RakPacket, RakError> {
    if d.is_empty() {
        return Err(RakError::TooShort);
    }
    let id = d[0];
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

/// Maps to the rules engine: offline -> "query" with the RakNet id; game ->
/// "play" with the RakNet id. Bad-magic offline packets map to "query" too
/// (rulesets can drop them via the id allowlist).
pub fn rules_view(p: &RakPacket) -> (&'static str, u32) {
    match p {
        RakPacket::Offline { id, .. } | RakPacket::OfflineBadMagic { id } => ("query", *id as u32),
        RakPacket::Game { id, .. } => ("play", *id as u32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut d = vec![id];
        d.extend_from_slice(&OFFLINE_MAGIC);
        d.extend_from_slice(payload);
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
        d.extend_from_slice(b"x");
        let p = parse_datagram(&d).unwrap();
        assert_eq!(p, RakPacket::OfflineBadMagic { id: 0x01 });
        // short offline datagram also counts as bad magic
        let p = parse_datagram(&[0x05, 1, 2, 3]).unwrap();
        assert_eq!(p, RakPacket::OfflineBadMagic { id: 0x05 });
    }

    #[test]
    fn parses_game_packet() {
        let mut d = vec![0x9Fu8];
        d.extend_from_slice(&[1, 2, 3]);
        let p = parse_datagram(&d).unwrap();
        assert_eq!(p, RakPacket::Game { id: 0x9F, payload: vec![1, 2, 3] });
        assert_eq!(rules_view(&p), ("play", 0x9F));
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(parse_datagram(&[]).unwrap_err(), RakError::TooShort);
    }
}
