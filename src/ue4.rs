//! Unreal Engine 4/5 UDP dissector (ARK, Palworld, Fortnite, ...).
//!
//! UE4/UE5 game packets are bit-packed (FNetBitReader, MSB-first): the very
//! first bit is `bHandshake` — 1 means a PacketHandler handshake packet
//! (connection setup, stateless connect, etc.), 0 means a game packet whose
//! body is a packet header (seq/ack history) followed by bunches. Bunches can
//! be compressed or encrypted by PacketHandler components (Oodle, AES), so we
//! only classify the handshake bit and enforce size/rate caps; bunches are
//! not parsed.

/// First bit of every UE4/5 UDP datagram (MSB of byte 0): handshake flag.
pub const HANDSHAKE_BIT: u8 = 0x80;

#[derive(Debug, PartialEq, Eq)]
pub enum UePacket {
    /// PacketHandler handshake / connection-setup packet.
    Handshake,
    /// Game packet (packet header + bunches), payload not inspected.
    Game,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UeError {
    TooShort,
}

pub fn parse_datagram(d: &[u8]) -> Result<UePacket, UeError> {
    if d.is_empty() {
        return Err(UeError::TooShort);
    }
    Ok(if d[0] & HANDSHAKE_BIT != 0 { UePacket::Handshake } else { UePacket::Game })
}

/// Maps to the rules engine: handshake -> "query", game -> "play".
pub fn rules_view(p: &UePacket) -> (&'static str, u32) {
    match p {
        UePacket::Handshake => ("query", 0),
        UePacket::Game => ("play", 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_bit_set() {
        let p = parse_datagram(&[0x80, 1, 2, 3]).unwrap();
        assert_eq!(p, UePacket::Handshake);
        assert_eq!(rules_view(&p), ("query", 0));
        let p = parse_datagram(&[0xFF]).unwrap();
        assert_eq!(p, UePacket::Handshake);
    }

    #[test]
    fn game_packet() {
        let p = parse_datagram(&[0x00, 1, 2, 3]).unwrap();
        assert_eq!(p, UePacket::Game);
        assert_eq!(rules_view(&p), ("play", 0));
        let p = parse_datagram(&[0x7F, 0xAA]).unwrap();
        assert_eq!(p, UePacket::Game);
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(parse_datagram(&[]).unwrap_err(), UeError::TooShort);
    }
}
