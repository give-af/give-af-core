//! Quake III Arena / QuakeWorld UDP datagram dissector.
//!
//! Every datagram starts with a u32 LE header:
//! - 0xFFFFFFFF ("-1") marks a connectionless out-of-band packet, followed by
//!   an ASCII command (e.g. "getstatus", "getinfo", "connect", "rcon").
//! - anything else is an in-game packet whose first u32 is the sequence
//!   number.

pub const OOB_HEADER: u32 = 0xFFFF_FFFF;

#[derive(Debug, PartialEq, Eq)]
pub enum QuakePacket {
    /// Out-of-band connectionless packet; `command` is the ASCII command word.
    Connectionless { command: String, payload: Vec<u8> },
    /// In-game packet; `seq` is the sequence number.
    Game { seq: u32, payload: Vec<u8> },
}

#[derive(Debug, PartialEq, Eq)]
pub enum QuakeError {
    TooShort,
    BadCommand,
}

pub fn parse_datagram(d: &[u8]) -> Result<QuakePacket, QuakeError> {
    if d.len() < 4 {
        return Err(QuakeError::TooShort);
    }
    let header = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    if header == OOB_HEADER {
        let rest = &d[4..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let cmd_bytes = &rest[..end];
        if cmd_bytes.is_empty() || !cmd_bytes.iter().all(|b| b.is_ascii_graphic()) {
            return Err(QuakeError::BadCommand);
        }
        let command = String::from_utf8_lossy(cmd_bytes).into_owned();
        let payload = if end < rest.len() { rest[end + 1..].to_vec() } else { Vec::new() };
        Ok(QuakePacket::Connectionless { command, payload })
    } else {
        Ok(QuakePacket::Game { seq: header, payload: d[4..].to_vec() })
    }
}

/// Maps a parsed packet to the (state, id) pair used by the rules engine:
/// connectionless packets are "query" state with the command's first byte as id;
/// game packets are "play" with id 0.
pub fn rules_view(p: &QuakePacket) -> (&'static str, u32, &[u8]) {
    match p {
        QuakePacket::Connectionless { command, payload } => {
            ("query", command.as_bytes().first().copied().unwrap_or(0) as u32, payload)
        }
        QuakePacket::Game { payload, .. } => ("play", 0, payload),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connectionless() {
        let mut d = OOB_HEADER.to_le_bytes().to_vec();
        d.extend_from_slice(b"getstatus\0response here");
        let p = parse_datagram(&d).unwrap();
        match p {
            QuakePacket::Connectionless { command, payload } => {
                assert_eq!(command, "getstatus");
                assert_eq!(payload, b"response here");
                let (state, id, _) = rules_view(&QuakePacket::Connectionless { command: command.clone(), payload: vec![] });
                assert_eq!(state, "query");
                assert_eq!(id, b'g' as u32);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn parses_game_packet() {
        let mut d = 42u32.to_le_bytes().to_vec();
        d.extend_from_slice(&[1, 2, 3]);
        let p = parse_datagram(&d).unwrap();
        let (state, id, _) = rules_view(&p);
        assert_eq!((state, id), ("play", 0));
        match p {
            QuakePacket::Game { seq, payload } => {
                assert_eq!(seq, 42);
                assert_eq!(payload, vec![1, 2, 3]);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn rejects_short_and_bad_command() {
        assert_eq!(parse_datagram(&[1, 2, 3]).unwrap_err(), QuakeError::TooShort);
        let mut d = OOB_HEADER.to_le_bytes().to_vec();
        d.extend_from_slice(&[0u8]);
        assert_eq!(parse_datagram(&d).unwrap_err(), QuakeError::BadCommand);
    }
}
