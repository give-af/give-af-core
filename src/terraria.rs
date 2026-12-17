//! Terraria (TCP) framing.
//!
//! Packet layout: u16 LE length (counts the packet-id + payload, not the
//! length field itself), u16 LE packet id, payload. There is no handshake
//! state in our model: everything is "play" state.

/// Well-known packet ids (a small allowlist-friendly subset; the full set is
/// large, so baselines typically allow all ids under a size cap).
pub mod id {
    pub const CONNECT_REQUEST: u16 = 1;
    pub const DISCONNECT: u16 = 2;
    pub const HEARTBEAT: u16 = 4;
    pub const WORLD_INFO: u16 = 5;
    pub const PLAYER_INFO: u16 = 16;
    pub const PLAYER_UPDATE: u16 = 22;
    pub const TILE_SQUARE: u16 = 79;
    pub const PROJECTILE: u16 = 27;
    pub const NPC_UPDATE: u16 = 23;
    pub const CHAT: u16 = 82;
}

pub const STATE: &str = "play";

/// Reads one Terraria frame from `buf`. Returns (packet_id, frame_len) where
/// frame_len is the total bytes consumed (length field + body), or None if
/// more data is needed.
pub fn read_frame_header(buf: &[u8], max_frame: u32) -> Result<Option<(u32, usize)>, FrameError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if len < 2 {
        return Err(FrameError::EmptyFrame);
    }
    if len as u32 > max_frame {
        return Err(FrameError::FrameTooLarge);
    }
    let total = 2 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let packet_id = u16::from_le_bytes([buf[2], buf[3]]) as u32;
    Ok(Some((packet_id, total)))
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    EmptyFrame,
    FrameTooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u16, payload: &[u8]) -> Vec<u8> {
        let mut d = ((payload.len() + 2) as u16).to_le_bytes().to_vec();
        d.extend_from_slice(&id.to_le_bytes());
        d.extend_from_slice(payload);
        d
    }

    #[test]
    fn roundtrip() {
        let d = frame(id::CHAT, b"hello");
        let (pid, total) = read_frame_header(&d, 1024).unwrap().unwrap();
        assert_eq!(pid, id::CHAT as u32);
        assert_eq!(total, d.len());
    }

    #[test]
    fn split_header_and_body() {
        let d = frame(id::HEARTBEAT, &[]);
        assert!(read_frame_header(&d[..1], 1024).unwrap().is_none());
        assert!(read_frame_header(&d[..3], 1024).unwrap().is_none());
        assert!(read_frame_header(&d, 1024).unwrap().is_some());
    }

    #[test]
    fn rejects() {
        assert_eq!(read_frame_header(&[0, 0, 0], 1024), Err(FrameError::EmptyFrame));
        let big = frame(1, &[0u8; 2000]);
        assert_eq!(read_frame_header(&big, 1024), Err(FrameError::FrameTooLarge));
    }
}
