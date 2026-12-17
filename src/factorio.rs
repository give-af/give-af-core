//! Factorio (TCP) framing.
//!
//! Packet layout (wiki.factorio.com/Network_protocol): u32 LE length (counts
//! everything after the length field itself), then payload whose first byte is
//! the packet id. Everything is "play" state in our model.

pub const STATE: &str = "play";

/// Well-known packet ids (subset; baselines usually allow all ids under a
/// size cap).
pub mod id {
    pub const MAP_DATA: u8 = 0x05;
    pub const CHAT: u8 = 0x0B;
    pub const HEARTBEAT: u8 = 0x0A;
    pub const PLAYER_DATA: u8 = 0x02;
}

/// Reads one Factorio frame header from `buf`. Returns (packet_id, total_len)
/// where total_len includes the 4-byte length field, or None if more data is
/// needed.
pub fn read_frame_header(buf: &[u8], max_frame: u32) -> Result<Option<(u32, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if len as u64 - 1 > max_frame as u64 {
        return Err(FrameError::FrameTooLarge);
    }
    let total = 4 + len;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((buf[4] as u32, total)))
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    EmptyFrame,
    FrameTooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut d = ((payload.len() + 1) as u32).to_le_bytes().to_vec();
        d.push(id);
        d.extend_from_slice(payload);
        d
    }

    #[test]
    fn roundtrip() {
        let d = frame(id::CHAT, b"hi");
        let (pid, total) = read_frame_header(&d, 1024).unwrap().unwrap();
        assert_eq!(pid, id::CHAT as u32);
        assert_eq!(total, d.len());
    }

    #[test]
    fn split_header_and_body() {
        let d = frame(id::HEARTBEAT, &[]);
        assert!(read_frame_header(&d[..2], 1024).unwrap().is_none());
        assert!(read_frame_header(&d[..4], 1024).unwrap().is_none());
        assert!(read_frame_header(&d, 1024).unwrap().is_some());
    }

    #[test]
    fn rejects() {
        assert_eq!(read_frame_header(&[0, 0, 0, 0, 0], 1024), Err(FrameError::EmptyFrame));
        let big = frame(1, &vec![0u8; 5000]);
        assert_eq!(read_frame_header(&big, 1024), Err(FrameError::FrameTooLarge));
    }
}
