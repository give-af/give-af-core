//! Stardew Valley (TCP) framing.
//!
//! Packet layout: u32 LE length (counts the 4-byte packet id + payload, not
//! the length field itself), u32 LE packet id, payload. Everything is "play"
//! state in our model.

pub const STATE: &str = "play";

/// Well-known packet ids (subset; the full set is large — baselines usually
/// allow all ids under a size cap).
pub mod id {
    pub const PLAYER_INFO: u32 = 1;
    pub const LOCATION_DATA: u32 = 2;
    pub const FARM_DATA: u32 = 3;
    pub const CHAT: u32 = 8;
    pub const HEARTBEAT: u32 = 13;
}

/// Reads one Stardew frame header from `buf`. Returns (packet_id, total_len)
/// where total_len includes the 4-byte length field, or None if more data is
/// needed.
pub fn read_frame_header(buf: &[u8], max_frame: u32) -> Result<Option<(u32, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len < 4 {
        return Err(FrameError::EmptyFrame);
    }
    if len as u64 - 4 > max_frame as u64 {
        return Err(FrameError::FrameTooLarge);
    }
    let total = 4 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let packet_id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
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

    fn frame(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut d = ((payload.len() + 4) as u32).to_le_bytes().to_vec();
        d.extend_from_slice(&id.to_le_bytes());
        d.extend_from_slice(payload);
        d
    }

    #[test]
    fn roundtrip() {
        let d = frame(id::CHAT, b"hi");
        let (pid, total) = read_frame_header(&d, 1024).unwrap().unwrap();
        assert_eq!(pid, id::CHAT);
        assert_eq!(total, d.len());
    }

    #[test]
    fn split_header_and_body() {
        let d = frame(id::HEARTBEAT, &[]);
        assert!(read_frame_header(&d[..2], 1024).unwrap().is_none());
        assert!(read_frame_header(&d[..6], 1024).unwrap().is_none());
        assert!(read_frame_header(&d, 1024).unwrap().is_some());
    }

    #[test]
    fn rejects() {
        assert_eq!(read_frame_header(&[0, 0, 0, 0, 0], 1024), Err(FrameError::EmptyFrame));
        let big = frame(1, &vec![0u8; 5000]);
        assert_eq!(read_frame_header(&big, 1024), Err(FrameError::FrameTooLarge));
    }
}
