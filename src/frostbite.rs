//! Frostbite support, two levels:
//!
//! 1. UDP game traffic ("frostbite"): size/rate caps only. The in-game
//!    packet format is undocumented and the handshake is encrypted, so no
//!    header parsing is attempted.
//!
//! 2. RSP remote-admin protocol over TCP ("rsp"): documented (Procon /
//!    BF3 PC Server Admin Protocol). Packet: u32 LE size (includes the 4-byte
//!    size field), u32 LE sequence, u16 LE type (0=request, 1=response,
//!    2=event), padding, then word-encoded payload.

pub const RSP_HEADER_LEN: usize = 12;

/// Well-known RSP packet types.
pub mod rsp_type {
    pub const REQUEST: u16 = 0;
    pub const RESPONSE: u16 = 1;
    pub const EVENT: u16 = 2;
}

/// Reads one RSP frame header from `buf`. Returns (type, total_len) where
/// total_len includes the size field, or None if more data is needed.
pub fn read_rsp_frame_header(buf: &[u8], max_frame: u32) -> Result<Option<(u32, usize)>, FrameError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let size = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if size < RSP_HEADER_LEN {
        return Err(FrameError::EmptyFrame);
    }
    if size as u64 > max_frame as u64 + 4 {
        return Err(FrameError::FrameTooLarge);
    }
    if buf.len() < size {
        return Ok(None);
    }
    let ty = u16::from_le_bytes([buf[8], buf[9]]);
    Ok(Some((ty as u32, size)))
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    EmptyFrame,
    FrameTooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ty: u16, payload: &[u8]) -> Vec<u8> {
        let size = (RSP_HEADER_LEN + payload.len()) as u32;
        let mut d = size.to_le_bytes().to_vec();
        d.extend_from_slice(&7u32.to_le_bytes()); // sequence
        d.extend_from_slice(&ty.to_le_bytes());
        d.extend_from_slice(&[0, 0]); // padding
        d.extend_from_slice(payload);
        d
    }

    #[test]
    fn roundtrip() {
        let d = frame(rsp_type::REQUEST, b"admin.words");
        let (ty, total) = read_rsp_frame_header(&d, 65536).unwrap().unwrap();
        assert_eq!(ty, rsp_type::REQUEST as u32);
        assert_eq!(total, d.len());
    }

    #[test]
    fn split_and_rejects() {
        let d = frame(rsp_type::EVENT, &[]);
        assert!(read_rsp_frame_header(&d[..6], 65536).unwrap().is_none());
        assert_eq!(read_rsp_frame_header(&[8, 0, 0, 0, 0], 65536), Err(FrameError::EmptyFrame));
        let big = frame(0, &vec![0u8; 9000]);
        assert_eq!(read_rsp_frame_header(&big, 4096), Err(FrameError::FrameTooLarge));
    }
}
