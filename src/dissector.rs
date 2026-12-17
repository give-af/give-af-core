use crate::minecraft::{read_varint, VarIntError};
use crate::factorio;
use crate::frostbite;
use crate::stardew;
use crate::terraria;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Minecraft,
    Terraria,
    Stardew,
    Factorio,
    Rsp,
}

pub fn codec_for_protocol(protocol: &str) -> Option<Codec> {
    match protocol {
        "minecraft" => Some(Codec::Minecraft),
        "terraria" => Some(Codec::Terraria),
        "stardew" => Some(Codec::Stardew),
        "factorio" => Some(Codec::Factorio),
        "rsp" => Some(Codec::Rsp),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub packet_id: u32,
    pub payload: Vec<u8>,
    pub raw: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    BufferFull,
    EmptyFrame,
    FrameTooLarge,
    VarInt(VarIntError),
}

impl From<VarIntError> for ParseError {
    fn from(e: VarIntError) -> Self {
        ParseError::VarInt(e)
    }
}

/// Streaming frame parser over a fixed-capacity buffer (bounded memory).
pub struct Parser {
    buf: Vec<u8>,
    capacity: usize,
    consumed: usize,
    codec: Codec,
}

impl Parser {
    pub fn new(capacity: usize, codec: Codec) -> Parser {
        Parser { buf: Vec::new(), capacity, consumed: 0, codec }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<(), ParseError> {
        if self.buf.len() + data.len() > self.capacity {
            return Err(ParseError::BufferFull);
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Returns the next complete frame, or None if more data is needed.
    pub fn next_frame(&mut self, max_frame: u32) -> Result<Option<Frame>, ParseError> {
        if self.consumed >= self.buf.len() {
            return Ok(None);
        }
        let avail = &self.buf[self.consumed..];
        let (packet_id, raw, payload): (u32, Vec<u8>, Vec<u8>) = match self.codec {
            Codec::Minecraft => {
                let len = match read_varint(avail) {
                    Ok(v) => v,
                    Err(VarIntError::Incomplete) => return Ok(None),
                    Err(e) => return Err(e.into()),
                };
                if len.value == 0 {
                    return Err(ParseError::EmptyFrame);
                }
                if len.value > max_frame {
                    return Err(ParseError::FrameTooLarge);
                }
                if avail.len() < len.len + len.value as usize {
                    return Ok(None);
                }
                let body = &avail[len.len..len.len + len.value as usize];
                let pid = read_varint(body)?;
                (
                    pid.value,
                    avail[..len.len + len.value as usize].to_vec(),
                    body[pid.len..].to_vec(),
                )
            }
            Codec::Terraria => {
                let (pid, total) = match terraria::read_frame_header(avail, max_frame) {
                    Ok(Some(x)) => x,
                    Ok(None) => return Ok(None),
                    Err(terraria::FrameError::EmptyFrame) => return Err(ParseError::EmptyFrame),
                    Err(terraria::FrameError::FrameTooLarge) => return Err(ParseError::FrameTooLarge),
                };
                (
                    pid,
                    avail[..total].to_vec(),
                    avail[4..total].to_vec(),
                )
            }
            Codec::Factorio => {
                let (pid, total) = match factorio::read_frame_header(avail, max_frame) {
                    Ok(Some(x)) => x,
                    Ok(None) => return Ok(None),
                    Err(factorio::FrameError::EmptyFrame) => return Err(ParseError::EmptyFrame),
                    Err(factorio::FrameError::FrameTooLarge) => return Err(ParseError::FrameTooLarge),
                };
                (
                    pid,
                    avail[..total].to_vec(),
                    avail[5..total].to_vec(),
                )
            }
            Codec::Rsp => {
                let (ty, total) = match frostbite::read_rsp_frame_header(avail, max_frame) {
                    Ok(Some(x)) => x,
                    Ok(None) => return Ok(None),
                    Err(frostbite::FrameError::EmptyFrame) => return Err(ParseError::EmptyFrame),
                    Err(frostbite::FrameError::FrameTooLarge) => return Err(ParseError::FrameTooLarge),
                };
                (
                    ty,
                    avail[..total].to_vec(),
                    avail[frostbite::RSP_HEADER_LEN..total].to_vec(),
                )
            }
            Codec::Stardew => {
                let (pid, total) = match stardew::read_frame_header(avail, max_frame) {
                    Ok(Some(x)) => x,
                    Ok(None) => return Ok(None),
                    Err(stardew::FrameError::EmptyFrame) => return Err(ParseError::EmptyFrame),
                    Err(stardew::FrameError::FrameTooLarge) => return Err(ParseError::FrameTooLarge),
                };
                (
                    pid,
                    avail[..total].to_vec(),
                    avail[8..total].to_vec(),
                )
            }
        };
        self.consumed += raw.len();
        Ok(Some(Frame { packet_id, payload, raw }))
    }

    pub fn compact(&mut self) {
        if self.consumed == 0 {
            return;
        }
        self.buf.drain(..self.consumed);
        self.consumed = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_split_across_chunks() {
        let mut p = Parser::new(64, Codec::Minecraft);
        let raw = [5u8, 0x00, 1, 2, 3, 4];
        p.feed(&raw[..3]).unwrap();
        assert!(p.next_frame(1024).unwrap().is_none());
        p.feed(&raw[3..]).unwrap();
        let f = p.next_frame(1024).unwrap().unwrap();
        assert_eq!(f.packet_id, 0);
        assert_eq!(f.payload, vec![1, 2, 3, 4]);
        p.compact();
        assert!(p.next_frame(1024).unwrap().is_none());
    }

    #[test]
    fn multiple_frames_one_chunk() {
        let mut p = Parser::new(64, Codec::Minecraft);
        p.feed(&[2, 1, 0xAA, 2, 2, 0xBB]).unwrap();
        assert_eq!(p.next_frame(1024).unwrap().unwrap().packet_id, 1);
        assert_eq!(p.next_frame(1024).unwrap().unwrap().packet_id, 2);
        assert!(p.next_frame(1024).unwrap().is_none());
    }

    #[test]
    fn exact_max_accepted() {
        let mut p = Parser::new(64, Codec::Minecraft);
        p.feed(&[4, 7, 1, 2, 3]).unwrap();
        let f = p.next_frame(4).unwrap().unwrap();
        assert_eq!(f.packet_id, 7);
        assert_eq!(f.payload, vec![1, 2, 3]);
    }

    #[test]
    fn rejects() {
        let mut p = Parser::new(64, Codec::Minecraft);
        p.feed(&[0xFF, 0xFF, 0x7F]).unwrap();
        assert_eq!(p.next_frame(1024), Err(ParseError::FrameTooLarge));

        let mut p = Parser::new(64, Codec::Minecraft);
        p.feed(&[0]).unwrap();
        assert_eq!(p.next_frame(1024), Err(ParseError::EmptyFrame));

        let mut p = Parser::new(8, Codec::Minecraft);
        p.feed(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(p.feed(&[9]), Err(ParseError::BufferFull));
    }
}

#[cfg(test)]
mod terraria_tests {
    use super::*;

    #[test]
    fn terraria_frames() {
        let mut p = Parser::new(64, Codec::Terraria);
        let mut d = (4u16).to_le_bytes().to_vec(); // len = id(2) + payload(2)
        d.extend_from_slice(&82u16.to_le_bytes()); // chat
        d.extend_from_slice(&[0xAA, 0xBB]);
        p.feed(&d[..3]).unwrap();
        assert!(p.next_frame(1024).unwrap().is_none());
        p.feed(&d[3..]).unwrap();
        let f = p.next_frame(1024).unwrap().unwrap();
        assert_eq!(f.packet_id, 82);
        assert_eq!(f.payload, vec![0xAA, 0xBB]);
        assert_eq!(f.raw, d);
    }
}

#[cfg(test)]
mod stardew_tests {
    use super::*;

    #[test]
    fn stardew_frames() {
        let mut p = Parser::new(64, Codec::Stardew);
        let mut d = (6u32).to_le_bytes().to_vec(); // len = id(4) + payload(2)
        d.extend_from_slice(&8u32.to_le_bytes()); // chat
        d.extend_from_slice(&[0xAA, 0xBB]);
        p.feed(&d[..5]).unwrap();
        assert!(p.next_frame(1024).unwrap().is_none());
        p.feed(&d[5..]).unwrap();
        let f = p.next_frame(1024).unwrap().unwrap();
        assert_eq!(f.packet_id, 8);
        assert_eq!(f.payload, vec![0xAA, 0xBB]);
        assert_eq!(f.raw, d);
    }
}

#[cfg(test)]
mod factorio_tests {
    use super::*;

    #[test]
    fn factorio_frames() {
        let mut p = Parser::new(64, Codec::Factorio);
        let mut d = (3u32).to_le_bytes().to_vec(); // len = id(1) + payload(2)
        d.push(0x0B); // chat
        d.extend_from_slice(&[0xAA, 0xBB]);
        p.feed(&d[..5]).unwrap();
        assert!(p.next_frame(1024).unwrap().is_none());
        p.feed(&d[5..]).unwrap();
        let f = p.next_frame(1024).unwrap().unwrap();
        assert_eq!(f.packet_id, 0x0B);
        assert_eq!(f.payload, vec![0xAA, 0xBB]);
        assert_eq!(f.raw, d);
    }
}

#[cfg(test)]
mod rsp_tests {
    use super::*;

    #[test]
    fn rsp_frames() {
        let mut p = Parser::new(64, Codec::Rsp);
        let mut d = (14u32).to_le_bytes().to_vec(); // size = 12 header + 2 payload
        d.extend_from_slice(&1u32.to_le_bytes()); // seq
        d.extend_from_slice(&0u16.to_le_bytes()); // type: request
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(&[0xAA, 0xBB]);
        p.feed(&d[..8]).unwrap();
        assert!(p.next_frame(1024).unwrap().is_none());
        p.feed(&d[8..]).unwrap();
        let f = p.next_frame(1024).unwrap().unwrap();
        assert_eq!(f.packet_id, 0);
        assert_eq!(f.payload, vec![0xAA, 0xBB]);
        assert_eq!(f.raw, d);
    }
}
