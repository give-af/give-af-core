use crate::minecraft::{read_varint, VarIntError};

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
}

impl Parser {
    pub fn new(capacity: usize) -> Parser {
        Parser { buf: Vec::new(), capacity, consumed: 0 }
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
        let raw = avail[..len.len + len.value as usize].to_vec();
        self.consumed += len.len + len.value as usize;
        Ok(Some(Frame {
            packet_id: pid.value,
            payload: body[pid.len..].to_vec(),
            raw,
        }))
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
        let mut p = Parser::new(64);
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
        let mut p = Parser::new(64);
        p.feed(&[2, 1, 0xAA, 2, 2, 0xBB]).unwrap();
        assert_eq!(p.next_frame(1024).unwrap().unwrap().packet_id, 1);
        assert_eq!(p.next_frame(1024).unwrap().unwrap().packet_id, 2);
        assert!(p.next_frame(1024).unwrap().is_none());
    }

    #[test]
    fn exact_max_accepted() {
        let mut p = Parser::new(64);
        p.feed(&[4, 7, 1, 2, 3]).unwrap();
        let f = p.next_frame(4).unwrap().unwrap();
        assert_eq!(f.packet_id, 7);
        assert_eq!(f.payload, vec![1, 2, 3]);
    }

    #[test]
    fn rejects() {
        let mut p = Parser::new(64);
        p.feed(&[0xFF, 0xFF, 0x7F]).unwrap();
        assert_eq!(p.next_frame(1024), Err(ParseError::FrameTooLarge));

        let mut p = Parser::new(64);
        p.feed(&[0]).unwrap();
        assert_eq!(p.next_frame(1024), Err(ParseError::EmptyFrame));

        let mut p = Parser::new(8);
        p.feed(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(p.feed(&[9]), Err(ParseError::BufferFull));
    }
}
