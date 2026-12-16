#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Handshake = 0,
    Status = 1,
    Login = 2,
    Play = 3,
    Unknown = 255,
}

impl State {
    pub fn from_u32(v: u32) -> State {
        match v {
            0 => State::Handshake,
            1 => State::Status,
            2 => State::Login,
            3 => State::Play,
            _ => State::Unknown,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            State::Handshake => "handshake",
            State::Status => "status",
            State::Login => "login",
            State::Play => "play",
            State::Unknown => "unknown",
        }
    }
}

pub const MAX_VARINT_BYTES: usize = 5;

#[derive(Debug)]
pub struct VarInt {
    pub value: u32,
    pub len: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VarIntError {
    Incomplete,
    Malformed,
    Overflow,
}

pub fn read_varint(buf: &[u8]) -> Result<VarInt, VarIntError> {
    let mut value: u64 = 0;
    let mut i = 0;
    while i < buf.len() {
        let b = buf[i];
        value |= ((b & 0x7F) as u64) << (i * 7);
        if b & 0x80 == 0 {
            if value > u32::MAX as u64 {
                return Err(VarIntError::Overflow);
            }
            return Ok(VarInt { value: value as u32, len: i + 1 });
        }
        if i + 1 >= MAX_VARINT_BYTES {
            return Err(VarIntError::Malformed);
        }
        i += 1;
    }
    Err(VarIntError::Incomplete)
}

/// Writes a varint into `buf` (must be >= 5 bytes). Returns bytes written.
pub fn write_varint(buf: &mut [u8], mut value: u32) -> usize {
    let mut n = 0;
    loop {
        if value < 0x80 {
            buf[n] = value as u8;
            return n + 1;
        }
        buf[n] = ((value & 0x7F) | 0x80) as u8;
        n += 1;
        value >>= 7;
    }
}

pub struct Handshake {
    pub protocol_version: u32,
    pub server_address: String,
    pub port: u16,
    pub next_state: State,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandshakeError {
    VarInt(VarIntError),
    Truncated,
    InvalidNextState,
}

impl From<VarIntError> for HandshakeError {
    fn from(e: VarIntError) -> Self {
        HandshakeError::VarInt(e)
    }
}

pub fn parse_handshake(payload: &[u8]) -> Result<Handshake, HandshakeError> {
    let pv = read_varint(payload)?;
    let mut off = pv.len;
    if off >= payload.len() {
        return Err(HandshakeError::Truncated);
    }
    let slen = read_varint(&payload[off..])?;
    off += slen.len;
    if off + slen.value as usize > payload.len() {
        return Err(HandshakeError::Truncated);
    }
    let addr = payload[off..off + slen.value as usize].to_vec();
    off += slen.value as usize;
    if off + 2 > payload.len() {
        return Err(HandshakeError::Truncated);
    }
    let port = u16::from_be_bytes([payload[off], payload[off + 1]]);
    off += 2;
    if off >= payload.len() {
        return Err(HandshakeError::Truncated);
    }
    let ns = read_varint(&payload[off..])?;
    let next_state = match ns.value {
        1 => State::Status,
        2 => State::Login,
        _ => return Err(HandshakeError::InvalidNextState),
    };
    Ok(Handshake {
        protocol_version: pv.value,
        server_address: String::from_utf8_lossy(&addr).into_owned(),
        port,
        next_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_boundaries() {
        let values = [0u32, 1, 127, 128, 255, 300, 2097151, 2097152, u32::MAX];
        for v in values {
            let mut buf = [0u8; 8];
            let n = write_varint(&mut buf, v);
            let r = read_varint(&buf[..n]).unwrap();
            assert_eq!(r.value, v);
            assert_eq!(r.len, n);
        }
    }

    #[test]
    fn varint_rejects_bad() {
        assert_eq!(read_varint(&[0x80]).unwrap_err(), VarIntError::Incomplete);
        assert_eq!(read_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]).unwrap_err(), VarIntError::Malformed);
        assert_eq!(read_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0x7F]).unwrap_err(), VarIntError::Overflow);
    }

    #[test]
    fn handshake_ok_and_truncated() {
        let host = b"localhost";
        let mut p = Vec::new();
        let mut b = [0u8; 5];
        let n = write_varint(&mut b, 767);
        p.extend_from_slice(&b[..n]);
        let n = write_varint(&mut b, host.len() as u32);
        p.extend_from_slice(&b[..n]);
        p.extend_from_slice(host);
        p.extend_from_slice(&25565u16.to_be_bytes());
        let n = write_varint(&mut b, 2);
        p.extend_from_slice(&b[..n]);
        let hs = parse_handshake(&p).unwrap();
        assert_eq!(hs.protocol_version, 767);
        assert_eq!(hs.server_address, "localhost");
        assert_eq!(hs.port, 25565);
        assert_eq!(hs.next_state, State::Login);

        assert!(parse_handshake(&[0x00, 0xFF]).is_err());
        assert!(parse_handshake(&[0x00, 0x02, 0xFF, 0x03]).is_err());
    }
}
