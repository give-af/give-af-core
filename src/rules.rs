use crate::minecraft::read_varint;
use serde::Deserialize;
use std::path::Path;

pub const MAX_RULESETS: usize = 64;
/// Hard caps enforced at load time (mirrored in the JSON schema):
/// max_frame_bytes drives a per-connection buffer in the TCP proxy and
/// max_reassembled_bytes bounds the reassembled datagram size.
/// Hard cap on a ruleset's max_frame_bytes. Bounds the per-connection parser
/// buffer in the TCP proxy (one frame + header); 4 MiB matches the largest
/// shipped baseline, so worst-case proxy memory per connection is ~4 MiB.
pub const MAX_FRAME_BYTES_CAP: u32 = 4 * 1024 * 1024;
pub const MAX_REASSEMBLED_BYTES_CAP: u32 = 65536;
pub const MAX_RATE_LIMIT_CAP: u32 = 1_000_000;

#[derive(Clone, Debug, Deserialize)]
pub struct StateRule {
    pub name: String,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: u32,
    #[serde(default)]
    pub allowed_ids: Option<Vec<u32>>,
}

fn default_max_bytes() -> u32 {
    2097152
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    U8,
    U16,
    U32,
    I16,
    I32,
    I64,
    Boolean,
    Varint,
    String,
    Bytes,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FieldRule {
    #[serde(rename = "type")]
    pub ty: FieldType,
    #[serde(default)]
    pub max_len: Option<u32>,
    #[serde(default)]
    pub max_value: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct FieldRules {
    pub state: String,
    pub packet_id: u32,
    #[serde(default)]
    pub packet_name: Option<String>,
    #[serde(default)]
    pub fields: Vec<FieldRule>,
    #[serde(default)]
    pub allow_trailing: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Rules {
    pub name: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default = "default_max_frame")]
    pub max_frame_bytes: u32,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_packets_per_sec: u32,
    #[serde(default = "default_max_split")]
    pub max_split_fragments: u16,
    #[serde(default = "default_max_reassembled")]
    pub max_reassembled_bytes: u32,
    #[serde(default)]
    pub states: Vec<StateRule>,
    #[serde(default)]
    pub field_rules: Vec<FieldRules>,
}

fn default_protocol() -> String { "minecraft".to_string() }
fn default_max_frame() -> u32 { 2097152 }
fn default_rate_limit() -> u32 { 200 }
fn default_max_split() -> u16 { 64 }
fn default_max_reassembled() -> u32 { 65536 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Drop,
}

impl Rules {
    pub fn state_rule(&self, state: &str) -> Option<&StateRule> {
        self.states.iter().find(|s| s.name == state)
    }

    pub fn allowed_id(sr: Option<&StateRule>, id: u32) -> bool {
        match sr.and_then(|s| s.allowed_ids.as_ref()) {
            None => true,
            Some(list) => list.contains(&id),
        }
    }

    pub fn verdict(&self, state: &str, id: u32, frame_len: u32) -> Verdict {
        if frame_len > self.max_frame_bytes {
            return Verdict::Drop;
        }
        if let Some(s) = self.state_rule(state) {
            if frame_len > s.max_bytes {
                return Verdict::Drop;
            }
        }
        if !Self::allowed_id(self.state_rule(state), id) {
            return Verdict::Drop;
        }
        Verdict::Pass
    }

    pub fn field_rules_for(&self, state: &str, id: u32) -> Option<&FieldRules> {
        self.field_rules.iter().find(|fr| fr.packet_id == id && fr.state == state)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FieldError {
    Truncated,
    ValueTooLarge,
    FieldTooLong,
    TrailingBytes,
    VarInt(crate::minecraft::VarIntError),
}

impl From<crate::minecraft::VarIntError> for FieldError {
    fn from(e: crate::minecraft::VarIntError) -> Self {
        FieldError::VarInt(e)
    }
}

pub fn validate_fields(fr: &FieldRules, payload: &[u8]) -> Result<(), FieldError> {
    let mut off = 0usize;
    for f in &fr.fields {
        match f.ty {
            FieldType::U8 | FieldType::Boolean => {
                if off + 1 > payload.len() { return Err(FieldError::Truncated); }
                off += 1;
            }
            FieldType::U16 | FieldType::I16 => {
                if off + 2 > payload.len() { return Err(FieldError::Truncated); }
                off += 2;
            }
            FieldType::U32 | FieldType::I32 => {
                if off + 4 > payload.len() { return Err(FieldError::Truncated); }
                off += 4;
            }
            FieldType::I64 => {
                if off + 8 > payload.len() { return Err(FieldError::Truncated); }
                off += 8;
            }
            FieldType::Varint => {
                let v = read_varint(&payload[off..])?;
                if let Some(m) = f.max_value {
                    if v.value > m { return Err(FieldError::ValueTooLarge); }
                }
                off += v.len;
            }
            FieldType::String | FieldType::Bytes => {
                let l = read_varint(&payload[off..])?;
                off += l.len;
                if off + l.value as usize > payload.len() { return Err(FieldError::Truncated); }
                if let Some(m) = f.max_len {
                    if l.value > m { return Err(FieldError::FieldTooLong); }
                }
                off += l.value as usize;
            }
        }
    }
    if !fr.allow_trailing && off != payload.len() {
        return Err(FieldError::TrailingBytes);
    }
    Ok(())
}

/// Loads all *.json rulesets from a directory, enforcing the safety caps.
pub fn load_dir(dir: &Path) -> Result<Vec<Rules>, String> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => return Err(format!("read_dir {}: {e}", dir.display())),
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        if out.len() >= MAX_RULESETS {
            return Err("too many rulesets".to_string());
        }
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if text.len() > 1 << 20 {
            return Err(format!("ruleset {} too large", path.display()));
        }
        let r: Rules = serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        if r.max_frame_bytes > MAX_FRAME_BYTES_CAP {
            return Err(format!("ruleset '{}': max_frame_bytes exceeds cap {MAX_FRAME_BYTES_CAP}", r.name));
        }
        if r.max_reassembled_bytes > MAX_REASSEMBLED_BYTES_CAP {
            return Err(format!("ruleset '{}': max_reassembled_bytes exceeds cap {MAX_REASSEMBLED_BYTES_CAP}", r.name));
        }
        if r.rate_limit_packets_per_sec > MAX_RATE_LIMIT_CAP {
            return Err(format!("ruleset '{}': rate_limit_packets_per_sec exceeds cap {MAX_RATE_LIMIT_CAP}", r.name));
        }
        out.push(r);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Rules {
        serde_json::from_str(r#"{
            "name": "t",
            "max_frame_bytes": 100,
            "states": [{"name":"handshake","max_bytes":10,"allowed_ids":[0]}]
        }"#).unwrap()
    }

    #[test]
    fn verdict_matrix() {
        let r = sample();
        assert_eq!(r.verdict("handshake", 0, 5), Verdict::Pass);
        assert_eq!(r.verdict("handshake", 1, 5), Verdict::Drop);
        assert_eq!(r.verdict("handshake", 0, 11), Verdict::Drop);
        assert_eq!(r.verdict("handshake", 0, 101), Verdict::Drop);
        assert_eq!(r.verdict("play", 99, 5), Verdict::Pass);
        assert!(Rules::allowed_id(None, 42));
    }

    #[test]
    fn field_validation() {
        let fr: FieldRules = serde_json::from_str(r#"{
            "state":"play","packet_id":5,
            "fields":[{"type":"string","max_len":4},{"type":"varint","max_value":64}]
        }"#).unwrap();
        let mut payload = Vec::new();
        let mut b = [0u8; 5];
        let n = crate::minecraft::write_varint(&mut b, 3);
        payload.extend_from_slice(&b[..n]);
        payload.extend_from_slice(b"abc");
        let n = crate::minecraft::write_varint(&mut b, 10);
        payload.extend_from_slice(&b[..n]);
        validate_fields(&fr, &payload).unwrap();
        let mut bad = payload.clone();
        bad.pop();
        bad.extend_from_slice(&[200, 0]); // varint 200 > max_value 64
        assert_eq!(validate_fields(&fr, &bad), Err(FieldError::ValueTooLarge));
    }

    #[test]
    fn load_dir_enforces_caps() {
        let dir = std::env::temp_dir().join(format!("give-af-rules-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("big.json"), r#"{"name":"x","max_frame_bytes":999999999}"#).unwrap();
        assert!(load_dir(&dir).unwrap_err().contains("max_frame_bytes"));
        std::fs::write(dir.join("big.json"), r#"{"name":"y","max_reassembled_bytes":999999999}"#).unwrap();
        assert!(load_dir(&dir).unwrap_err().contains("max_reassembled_bytes"));
        std::fs::write(dir.join("big.json"), r#"{"name":"z","rate_limit_packets_per_sec":999999999}"#).unwrap();
        assert!(load_dir(&dir).unwrap_err().contains("rate_limit_packets_per_sec"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
