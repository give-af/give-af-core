use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub const VK_LEN: usize = 1952;
pub const SIG_LEN: usize = 3309;

pub struct KeyPair {
    pub sk: SigningKey<MlDsa65>,
}

pub fn generate_keypair() -> KeyPair {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let seed_arr: ml_dsa::Seed = seed.into();
    KeyPair { sk: SigningKey::<MlDsa65>::from_seed(&seed_arr) }
}

pub fn keypair_from_seed_hex(hex_str: &str) -> Result<KeyPair, String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("secret seed must be 32 bytes, got {}", bytes.len()));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    let seed_arr: ml_dsa::Seed = seed.into();
    Ok(KeyPair { sk: SigningKey::<MlDsa65>::from_seed(&seed_arr) })
}

pub fn public_key_hex(kp: &KeyPair) -> String {
    let enc = kp.sk.verifying_key().encode();
    let bytes: &[u8] = enc.as_ref();
    hex::encode(bytes)
}

pub fn secret_seed_hex(kp: &KeyPair) -> String {
    let seed = kp.sk.to_seed();
    let sb: &[u8] = seed.as_ref();
    hex::encode(sb)
}

pub fn sign(kp: &KeyPair, msg: &[u8]) -> [u8; SIG_LEN] {
    let sig: Signature<MlDsa65> = kp.sk.sign(msg);
    let enc = sig.encode();
    let bytes: &[u8] = enc.as_ref();
    let mut out = [0u8; SIG_LEN];
    out.copy_from_slice(bytes);
    out
}

pub fn verify(pubkey_hex_str: &str, msg: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
    let pk_bytes = hex::decode(pubkey_hex_str.trim()).map_err(|e| format!("invalid pubkey hex: {e}"))?;
    if pk_bytes.len() != VK_LEN {
        return Err(format!("public key must be {VK_LEN} bytes, got {}", pk_bytes.len()));
    }
    let vk = VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(&pk_bytes[..]).map_err(|_| "bad vk encoding")?);
    if sig_bytes.len() != SIG_LEN {
        return Err(format!("signature must be {SIG_LEN} bytes, got {}", sig_bytes.len()));
    }
    let sig = Signature::<MlDsa65>::decode(&EncodedSignature::<MlDsa65>::try_from(sig_bytes).map_err(|_| "bad sig encoding")?)
        .ok_or("invalid signature encoding")?;
    vk.verify(msg, &sig).map_err(|_| "signature verification failed".to_string())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let kp = generate_keypair();
        let msg = b"give-af ruleset manifest";
        let sig = sign(&kp, msg);
        verify(&public_key_hex(&kp), msg, &sig).unwrap();
        assert!(verify(&public_key_hex(&kp), b"tampered", &sig).is_err());
    }

    #[test]
    fn key_serialization_roundtrip() {
        let kp = generate_keypair();
        let seed_hex = secret_seed_hex(&kp);
        let pub_hex = public_key_hex(&kp);
        let kp2 = keypair_from_seed_hex(&seed_hex).unwrap();
        assert_eq!(public_key_hex(&kp2), pub_hex);
        assert!(keypair_from_seed_hex("zz").is_err());
        assert!(keypair_from_seed_hex("abcd").is_err());
    }

    #[test]
    fn wrong_key_rejected() {
        let kp = generate_keypair();
        let other = generate_keypair();
        let sig = sign(&kp, b"m");
        assert!(verify(&public_key_hex(&other), b"m", &sig).is_err());
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(sha256_hex(b"x"), "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881");
    }
}
