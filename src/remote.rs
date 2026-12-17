use crate::pqc;
use std::path::{Path, PathBuf};

pub const MANIFEST_NAME: &str = "MANIFEST";
pub const SIG_NAME: &str = "MANIFEST.sig";

const MAX_BUNDLE_DEPTH: usize = 16;

/// Collects regular files under `dir`, relative to `root`. Never follows
/// symlinks (entry.file_type does not traverse them) and rejects them, so a
/// malicious bundle cannot cause unbounded recursion or point outside the
/// bundle.
fn collect_files(root: &Path, dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if depth > MAX_BUNDLE_DEPTH {
        return Err("bundle nesting too deep".to_string());
    }
    let rd = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            return Err(format!("symlink in bundle: {}", path.display()));
        }
        if ft.is_dir() {
            collect_files(root, &path, depth + 1, out)?;
        } else if ft.is_file() {
            let rel = path.strip_prefix(root).map_err(|_| "strip_prefix")? .to_path_buf();
            out.push(rel);
        }
    }
    Ok(())
}

/// Builds the manifest text: one "<sha256hex>  <relpath>" line per file
/// (excluding the manifest and its signature), sorted by path.
pub fn build_manifest(dir: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    collect_files(dir, dir, 0, &mut files)?;
    files.sort();
    let mut out = String::new();
    for rel in files {
        let name = rel.to_string_lossy();
        if name.ends_with(MANIFEST_NAME) || name.ends_with(SIG_NAME) {
            continue;
        }
        let data = std::fs::read(dir.join(&rel)).map_err(|e| format!("read {}: {e}", rel.display()))?;
        out.push_str(&format!("{}  {}\n", pqc::sha256_hex(&data), name));
    }
    Ok(out)
}

pub fn sign_bundle(dir: &Path, kp: &pqc::KeyPair) -> Result<(), String> {
    let manifest = build_manifest(dir)?;
    let sig = pqc::sign(kp, manifest.as_bytes());
    std::fs::write(dir.join(MANIFEST_NAME), &manifest).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(SIG_NAME), &sig).map_err(|e| e.to_string())?;
    Ok(())
}

/// Verifies MANIFEST.sig against the pinned ML-DSA-65 public key, then every
/// file hash, then that the bundle contains no unlisted files (an unsigned
/// file, e.g. a plugin .so, must never be loadable from a verified bundle).
pub fn verify_bundle(dir: &Path, pubkey_hex: &str) -> Result<(), String> {
    let manifest = std::fs::read_to_string(dir.join(MANIFEST_NAME))
        .map_err(|e| format!("read MANIFEST: {e}"))?;
    let sig = std::fs::read(dir.join(SIG_NAME)).map_err(|e| format!("read MANIFEST.sig: {e}"))?;
    pqc::verify(pubkey_hex, manifest.as_bytes(), &sig)?;

    let mut listed: Vec<String> = Vec::new();
    for line in manifest.lines() {
        if line.is_empty() {
            continue;
        }
        let sp = line.find(' ').ok_or("invalid manifest line")?;
        let (hex_hash, rel) = (&line[..sp], line[sp + 1..].trim());
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
        {
            return Err(format!("manifest path escapes bundle: {rel}"));
        }
        listed.push(rel.to_string());
        let data = std::fs::read(dir.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
        if pqc::sha256_hex(&data) != hex_hash {
            return Err(format!("hash mismatch for {rel}"));
        }
    }

    let mut actual = Vec::new();
    collect_files(dir, dir, 0, &mut actual)?;
    for rel in actual {
        let name = rel.to_string_lossy();
        if name.ends_with(MANIFEST_NAME) || name.ends_with(SIG_NAME) {
            continue;
        }
        if !listed.iter().any(|l| l == &name) {
            return Err(format!("unlisted file in bundle: {name}"));
        }
    }
    Ok(())
}

/// Clones a git URL into cache_dir (unless already present), then verifies.
pub fn fetch_and_verify(url: &str, pubkey_hex: &str, cache_dir: &Path) -> Result<(), String> {
    if !cache_dir.exists() {
        let status = std::process::Command::new("git")
            .args(["clone", "--depth", "1", url])
            .arg(cache_dir)
            .status()
            .map_err(|e| format!("git clone: {e}"))?;
        if !status.success() {
            return Err("git clone failed".to_string());
        }
    }
    verify_bundle(cache_dir, pubkey_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("give-af-remote-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn manifest_sign_verify_roundtrip() {
        let dir = tmpdir("roundtrip");
        std::fs::write(dir.join("b.json"), "{\"b\":1}\n").unwrap();
        std::fs::write(dir.join("a.json"), "{\"a\":2}\n").unwrap();
        let manifest = build_manifest(&dir).unwrap();
        let a_pos = manifest.find("a.json").unwrap();
        let b_pos = manifest.find("b.json").unwrap();
        assert!(a_pos < b_pos);
        assert!(!manifest.contains("MANIFEST"));
        let kp = pqc::generate_keypair();
        sign_bundle(&dir, &kp).unwrap();
        verify_bundle(&dir, &pqc::public_key_hex(&kp)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_file_rejected() {
        let dir = tmpdir("tamper");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        let kp = pqc::generate_keypair();
        sign_bundle(&dir, &kp).unwrap();
        let pk = pqc::public_key_hex(&kp);
        std::fs::write(dir.join("rules.json"), "tampered\n").unwrap();
        assert!(verify_bundle(&dir, &pk).unwrap_err().contains("hash mismatch"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_manifest_fails_signature() {
        let dir = tmpdir("manifest");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        let kp = pqc::generate_keypair();
        sign_bundle(&dir, &kp).unwrap();
        let pk = pqc::public_key_hex(&kp);
        std::fs::write(dir.join(MANIFEST_NAME), "0000  rules.json\n").unwrap();
        assert!(verify_bundle(&dir, &pk).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_key_rejected() {
        let dir = tmpdir("wrongkey");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        let kp = pqc::generate_keypair();
        sign_bundle(&dir, &kp).unwrap();
        let other = pqc::generate_keypair();
        assert!(verify_bundle(&dir, &pqc::public_key_hex(&other)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlisted_file_rejected() {
        let dir = tmpdir("unlisted");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        let kp = pqc::generate_keypair();
        sign_bundle(&dir, &kp).unwrap();
        let pk = pqc::public_key_hex(&kp);
        std::fs::write(dir.join("evil.so"), b"MZ...").unwrap();
        assert!(verify_bundle(&dir, &pk).unwrap_err().contains("unlisted file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_absolute_path_rejected() {
        let dir = tmpdir("abspath");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        let kp = pqc::generate_keypair();
        let evil = format!("{}  /etc/passwd\n", pqc::sha256_hex(b"x"));
        let sig = pqc::sign(&kp, evil.as_bytes());
        std::fs::write(dir.join(MANIFEST_NAME), &evil).unwrap();
        std::fs::write(dir.join(SIG_NAME), &sig).unwrap();
        assert!(verify_bundle(&dir, &pqc::public_key_hex(&kp)).unwrap_err().contains("escapes bundle"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_in_bundle_rejected() {
        let dir = tmpdir("symlink");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        std::os::unix::fs::symlink("..", dir.join("loop")).unwrap();
        let kp = pqc::generate_keypair();
        sign_bundle(&dir, &kp).unwrap_err(); // signing must also refuse symlinks
        assert!(verify_bundle(&dir, &pqc::public_key_hex(&kp)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_path_traversal_rejected() {
        let dir = tmpdir("traversal");
        std::fs::write(dir.join("rules.json"), "original\n").unwrap();
        let kp = pqc::generate_keypair();
        // craft a manifest referencing ../rules.json, sign it ourselves so the
        // signature check passes and the path check is what fires
        let evil_manifest = format!("{}  ../rules.json\n", pqc::sha256_hex(b"original\n"));
        let sig = pqc::sign(&kp, evil_manifest.as_bytes());
        std::fs::write(dir.join(MANIFEST_NAME), &evil_manifest).unwrap();
        std::fs::write(dir.join(SIG_NAME), &sig).unwrap();
        assert!(verify_bundle(&dir, &pqc::public_key_hex(&kp)).unwrap_err().contains("escapes bundle"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
