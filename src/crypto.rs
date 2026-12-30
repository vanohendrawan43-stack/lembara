use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305},
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn hex_decode(hex_str: &str) -> Option<Vec<u8>> {
    if hex_str.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    for i in 0..(hex_str.len() / 2) {
        out.push(u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).ok()?);
    }
    Some(out)
}

fn derive_v3_key(secret: &str) -> LessSafeKey {
    let mut input = Vec::with_capacity(17 + secret.len());
    input.extend_from_slice(b"lembara-vault-v3:");
    input.extend_from_slice(secret.as_bytes());
    let key_bytes = digest::digest(&digest::SHA256, &input);
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes.as_ref())
        .expect("SHA-256 produces 32-byte key for ChaCha20-Poly1305");
    LessSafeKey::new(unbound)
}

pub fn is_encrypted_vault_value(val: &str) -> bool {
    val.starts_with("v3:") || val.starts_with("v2:")
}

/// Encrypts plaintext using audited `ring::aead::CHACHA20_POLY1305` with a random 96-bit nonce.
/// Output format: `v3:<nonce_hex>:<ciphertext_and_tag_hex>`.
pub fn encrypt_secret(plain: &str, key: &str) -> String {
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .expect("SystemRandom failed to generate nonce");

    let aead_key = derive_v3_key(key);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plain.as_bytes().to_vec();
    aead_key
        .seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .expect("AEAD seal failed");

    format!("v3:{}:{}", hex_encode(&nonce_bytes), hex_encode(&in_out))
}

fn decrypt_v3(rest: &str, key: &str) -> Option<String> {
    let (nonce_hex, ct_hex) = rest.split_once(':')?;
    let nonce_vec = hex_decode(nonce_hex)?;
    if nonce_vec.len() != 12 {
        return None;
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_vec);

    let mut ct = hex_decode(ct_hex)?;
    let aead_key = derive_v3_key(key);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let plain = aead_key.open_in_place(nonce, Aad::empty(), &mut ct).ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

// Legacy v2 decryption (ChaCha20 counter=1 + HMAC-SHA256 verified via ring::hmac)
// Retained strictly for zero-downtime backward compatibility with existing v2 records.
fn legacy_v2_chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut s = [0u32; 16];
    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    let mut x = s;
    let qr = |st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
        st[a] = st[a].wrapping_add(st[b]);
        st[d] ^= st[a];
        st[d] = st[d].rotate_left(16);
        st[c] = st[c].wrapping_add(st[d]);
        st[b] ^= st[c];
        st[b] = st[b].rotate_left(12);
        st[a] = st[a].wrapping_add(st[b]);
        st[d] ^= st[a];
        st[d] = st[d].rotate_left(8);
        st[c] = st[c].wrapping_add(st[d]);
        st[b] ^= st[c];
        st[b] = st[b].rotate_left(7);
    };
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = x[i].wrapping_add(s[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

fn legacy_v2_chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (blk_idx, chunk) in data.chunks(64).enumerate() {
        let ks = legacy_v2_chacha20_block(key, (blk_idx as u32).wrapping_add(1), nonce);
        for (b, k) in chunk.iter().zip(ks.iter()) {
            out.push(b ^ k);
        }
    }
    out
}

fn decrypt_v2(rest: &str, key: &str) -> Option<String> {
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let nonce_vec = hex_decode(parts[0])?;
    if nonce_vec.len() != 12 {
        return None;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct = hex_decode(parts[1])?;
    let tag = hex_decode(parts[2])?;

    let enc_digest = digest::digest(&digest::SHA256, format!("lembara-vault-enc:{}", key).as_bytes());
    let mac_digest = digest::digest(&digest::SHA256, format!("lembara-vault-mac:{}", key).as_bytes());

    let mut mac_input = Vec::with_capacity(12 + ct.len());
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&ct);

    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, mac_digest.as_ref());
    hmac::verify(&hmac_key, &mac_input, &tag).ok()?;

    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(enc_digest.as_ref());
    let plain = legacy_v2_chacha20_xor(&enc_key, &nonce, &ct);
    String::from_utf8(plain).ok()
}

/// Decrypts either `v3:` (ring ChaCha20-Poly1305) or legacy `v2:` (Encrypt-then-MAC).
pub fn decrypt_secret(encoded: &str, key: &str) -> Option<String> {
    if let Some(rest) = encoded.strip_prefix("v3:") {
        decrypt_v3(rest, key)
    } else if let Some(rest) = encoded.strip_prefix("v2:") {
        decrypt_v2(rest, key)
    } else {
        None
    }
}

/// Decrypts using `primary_key` first, then falls back to `fallback_key` (e.g. legacy `jwt_secret`).
/// Returns `Some((plaintext, needs_migration))` where `needs_migration` is true if the record
/// was in legacy `v2:` format or encrypted with `fallback_key` instead of `primary_key`.
pub fn decrypt_secret_with_fallback(
    encoded: &str,
    primary_key: &str,
    fallback_key: &str,
) -> Option<(String, bool)> {
    if let Some(plain) = decrypt_secret(encoded, primary_key) {
        let needs_migration = !encoded.starts_with("v3:");
        return Some((plain, needs_migration));
    }
    if !fallback_key.is_empty() && fallback_key != primary_key {
        if let Some(plain) = decrypt_secret(encoded, fallback_key) {
            return Some((plain, true));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_legacy_v2(plain: &str, key: &str) -> String {
        let nonce = [0x11u8; 12];
        let enc_digest = digest::digest(&digest::SHA256, format!("lembara-vault-enc:{}", key).as_bytes());
        let mac_digest = digest::digest(&digest::SHA256, format!("lembara-vault-mac:{}", key).as_bytes());
        let mut enc_key = [0u8; 32];
        enc_key.copy_from_slice(enc_digest.as_ref());
        let ct = legacy_v2_chacha20_xor(&enc_key, &nonce, plain.as_bytes());
        let mut mac_input = Vec::with_capacity(12 + ct.len());
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(&ct);
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, mac_digest.as_ref());
        let tag = hmac::sign(&hmac_key, &mac_input);
        format!("v2:{}:{}:{}", hex_encode(&nonce), hex_encode(&ct), hex_encode(tag.as_ref()))
    }

    #[test]
    fn test_v3_roundtrip_and_unique_nonces() {
        let key = "vault-key-test-2026";
        let c1 = encrypt_secret("MyP@ssw0rd!2026", key);
        let c2 = encrypt_secret("MyP@ssw0rd!2026", key);
        assert!(c1.starts_with("v3:"));
        assert_ne!(c1, c2, "Random nonce must produce unique ciphertexts");
        assert_eq!(decrypt_secret(&c1, key).as_deref(), Some("MyP@ssw0rd!2026"));
        assert_eq!(decrypt_secret(&c2, key).as_deref(), Some("MyP@ssw0rd!2026"));
    }

    #[test]
    fn test_v3_tampered_and_wrong_key_rejected() {
        let key = "vault-key-test-2026";
        let c = encrypt_secret("secret-value", key);
        assert_eq!(decrypt_secret(&c, "wrong-key"), None);

        let mut tampered = c.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert_eq!(decrypt_secret(&tampered, key), None);
    }

    #[test]
    fn test_v2_backward_compatibility_and_tamper() {
        let key = "legacy-jwt-secret";
        let legacy = make_legacy_v2("DbPass#OldFormat", key);
        assert!(legacy.starts_with("v2:"));
        assert_eq!(decrypt_secret(&legacy, key).as_deref(), Some("DbPass#OldFormat"));
        assert_eq!(decrypt_secret(&legacy, "other-key"), None);

        let mut tampered = legacy.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert_eq!(decrypt_secret(&tampered, key), None);

        let (plain, needs_mig) =
            decrypt_secret_with_fallback(&legacy, key, key).expect("v2 decrypt should succeed");
        assert_eq!(plain, "DbPass#OldFormat");
        assert!(needs_mig, "v2 record should be flagged for migration to v3");
    }

    #[test]
    fn test_fallback_key_migration() {
        let old_jwt = "old-jwt-secret-123";
        let new_vault = "new-dedicated-vault-key-456";
        let enc_old = encrypt_secret("cluster-node-secret", old_jwt);

        let (plain, needs_mig) =
            decrypt_secret_with_fallback(&enc_old, new_vault, old_jwt).expect("fallback decrypt");
        assert_eq!(plain, "cluster-node-secret");
        assert!(needs_mig, "record encrypted with fallback key should migrate");

        let re_enc = encrypt_secret(&plain, new_vault);
        let (plain2, needs_mig2) =
            decrypt_secret_with_fallback(&re_enc, new_vault, old_jwt).expect("primary decrypt");
        assert_eq!(plain2, "cluster-node-secret");
        assert!(!needs_mig2);
    }
}
