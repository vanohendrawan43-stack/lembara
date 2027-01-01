use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const SESSION_COOKIE_NAME: &str = "lembara_session";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub role: String,
    pub exp: usize,
    pub iat: usize,
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Argon2 hash gagal: {}", e))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn issue_jwt(username: &str, role: &str, secret: &str, ttl_hours: i64) -> Result<String, String> {
    let now = Utc::now();
    let exp = now + Duration::hours(ttl_hours.max(1));
    let claims = Claims {
        sub: username.to_string(),
        role: role.to_string(),
        iat: now.timestamp() as usize,
        exp: exp.timestamp() as usize,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("Gagal membuat JWT: {}", e))
}

pub fn verify_jwt(token: &str, secret: &str) -> Option<Claims> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .ok()
    .map(|d| d.claims)
}

#[derive(Clone, Default)]
pub struct LoginRateLimiter {
    inner: Arc<Mutex<HashMap<IpAddr, AttemptState>>>,
}

struct AttemptState {
    failures: u32,
    locked_until: Option<Instant>,
    last_attempt: Instant,
}

impl LoginRateLimiter {
    const MAX_FAILURES: u32 = 5;
    const LOCK_SECS: u64 = 15 * 60;
    const WINDOW_SECS: u64 = 15 * 60;

    pub fn check_locked(&self, ip: IpAddr) -> Option<u64> {
        let mut map = self.inner.lock().ok()?;
        let state = map.get_mut(&ip)?;
        if let Some(until) = state.locked_until {
            let now = Instant::now();
            if until > now {
                return Some((until - now).as_secs());
            } else {
                state.locked_until = None;
                state.failures = 0;
            }
        }
        None
    }

    pub fn record_failure(&self, ip: IpAddr) -> (u32, bool) {
        let Ok(mut map) = self.inner.lock() else {
            return (0, false);
        };
        let now = Instant::now();
        if map.len() > 256 {
            map.retain(|_, st| {
                let locked = st.locked_until.map(|u| u > now).unwrap_or(false);
                locked || now.duration_since(st.last_attempt).as_secs() <= Self::WINDOW_SECS
            });
        }
        let entry = map.entry(ip).or_insert(AttemptState {
            failures: 0,
            locked_until: None,
            last_attempt: now,
        });
        if now.duration_since(entry.last_attempt).as_secs() > Self::WINDOW_SECS {
            entry.failures = 0;
        }
        entry.last_attempt = now;
        entry.failures += 1;
        if entry.failures >= Self::MAX_FAILURES {
            entry.locked_until = Some(now + std::time::Duration::from_secs(Self::LOCK_SECS));
            return (entry.failures, true);
        }
        (entry.failures, false)
    }

    pub fn record_success(&self, ip: IpAddr) {
        if let Ok(mut map) = self.inner.lock() {
            map.remove(&ip);
        }
    }
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// --- Native RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s period) ---

const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn generate_totp_secret() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.trim().to_ascii_uppercase().bytes() {
        if ch == b'=' || ch == b' ' || ch == b'-' {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let signing_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = ring::hmac::sign(&signing_key, msg);
    let mut out = [0u8; 20];
    out.copy_from_slice(tag.as_ref());
    out
}

pub fn totp_at(secret_b32: &str, unix_secs: u64) -> Option<String> {
    let key = base32_decode(secret_b32)?;
    let counter = unix_secs / 30;
    let hash = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (hash[19] & 0x0f) as usize;
    let binary = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    Some(format!("{:06}", binary % 1_000_000))
}

/// Verifies a 6-digit RFC 6238 TOTP code within the [-30s, 0, +30s] window
/// and rejects any step `<= last_step` to prevent replay attacks (SEC-07).
pub fn verify_totp_step(secret_b32: &str, code: &str, last_step: u64) -> Option<u64> {
    let clean = code.trim();
    if clean.len() != 6 || !clean.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let now = Utc::now().timestamp().max(0) as u64;
    for delta in [-30i64, 0, 30] {
        let t = (now as i64 + delta).max(0) as u64;
        let step = t / 30;
        if step <= last_step {
            continue;
        }
        if let Some(expected) = totp_at(secret_b32, t) {
            if constant_time_eq(&expected, clean) {
                return Some(step);
            }
        }
    }
    None
}

#[cfg(test)]
pub fn verify_totp(secret_b32: &str, code: &str) -> bool {
    verify_totp_step(secret_b32, code, 0).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("secret-token-123", "secret-token-123"));
        assert!(!constant_time_eq("secret-token-123", "secret-token-124"));
        assert!(!constant_time_eq("short", "longer"));
        assert!(!constant_time_eq("", ""));
    }

    #[test]
    fn test_totp_rfc6238_vector() {
        // RFC 6238 SHA1 test secret: "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        // At t=59, RFC 6238 8-digit is 94287082 -> 6-digit is 287082
        assert_eq!(totp_at(&secret, 59).as_deref(), Some("287082"));
        // Additional RFC 6238 vector: t=1111111109 -> 07081804 -> 6-digit 081804
        assert_eq!(totp_at(&secret, 1_111_111_109).as_deref(), Some("081804"));
    }

    #[test]
    fn test_totp_generate_and_verify() {
        let secret = generate_totp_secret();
        let now = Utc::now().timestamp().max(0) as u64;
        let code = totp_at(&secret, now).expect("should generate code");
        assert!(verify_totp(&secret, &code));
        assert!(!verify_totp(&secret, "000000") || code == "000000");
    }

    #[test]
    fn test_totp_replay_rejected() {
        let secret = generate_totp_secret();
        let now = Utc::now().timestamp().max(0) as u64;
        let code = totp_at(&secret, now).expect("should generate code");
        let step = verify_totp_step(&secret, &code, 0).expect("first verification succeeds");
        assert!(verify_totp_step(&secret, &code, step).is_none());
    }
}
