//! Time-based one-time codes (RFC 6238: HMAC-SHA1, 30-second steps, six
//! digits), as every authenticator app makes them, and recovery codes.

use hmac::{Hmac, KeyInit, Mac};
use rand::TryRng;
use sha1::Sha1;

pub const STEP_SECS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Steps either side of now a code is accepted for, for clock drift.
pub const SKEW: i64 = 1;
pub const SECRET_LEN: usize = 20;
pub const RECOVERY_CODES: usize = 10;
pub const ISSUER: &str = "FleetOps";

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::SysRng
        .try_fill_bytes(&mut b)
        .expect("the OS random source");
    b
}

pub fn new_secret() -> Vec<u8> {
    random::<SECRET_LEN>().to_vec()
}

/// The secret as people type it into an app: base32, no padding.
pub fn encode(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

pub fn step_at(unix: i64) -> i64 {
    unix.div_euclid(STEP_SECS)
}

pub fn code_at(secret: &[u8], step: i64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let n = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    n % 10u32.pow(DIGITS)
}

/// Whether `code` looks like an authenticator code rather than a recovery code.
pub fn is_code(code: &str) -> bool {
    let c: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    c.len() == DIGITS as usize && c.chars().all(|c| c.is_ascii_digit())
}

/// The step `code` is right for, within [`SKEW`] of `now`; newest first so
/// replay protection keeps the latest.
pub fn verify(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    if !is_code(code) {
        return None;
    }
    let want: u32 = code
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .parse()
        .ok()?;
    let now = step_at(now);
    let mut hit = None;
    // Every candidate is computed, so timing doesn't say which matched.
    for step in (now - SKEW..=now + SKEW).rev() {
        if subtle::ConstantTimeEq::ct_eq(&code_at(secret, step), &want).into() && hit.is_none() {
            hit = Some(step);
        }
    }
    hit
}

fn label(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The `otpauth://` link an authenticator app scans.
pub fn otpauth_uri(account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        label(ISSUER),
        label(account),
        encode(secret),
        label(ISSUER),
    )
}

/// `uri` as a QR code, an SVG document.
pub fn qr_svg(uri: &str) -> String {
    use qrcode::{render::svg, EcLevel, QrCode};
    let code = QrCode::with_error_correction_level(uri, EcLevel::M)
        .expect("an otpauth link fits a QR code");
    code.render::<svg::Color>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build()
}

/// Ten codes like `k7m2q-x9p4t`, from an alphabet without look-alikes.
pub fn new_recovery_codes() -> Vec<String> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    (0..RECOVERY_CODES)
        .map(|_| {
            let b = random::<10>();
            let c: String = b
                .iter()
                .map(|x| ALPHABET[*x as usize % ALPHABET.len()] as char)
                .collect();
            format!("{}-{}", &c[..5], &c[5..])
        })
        .collect()
}

/// What a recovery code is stored as: lowercased, without dashes or
/// spaces, hashed.
pub fn hash_recovery_code(code: &str) -> String {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    super::token::hash_token(&norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_the_rfc_6238_sha1_vectors() {
        // RFC 6238 Appendix B, last six of the eight digits.
        for (t, want) in [
            (59, 287_082),
            (1_111_111_109, 81_804),
            (1_111_111_111, 50_471),
            (1_234_567_890, 5_924),
            (2_000_000_000, 279_037),
        ] {
            assert_eq!(code_at(RFC, step_at(t)), want, "t={t}");
        }
    }

    #[test]
    fn accepts_one_step_of_drift_and_no_more() {
        let now = 1_111_111_109;
        let at = |t: i64| format!("{:06}", code_at(RFC, step_at(t)));
        assert_eq!(verify(RFC, &at(now), now), Some(step_at(now)));
        assert_eq!(verify(RFC, &at(now - 30), now), Some(step_at(now) - 1));
        assert_eq!(verify(RFC, &at(now + 30), now), Some(step_at(now) + 1));
        assert_eq!(verify(RFC, &at(now - 90), now), None);
        assert_eq!(verify(RFC, "081 804", now), Some(step_at(now)));
        assert_eq!(verify(RFC, "12345", now), None);
        assert_eq!(verify(RFC, "abcdef", now), None);
    }

    #[test]
    fn otpauth_uri_escapes_the_account() {
        let u = otpauth_uri("ana.b", RFC);
        assert_eq!(
            u,
            "otpauth://totp/FleetOps:ana.b?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=FleetOps&algorithm=SHA1&digits=6&period=30"
        );
        assert!(otpauth_uri("a b", RFC).contains("FleetOps:a%20b?"));
        assert!(qr_svg(&u).starts_with("<?xml"));
    }

    #[test]
    fn recovery_codes_are_distinct_and_forgiving_to_type() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let set: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(set.len(), RECOVERY_CODES);
        assert!(codes.iter().all(|c| c.len() == 11 && &c[5..6] == "-"));
        assert_eq!(
            hash_recovery_code("ABCDE-fghij"),
            hash_recovery_code(" abcdefghij ")
        );
    }
}
