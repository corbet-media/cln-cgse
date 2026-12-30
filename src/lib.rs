//! Events between generations and other systems, by Standard Webhooks
//! (<https://github.com/standard-webhooks/standard-webhooks>).
//!
//! * [`sign`] makes the three headers of one delivery attempt;
//! * [`verify`] checks them on the receiving side;
//! * `deliver` (feature `net`) posts a `cal` envelope as CloudEvents
//!   structured JSON, signed, once.
//!
//! No key is created or stored here: every secret is given by the caller in
//! its `whsec_<base64>` form. There is no queue, no retry and no polling.
//! Only symmetric `v1` signatures are made and checked.

#![forbid(unsafe_code)]

#[cfg(feature = "net")]
mod net;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cal::Refusal;
use cal::convention::time::Instant;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::ops::RangeInclusive;
use std::time::Duration;

#[cfg(feature = "net")]
pub use net::{Attempt, CONTENT_TYPE, TIMEOUT, deliver};

/// The header that names the event; the same on every attempt.
pub const HEADER_ID: &str = "webhook-id";
/// The header with the time of the attempt, in whole Unix seconds.
pub const HEADER_TIMESTAMP: &str = "webhook-timestamp";
/// The header with the space-separated signatures.
pub const HEADER_SIGNATURE: &str = "webhook-signature";

/// The tolerance the reference libraries use: five minutes either way.
pub const DEFAULT_TOLERANCE: Duration = Duration::from_secs(5 * 60);

const SECRET_PREFIX: &str = "whsec_";
/// The specification's size of a symmetric secret, in bytes.
const KEY_BYTES: RangeInclusive<usize> = 24..=64;
const VERSION_PREFIX: &str = "v1,";

/// The three Standard Webhooks headers, as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Headers {
    /// `webhook-id`
    pub id: String,
    /// `webhook-timestamp`
    pub timestamp: String,
    /// `webhook-signature`
    pub signature: String,
}

impl Headers {
    /// Takes the three headers out of a request's headers. Names are matched
    /// without regard to case; other headers are ignored. A header that is
    /// missing or given twice is `invalid`.
    pub fn from_pairs<'a>(
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, Refusal> {
        let names = [HEADER_ID, HEADER_TIMESTAMP, HEADER_SIGNATURE];
        let mut found: [Option<&str>; 3] = [None; 3];
        for (name, value) in pairs {
            let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(name)) else {
                continue;
            };
            if found[i].replace(value).is_some() {
                return Err(Refusal::invalid(format!("header {} given twice", names[i])));
            }
        }
        let take = |i: usize| {
            found[i]
                .map(str::to_owned)
                .ok_or_else(|| Refusal::invalid(format!("header {} is missing", names[i])))
        };
        Ok(Headers {
            id: take(0)?,
            timestamp: take(1)?,
            signature: take(2)?,
        })
    }

    /// The headers as name and value, to put on a request.
    pub fn pairs(&self) -> [(&'static str, &str); 3] {
        [
            (HEADER_ID, &self.id),
            (HEADER_TIMESTAMP, &self.timestamp),
            (HEADER_SIGNATURE, &self.signature),
        ]
    }
}

/// Signs one delivery attempt made at `timestamp` (cut to whole seconds).
///
/// `id` is visible ASCII without a `.`, because the `.` separates the parts
/// of the signed content. All refusals are `invalid`.
pub fn sign(secret: &str, id: &str, timestamp: Instant, body: &[u8]) -> Result<Headers, Refusal> {
    let key = key(secret)?;
    check_id(id)?;
    let seconds = unix_seconds(timestamp);
    if seconds < 0 {
        return Err(Refusal::invalid("the timestamp is before 1970"));
    }
    let timestamp = seconds.to_string();
    let tag = mac(&key, id, &timestamp, body)?.finalize().into_bytes();
    Ok(Headers {
        id: id.to_owned(),
        signature: format!("{VERSION_PREFIX}{}", STANDARD.encode(tag)),
        timestamp,
    })
}

/// Checks a received delivery: some `v1` signature in the header must match
/// some of `secrets`, and the timestamp must lie within `tolerance` of `now`
/// (the bounds included). The comparison of signatures takes constant time.
///
/// `body` is the request body exactly as received, never a re-serialised one.
/// The caller still handles each `webhook-id` once.
///
/// Refusals: `invalid` for a missing secret, a secret in the wrong form or a
/// malformed header; `not_allowed` for a timestamp outside the tolerance or
/// when no signature matches.
pub fn verify<S: AsRef<str>>(
    secrets: &[S],
    headers: &Headers,
    body: &[u8],
    now: Instant,
    tolerance: Duration,
) -> Result<(), Refusal> {
    if secrets.is_empty() {
        return Err(Refusal::invalid("no secret to verify with"));
    }
    // Every secret is read first, so a broken one never goes unnoticed
    // because an earlier one matched.
    let keys = secrets
        .iter()
        .map(|s| key(s.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    check_id(&headers.id)?;
    let timestamp = &headers.timestamp;
    let not_seconds = || {
        Refusal::invalid(format!(
            "{HEADER_TIMESTAMP} is not a whole number of seconds"
        ))
    };
    if !timestamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err(not_seconds());
    }
    let seconds: i64 = timestamp.parse().map_err(|_| not_seconds())?;
    let now = unix_seconds(now);
    if now.abs_diff(seconds) > tolerance.as_secs() {
        let side = if seconds < now { "past" } else { "future" };
        return Err(Refusal::not_allowed(format!(
            "{HEADER_TIMESTAMP} is further in the {side} than the tolerance of {} s",
            tolerance.as_secs()
        )));
    }
    // Entries of other versions, and entries that do not decode, are skipped:
    // the header may carry signatures this receiver does not know.
    let given: Vec<Vec<u8>> = headers
        .signature
        .split(' ')
        .filter_map(|entry| entry.strip_prefix(VERSION_PREFIX))
        .filter_map(|text| STANDARD.decode(text).ok())
        .collect();
    for key in &keys {
        let expected = mac(key, &headers.id, timestamp, body)?;
        if given
            .iter()
            .any(|tag| expected.clone().verify_slice(tag).is_ok())
        {
            return Ok(());
        }
    }
    Err(Refusal::not_allowed("no signature matches"))
}

/// The key bytes of a `whsec_` secret. A refusal never repeats the secret.
fn key(secret: &str) -> Result<Vec<u8>, Refusal> {
    let text = secret
        .strip_prefix(SECRET_PREFIX)
        .ok_or_else(|| Refusal::invalid("a secret has the form whsec_<base64>"))?;
    let key = STANDARD
        .decode(text)
        .map_err(|_| Refusal::invalid("the secret is not base64 after whsec_"))?;
    if !KEY_BYTES.contains(&key.len()) {
        return Err(Refusal::invalid(format!(
            "a secret holds {} to {} bytes",
            KEY_BYTES.start(),
            KEY_BYTES.end()
        )));
    }
    Ok(key)
}

fn check_id(id: &str) -> Result<(), Refusal> {
    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_graphic() && b != b'.') {
        Ok(())
    } else {
        Err(Refusal::invalid(format!(
            "{HEADER_ID} is visible ASCII without a '.'"
        )))
    }
}

/// HMAC-SHA256 over `id.timestamp.body`, not yet finalised.
fn mac(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> Result<Hmac<Sha256>, Refusal> {
    // HMAC takes a key of any length, so this cannot fail in practice.
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| Refusal::invalid("the secret is not usable as a key"))?;
    for part in [id.as_bytes(), b".", timestamp.as_bytes(), b".", body] {
        mac.update(part);
    }
    Ok(mac)
}

fn unix_seconds(at: Instant) -> i64 {
    at.unix_ms().div_euclid(1000)
}
