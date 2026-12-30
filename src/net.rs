//! One delivery attempt over HTTP(S).

use crate::{Headers, sign};
use cal::Refusal;
use cal::convention::envelope::Envelope;
use cal::convention::time::Instant;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ureq::http::Uri;

/// The media type of a CloudEvents event in structured JSON.
pub const CONTENT_TYPE: &str = "application/cloudevents+json";

/// The time one attempt may take in all (the specification recommends 15 to
/// 30 seconds).
pub const TIMEOUT: Duration = Duration::from_secs(20);

/// What one attempt came to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "the outcome says whether the event arrived"]
pub struct Attempt {
    /// The HTTP status, when the receiver answered.
    pub status: Option<u16>,
    /// The receiver's `Retry-After`, as a wait from now, on an `unavailable`
    /// answer that carries one.
    pub retry_after: Option<Duration>,
    /// Delivered, or why not. Only `unavailable` is worth another attempt.
    pub outcome: Result<(), Refusal>,
}

impl Attempt {
    fn unsent(refusal: Refusal) -> Self {
        Attempt {
            status: None,
            retry_after: None,
            outcome: Err(refusal),
        }
    }
}

/// Posts `envelope` to `url` as CloudEvents structured JSON, signed with
/// `secret` (`whsec_<base64>`). `webhook-id` is the envelope's id, so a
/// receiver can handle a repeated attempt once; `webhook-timestamp` is the
/// time of this attempt.
///
/// The URL is `https`. Plain `http` is accepted only for this same machine
/// (an address in `127.0.0.0/8`, `::1`, or `localhost` when it resolves to
/// loopback addresses only), so no event travels in clear over a network;
/// any other `http` URL is `invalid` and nothing is sent.
///
/// Exactly one request: no retry, no queue, no redirect. A refusal never
/// repeats the URL or the secret.
pub fn deliver(url: &str, envelope: &Envelope, secret: &str) -> Attempt {
    let (loopback, body, headers) = match prepare(url, envelope, secret) {
        Ok(prepared) => prepared,
        Err(refusal) => return Attempt::unsent(refusal),
    };
    let mut config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(TIMEOUT));
    // The environment's proxy is never used to reach this same machine.
    if loopback {
        config = config.proxy(None);
    }
    let agent: ureq::Agent = config.build().into();
    let mut request = agent.post(url).header("content-type", CONTENT_TYPE);
    for (name, value) in headers.pairs() {
        request = request.header(name, value);
    }
    match request.send(&body[..]) {
        Ok(response) => {
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok());
            answered(status, retry_after, SystemTime::now())
        }
        Err(error) => Attempt::unsent(failed(error)),
    }
}

fn prepare(
    url: &str,
    envelope: &Envelope,
    secret: &str,
) -> Result<(bool, Vec<u8>, Headers), Refusal> {
    let loopback = check_url(url)?;
    envelope.check()?;
    let body = serde_json::to_vec(envelope)
        .map_err(|_| Refusal::invalid("the envelope cannot be written as JSON"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .ok_or_else(|| Refusal::unavailable("the clock is not usable"))?;
    let headers = sign(
        secret,
        &envelope.id.to_string(),
        Instant::from_unix_ms(now),
        &body,
    )?;
    Ok((loopback, body, headers))
}

/// Says whether the URL may be posted to at all, and if so whether it names
/// this same machine.
fn check_url(url: &str) -> Result<bool, Refusal> {
    let bad_url = || Refusal::invalid("the URL is not an absolute http or https URL");
    let uri: Uri = url.parse().map_err(|_| bad_url())?;
    let plain = match uri.scheme_str() {
        Some("http") => true,
        Some("https") => false,
        _ => return Err(bad_url()),
    };
    // The host the request goes to: user information before an `@` is not it.
    let host = uri.host().filter(|h| !h.is_empty()).ok_or_else(bad_url)?;
    let localhost = host.eq_ignore_ascii_case("localhost");
    let loopback = localhost || is_loopback_literal(host);
    if plain {
        let refused =
            || Refusal::invalid("plain http is only for this same machine (loopback); use https");
        if !loopback {
            return Err(refused());
        }
        // A name is only as local as what it resolves to.
        if localhost {
            let port = uri.port_u16().unwrap_or(80);
            let addresses = (host, port)
                .to_socket_addrs()
                .map_err(|_| Refusal::unavailable("the receiver's host was not found"))?;
            if !only_loopback(addresses.map(|a| a.ip())) {
                return Err(refused());
            }
        }
    }
    Ok(loopback)
}

/// An IP address written out, in `127.0.0.0/8` or `::1`.
fn is_loopback_literal(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Some address, and none that leaves this machine.
fn only_loopback(addresses: impl IntoIterator<Item = IpAddr>) -> bool {
    let mut addresses = addresses.into_iter().peekable();
    addresses.peek().is_some() && addresses.all(|ip| ip.is_loopback())
}

/// Maps the receiver's status to `cal`'s codes.
fn answered(status: u16, retry_after: Option<&str>, now: SystemTime) -> Attempt {
    let said = format!("the receiver answered {status}");
    let mut wait = None;
    let outcome = match status {
        200..=299 => Ok(()),
        300..=399 => Err(Refusal::invalid(format!(
            "{said}; redirects are not followed, the URL needs updating"
        ))),
        401 | 403 => Err(Refusal::not_allowed(said)),
        404 => Err(Refusal::not_found(said)),
        410 => Err(Refusal::not_found(format!(
            "{said}: it wants no more events, stop sending to it"
        ))),
        409 => Err(Refusal::conflict(said)),
        408 | 425 | 429 | 500.. | ..200 => {
            wait = retry_after.and_then(|v| wait_from(v, now));
            Err(Refusal::unavailable(match wait {
                Some(wait) => format!("{said}; retry after {} s", wait.as_secs()),
                None => said,
            }))
        }
        400..=499 => Err(Refusal::invalid(said)),
    };
    Attempt {
        status: Some(status),
        retry_after: wait,
        outcome,
    }
}

/// Reads `Retry-After`: seconds, or an HTTP date (a past one means now).
/// Anything else is ignored.
fn wait_from(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

/// Why no answer came. Built from the kind of error only: the library's own
/// text can quote the URL, and a webhook URL often carries a credential.
fn failed(error: ureq::Error) -> Refusal {
    match error {
        ureq::Error::BadUri(_) => Refusal::invalid("the URL cannot be requested"),
        ureq::Error::Timeout(_) => Refusal::unavailable("the receiver did not answer in time"),
        ureq::Error::HostNotFound => Refusal::unavailable("the receiver's host was not found"),
        ureq::Error::Io(io) => {
            Refusal::unavailable(format!("the receiver was not reached: {}", io.kind()))
        }
        _ => Refusal::unavailable("the request did not complete"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_for_loopback_only() {
        for url in [
            "http://127.0.0.1/hook",
            "http://127.255.255.254:8080/hook",
            "http://[::1]:8080/hook",
            "http://localhost:8080/hook",
            "http://LocalHost/hook",
            "HTTP://127.0.0.1/hook",
            "http://user:word@127.0.0.1/hook",
        ] {
            assert_eq!(check_url(url), Ok(true), "{url}");
        }
        for url in [
            "http://receiver.invalid/hook",
            "http://192.0.2.1/hook",
            "http://10.0.0.1/hook",
            "http://128.0.0.1/hook",
            "http://0.0.0.0/hook",
            "http://[::]/hook",
            "http://[2001:db8::1]/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://localhost.invalid/hook",
            "http://127.0.0.1.invalid/hook",
            "http://127.0.0.1@receiver.invalid/hook",
            "http://localhost:80@192.0.2.1/hook",
            "HTTP://receiver.invalid/hook",
        ] {
            let refusal = check_url(url).expect_err(url);
            assert_eq!(refusal.code, cal::Code::Invalid, "{url}");
            assert!(refusal.reason.contains("https"), "{url}: {refusal}");
            assert!(!refusal.reason.contains("hook"), "{url}: {refusal}");
        }
        // https may go anywhere; nothing is resolved or sent to decide it.
        for url in ["https://receiver.invalid/hook", "https://192.0.2.1/hook"] {
            assert_eq!(check_url(url), Ok(false), "{url}");
        }
        assert_eq!(check_url("https://127.0.0.1/hook"), Ok(true));
    }

    #[test]
    fn a_name_is_loopback_only_if_every_address_is() {
        let ip = |text: &str| text.parse::<IpAddr>().expect("an address");
        assert!(only_loopback([ip("127.0.0.1"), ip("::1")]));
        assert!(!only_loopback([ip("127.0.0.1"), ip("192.0.2.1")]));
        assert!(!only_loopback([ip("2001:db8::1")]));
        assert!(!only_loopback([]));
    }

    #[test]
    fn retry_after_reads_seconds_and_http_dates() {
        // 2015-10-21T07:28:00Z
        let now = UNIX_EPOCH + Duration::from_secs(1_445_412_480);
        assert_eq!(wait_from("30", now), Some(Duration::from_secs(30)));
        assert_eq!(wait_from(" 0 ", now), Some(Duration::ZERO));
        assert_eq!(
            wait_from("Wed, 21 Oct 2015 07:29:00 GMT", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            wait_from("Wed, 21 Oct 2015 07:27:00 GMT", now),
            Some(Duration::ZERO)
        );
        for nonsense in ["", "-1", "1.5", "soon", "99999999999999999999999"] {
            assert_eq!(wait_from(nonsense, now), None, "{nonsense}");
        }
    }
}
