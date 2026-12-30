//! Signing and verification: vectors, tampering, time, rotation, refusals.

use crate::data::{Encoding, Vector, Vectors, example};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cal::Code;
use cal::convention::time::Instant;
use cgse::{DEFAULT_TOLERANCE, Headers, sign, verify};
use std::time::Duration;

fn vectors() -> Vec<Vector> {
    example::<Vectors>("vectors").vectors
}

fn body(v: &Vector) -> Vec<u8> {
    match v.encoding {
        Encoding::Utf8 => v.body.clone().into_bytes(),
        Encoding::Base64 => STANDARD.decode(&v.body).expect("base64 body"),
    }
}

fn at(seconds: i64) -> Instant {
    Instant::from_unix_ms(seconds * 1000)
}

fn headers(v: &Vector) -> Headers {
    Headers {
        id: v.id.clone(),
        timestamp: v.timestamp.to_string(),
        signature: v.signature.clone(),
    }
}

/// The first vector, which the tests below vary.
fn one() -> (Vector, Vec<u8>, Headers) {
    let v = vectors().remove(0);
    let (body, headers) = (body(&v), headers(&v));
    (v, body, headers)
}

fn check(secrets: &[&str], headers: &Headers, body: &[u8], now: i64) -> Result<(), Code> {
    verify(secrets, headers, body, at(now), DEFAULT_TOLERANCE).map_err(|r| {
        r.check().expect("a well formed refusal");
        r.code
    })
}

#[test]
fn sign_matches_every_vector() {
    let all = vectors();
    assert_eq!(all.len(), 4);
    for v in all {
        // The milliseconds are cut off, as `webhook-timestamp` has none.
        for ms in [0, 999] {
            let timestamp = Instant::from_unix_ms(v.timestamp * 1000 + ms);
            let signed = sign(&v.secret, &v.id, timestamp, &body(&v)).expect("signs");
            assert_eq!(signed, headers(&v), "{}", v.name);
        }
    }
}

#[test]
fn verify_accepts_every_vector() {
    for v in vectors() {
        let got = check(&[&v.secret], &headers(&v), &body(&v), v.timestamp);
        assert_eq!(got, Ok(()), "{}", v.name);
    }
}

#[test]
fn a_changed_body_id_timestamp_signature_or_secret_is_refused() {
    let (v, body, good) = one();
    let now = v.timestamp;
    let secret = v.secret.as_str();
    assert_eq!(check(&[secret], &good, &body, now), Ok(()));
    let refused = Err(Code::NotAllowed);

    let mut changed = body.clone();
    changed[0] ^= 1;
    assert_eq!(check(&[secret], &good, &changed, now), refused);
    let longer = [body.as_slice(), b" "].concat();
    assert_eq!(check(&[secret], &good, &longer, now), refused);
    assert_eq!(check(&[secret], &good, b"", now), refused);

    let other_id = Headers {
        id: format!("{}x", good.id),
        ..good.clone()
    };
    assert_eq!(check(&[secret], &other_id, &body, now), refused);

    // Still within the tolerance, so only the signature can refuse it.
    let other_time = Headers {
        timestamp: (v.timestamp + 1).to_string(),
        ..good.clone()
    };
    assert_eq!(check(&[secret], &other_time, &body, now), refused);

    let other_signature = Headers {
        signature: good.signature.replace("g0h", "g1h"),
        ..good.clone()
    };
    assert_ne!(other_signature, good);
    assert_eq!(check(&[secret], &other_signature, &body, now), refused);

    let other_secret = vectors()[1].secret.clone();
    assert_eq!(check(&[&other_secret], &good, &body, now), refused);
}

#[test]
fn a_timestamp_outside_the_tolerance_is_refused() {
    let (v, body, good) = one();
    let secrets = [v.secret.as_str()];
    let limit = DEFAULT_TOLERANCE.as_secs() as i64;
    assert_eq!(limit, 300);
    for now in [v.timestamp - limit, v.timestamp, v.timestamp + limit] {
        assert_eq!(check(&secrets, &good, &body, now), Ok(()), "{now}");
    }
    for now in [v.timestamp - limit - 1, v.timestamp + limit + 1, 0] {
        assert_eq!(
            check(&secrets, &good, &body, now),
            Err(Code::NotAllowed),
            "{now}"
        );
    }
    // The tolerance is the caller's.
    let late = at(v.timestamp + 11);
    let strict = Duration::from_secs(10);
    let refusal = verify(&secrets, &good, &body, late, strict).expect_err("too old");
    assert!(refusal.reason.contains("past"), "{}", refusal.reason);
    assert!(verify(&secrets, &good, &body, late, Duration::from_secs(11)).is_ok());
    let early = at(v.timestamp - 11);
    let refusal = verify(&secrets, &good, &body, early, strict).expect_err("too new");
    assert!(refusal.reason.contains("future"), "{}", refusal.reason);
    // No arithmetic overflows on absurd values.
    let far = Headers {
        timestamp: i64::MAX.to_string(),
        ..good
    };
    assert_eq!(
        check(&secrets, &far, &body, -1_000_000),
        Err(Code::NotAllowed)
    );
}

#[test]
fn two_signatures_pass_with_either_secret() {
    let all = vectors();
    let (old, new) = (all[0].secret.as_str(), all[1].secret.as_str());
    let third = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (v, body, _) = one();
    let now = v.timestamp;
    // A sender that rotates signs with both and joins the two.
    let first = sign(old, &v.id, at(now), &body).expect("signs");
    let second = sign(new, &v.id, at(now), &body).expect("signs");
    let both = Headers {
        signature: format!("{} {}", first.signature, second.signature),
        ..first.clone()
    };
    for secret in [old, new] {
        assert_eq!(check(&[secret], &both, &body, now), Ok(()), "{secret}");
    }
    assert_eq!(check(&[third], &both, &body, now), Err(Code::NotAllowed));
    // A receiver that rotates holds both and accepts either sender.
    for headers in [&first, &second] {
        assert_eq!(check(&[old, new], headers, &body, now), Ok(()));
        assert_eq!(check(&[new, old], headers, &body, now), Ok(()));
    }
}

#[test]
fn unknown_and_broken_entries_are_skipped() {
    let (v, body, good) = one();
    let secrets = [v.secret.as_str()];
    let real = good.signature.as_str();
    let with = |signature: String| Headers {
        signature,
        ..good.clone()
    };
    for header in [
        format!("v1 {real}"),
        format!(",,, v1,not,base64  {real}"),
        format!("v1,not-base64! v2,abc v1a,abc v2a,AAAA {real} v1,"),
    ] {
        let got = check(&secrets, &with(header.clone()), &body, v.timestamp);
        assert_eq!(got, Ok(()), "{header}");
    }
    let bare = real.strip_prefix("v1,").expect("v1");
    for header in [
        String::new(),
        "v1,".to_owned(),
        bare.to_owned(),
        format!("v2,{bare}"),
        format!("{real},extra"),
        real[..20].to_owned(),
        // A valid base64 text that is only the start of the signature.
        format!(
            "v1,{}",
            STANDARD.encode(&STANDARD.decode(bare).expect("tag")[..16])
        ),
    ] {
        let got = check(&secrets, &with(header.clone()), &body, v.timestamp);
        assert_eq!(got, Err(Code::NotAllowed), "{header}");
    }
}

#[test]
fn malformed_headers_ids_and_secrets_are_invalid() {
    let (v, body, good) = one();
    let secrets = [v.secret.as_str()];
    let now = v.timestamp;
    for timestamp in [
        "",
        "hello",
        "+1614265330",
        "-1",
        " 1614265330",
        "1614265330.0",
        "99999999999999999999",
    ] {
        let headers = Headers {
            timestamp: timestamp.to_owned(),
            ..good.clone()
        };
        assert_eq!(
            check(&secrets, &headers, &body, now),
            Err(Code::Invalid),
            "{timestamp:?}"
        );
    }
    for id in ["", "a.b", "a b", "a\nb", "ü"] {
        let headers = Headers {
            id: id.to_owned(),
            ..good.clone()
        };
        assert_eq!(
            check(&secrets, &headers, &body, now),
            Err(Code::Invalid),
            "{id:?}"
        );
        let signed = sign(&v.secret, id, at(now), &body).map_err(|r| r.code);
        assert_eq!(signed.expect_err("refused"), Code::Invalid, "{id:?}");
    }
    let bare = v.secret.strip_prefix("whsec_").expect("prefixed");
    let too_short = format!("whsec_{}", STANDARD.encode([7u8; 23]));
    let too_long = format!("whsec_{}", STANDARD.encode([7u8; 65]));
    for secret in [
        "",
        bare,
        "whsec_",
        "whsec_not base64!",
        &too_short,
        &too_long,
    ] {
        let refusal = sign(secret, &v.id, at(now), &body).expect_err("refused");
        assert_eq!(refusal.code, Code::Invalid, "{secret:?}");
        assert!(secret.len() < 7 || !refusal.reason.contains(&secret[6..]));
        // A broken secret is reported even beside one that would match.
        assert_eq!(
            check(&[&v.secret, secret], &good, &body, now),
            Err(Code::Invalid),
            "{secret:?}"
        );
    }
    for bytes in [24, 64] {
        let secret = format!("whsec_{}", STANDARD.encode(vec![7u8; bytes]));
        assert!(sign(&secret, &v.id, at(now), &body).is_ok(), "{bytes}");
    }
    assert_eq!(check(&[], &good, &body, now), Err(Code::Invalid));
    let before_1970 = sign(&v.secret, &v.id, at(-1), &body).expect_err("refused");
    assert_eq!(before_1970.code, Code::Invalid);
}

#[test]
fn headers_are_taken_from_a_request_by_name() {
    let (_, _, good) = one();
    let pairs = [
        ("Content-Type", "application/json"),
        ("Webhook-Id", good.id.as_str()),
        ("WEBHOOK-TIMESTAMP", good.timestamp.as_str()),
        ("webhook-signature", good.signature.as_str()),
    ];
    assert_eq!(Headers::from_pairs(pairs).expect("all there"), good);
    assert_eq!(Headers::from_pairs(good.pairs()).expect("round trip"), good);
    for missing in 1..4 {
        let rest = pairs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != missing)
            .map(|(_, p)| *p);
        let refusal = Headers::from_pairs(rest).expect_err("missing");
        assert_eq!(refusal.code, Code::Invalid);
    }
    let twice = pairs.into_iter().chain([("webhook-id", "msg_other")]);
    assert_eq!(
        Headers::from_pairs(twice).expect_err("twice").code,
        Code::Invalid
    );
}
