//! `deliver` against a server on 127.0.0.1 that answers one request.

use crate::data::{Answers, Outcome, Request, RequestHeaders, assert_valid, example};
use cal::Code;
use cal::convention::envelope::Envelope;
use cal::convention::time::Instant;
use cgse::{DEFAULT_TOLERANCE, Headers, deliver, verify};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PATIENCE: Duration = Duration::from_secs(30);

struct Received {
    line: String,
    /// Names in lowercase.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Received {
    fn header(&self, name: &str) -> &str {
        let mut found = self.headers.iter().filter(|(n, _)| n == name);
        let (_, value) = found.next().unwrap_or_else(|| panic!("no {name} header"));
        assert!(found.next().is_none(), "{name} twice");
        value
    }
}

fn read_request(stream: &TcpStream) -> Received {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("request line");
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).expect("header");
        let Some((name, value)) = header.trim_end().split_once(':') else {
            break;
        };
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    let length = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map_or(0, |(_, v)| v.parse().expect("a length"));
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("body");
    Received {
        line: line.trim_end().to_owned(),
        headers,
        body,
    }
}

/// Serves one request with `status` and the `extra` header lines.
fn serve(status: u16, extra: &[String]) -> (String, Receiver<Received>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!(
        "http://{}/hook?token=hush",
        listener.local_addr().expect("address")
    );
    let extra: String = extra.iter().map(|h| format!("{h}\r\n")).collect();
    let answer = format!(
        "HTTP/1.1 {status} Answer\r\nContent-Length: 0\r\nConnection: close\r\n{extra}\r\n"
    );
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream.set_read_timeout(Some(PATIENCE)).expect("timeout");
        let received = read_request(&stream);
        stream.write_all(answer.as_bytes()).expect("answer");
        sender.send(received).expect("the test waits");
    });
    (url, receiver)
}

fn example_parts() -> (String, Envelope) {
    let request: Request = example("request");
    let envelope = serde_json::from_str(&request.body).expect("an envelope");
    (request.secret, envelope)
}

fn now() -> Instant {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    Instant::from_unix_ms(since.as_millis() as i64)
}

#[test]
fn a_delivery_carries_the_signed_envelope() {
    let (secret, envelope) = example_parts();
    let (url, received) = serve(200, &[]);
    let before = now();
    let attempt = deliver(&url, &envelope, &secret);
    let after = now();
    assert_eq!(attempt.outcome, Ok(()));
    assert_eq!(attempt.status, Some(200));
    assert_eq!(attempt.retry_after, None);

    let got = received.recv_timeout(PATIENCE).expect("a request");
    assert_eq!(got.line, "POST /hook?token=hush HTTP/1.1");
    assert_eq!(got.header("content-type"), "application/cloudevents+json");
    assert_eq!(got.header("webhook-id"), envelope.id.to_string());
    let sent: i64 = got.header("webhook-timestamp").parse().expect("seconds");
    assert!(sent >= before.unix_ms() / 1000 && sent <= after.unix_ms() / 1000);
    let body: Envelope = serde_json::from_slice(&got.body).expect("an envelope");
    assert_eq!(body, envelope);

    let headers = Headers::from_pairs(got.headers.iter().map(|(n, v)| (n.as_str(), v.as_str())))
        .expect("the three headers");
    verify(&[&secret], &headers, &got.body, after, DEFAULT_TOLERANCE).expect("verifies");

    // What really went out has the published shape.
    let wire = Request {
        contract: 1,
        secret,
        method: "POST".to_owned(),
        headers: RequestHeaders {
            content_type: got.header("content-type").to_owned(),
            id: headers.id,
            timestamp: headers.timestamp,
            signature: headers.signature,
        },
        body: String::from_utf8(got.body).expect("UTF-8"),
    };
    assert_valid("request", &serde_json::to_value(wire).expect("JSON"));
}

#[test]
fn every_answer_maps_as_the_table_says() {
    let (secret, envelope) = example_parts();
    let answers: Answers = example("answers");
    for required in [200, 400, 429, 503] {
        assert!(answers.answers.iter().any(|a| a.status == required));
    }
    for answer in answers.answers {
        let extra: Vec<String> = answer
            .retry_after
            .iter()
            .map(|v| format!("Retry-After: {v}"))
            .collect();
        let (url, received) = serve(answer.status, &extra);
        let attempt = deliver(&url, &envelope, &secret);
        received.recv_timeout(PATIENCE).expect("a request");
        let status = answer.status;
        assert_eq!(attempt.status, Some(status));
        assert_eq!(
            attempt.retry_after,
            answer.wait_seconds.map(Duration::from_secs),
            "{status}"
        );
        let outcome = match attempt.outcome {
            Ok(()) => Outcome::Delivered,
            Err(refusal) => {
                refusal.check().expect("a well formed refusal");
                assert!(refusal.reason.contains(&status.to_string()), "{refusal}");
                assert!(!refusal.reason.contains("hush"), "{refusal}");
                let code = serde_json::to_value(refusal.code).expect("a code");
                serde_json::from_value(code).expect("a known code")
            }
        };
        assert_eq!(outcome, answer.outcome, "{status}");
    }
}

#[test]
fn a_redirect_is_not_followed() {
    let (secret, envelope) = example_parts();
    let (target, followed) = serve(200, &[]);
    for status in [301, 302, 303, 307, 308] {
        let (url, received) = serve(status, &[format!("Location: {target}")]);
        let attempt = deliver(&url, &envelope, &secret);
        received.recv_timeout(PATIENCE).expect("a request");
        assert_eq!(attempt.status, Some(status));
        assert_eq!(attempt.outcome.map_err(|r| r.code), Err(Code::Invalid));
    }
    assert!(followed.try_recv().is_err(), "the redirect was followed");
}

#[test]
fn https_opens_a_tls_handshake() {
    let (secret, envelope) = example_parts();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("https://{}/hush", listener.local_addr().expect("address"));
    let (sender, first) = channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream.set_read_timeout(Some(PATIENCE)).expect("timeout");
        let mut hello = [0; 4096];
        let length = stream.read(&mut hello).expect("read");
        assert!(length > 0);
        // Not TLS, so the client gives up.
        stream.write_all(b"not TLS\r\n\r\n").expect("answer");
        sender.send(hello[0]).expect("the test waits");
    });
    let attempt = deliver(&url, &envelope, &secret);
    // 22 is the TLS record type of a handshake: nothing went out in clear.
    assert_eq!(first.recv_timeout(PATIENCE).expect("a connection"), 22);
    assert_eq!(attempt.status, None);
    let refusal = attempt.outcome.expect_err("refused");
    assert_eq!(refusal.code, Code::Unavailable);
    assert!(!refusal.reason.contains("hush"), "{refusal}");
}

#[test]
fn plain_http_beyond_loopback_is_refused_and_nothing_is_sent() {
    let (secret, envelope) = example_parts();
    // `0.0.0.0` reaches a listener on this machine but is not a loopback
    // address: had the request gone out, it would arrive here.
    let listener = TcpListener::bind("0.0.0.0:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port();
    for url in [
        format!("http://0.0.0.0:{port}/hush"),
        format!("http://127.0.0.1@0.0.0.0:{port}/hush"),
        "http://receiver.invalid/hush".to_owned(),
        "http://192.0.2.1/hush".to_owned(),
    ] {
        let attempt = deliver(&url, &envelope, &secret);
        assert_eq!(attempt.status, None, "{url}");
        let refusal = attempt.outcome.expect_err("refused");
        assert_eq!(refusal.code, Code::Invalid, "{url}: {refusal}");
        assert!(refusal.reason.contains("https"), "{refusal}");
        assert!(!refusal.reason.contains("hush"), "{refusal}");
    }
    assert!(listener.accept().is_err(), "something was sent");
}

#[test]
fn plain_http_to_localhost_is_delivered() {
    let (secret, envelope) = example_parts();
    let (url, received) = serve(200, &[]);
    let url = url.replacen("127.0.0.1", "localhost", 1);
    let attempt = deliver(&url, &envelope, &secret);
    assert_eq!(attempt.outcome, Ok(()));
    received.recv_timeout(PATIENCE).expect("a request");
}

#[test]
fn nobody_listening_is_unavailable() {
    let (secret, envelope) = example_parts();
    // A port that was free a moment ago.
    let address = TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("address");
    let attempt = deliver(&format!("http://{address}/hush"), &envelope, &secret);
    assert_eq!(attempt.status, None);
    let refusal = attempt.outcome.expect_err("refused");
    assert_eq!(refusal.code, Code::Unavailable);
    assert!(!refusal.reason.contains("hush"), "{refusal}");
}

#[test]
fn what_cannot_be_sent_is_invalid_and_not_sent() {
    let (secret, envelope) = example_parts();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let url = format!("http://{}/hush", listener.local_addr().expect("address"));

    let mut wrong_family = envelope.clone();
    wrong_family.kind = "cal.booking.confirmed".to_owned();
    let not_urls = [
        "",
        "/hush",
        "127.0.0.1:1/hush",
        "ftp://127.0.0.1/hush",
        "http://",
        "not a url hush",
    ];
    let mut attempts = vec![
        deliver(&url, &wrong_family, &secret),
        deliver(&url, &envelope, "whsec_hush"),
    ];
    attempts.extend(not_urls.iter().map(|u| deliver(u, &envelope, &secret)));
    for attempt in attempts {
        assert_eq!(attempt.status, None);
        let refusal = attempt.outcome.expect_err("refused");
        assert_eq!(refusal.code, Code::Invalid, "{refusal}");
        assert!(!refusal.reason.contains("hush"), "{refusal}");
    }
    assert!(listener.accept().is_err(), "something was sent");
}
