//! The shapes of the files under `conventions/examples/`, their committed
//! schemas under `schema/`, and the check that both are current.
//!
//! A stale schema fails the test; `CGSE_WRITE_SCHEMA=1 cargo test` rewrites.

use cal::convention::envelope::Envelope;
use schemars::{JsonSchema, schema_for};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

/// Known signatures, taken from the Standard Webhooks reference libraries.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Vectors {
    #[schemars(extend("const" = 1))]
    pub contract: u16,
    pub source: Source,
    #[schemars(length(min = 1))]
    pub vectors: Vec<Vector>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: String,
    pub commit: String,
    pub license: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    pub name: String,
    /// The test in the source repository the vector comes from.
    pub from: String,
    /// A public test secret, `whsec_<base64>`.
    pub secret: String,
    pub id: String,
    /// Unix seconds.
    pub timestamp: i64,
    pub encoding: Encoding,
    /// The body, as text or as base64 (see `encoding`).
    pub body: String,
    pub signature: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    Utf8,
    Base64,
}

/// One delivery as it goes on the wire.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[schemars(extend("const" = 1))]
    pub contract: u16,
    /// The public test secret the example is signed with.
    pub secret: String,
    #[schemars(extend("const" = "POST"))]
    pub method: String,
    pub headers: RequestHeaders,
    /// The body exactly as signed: a CloudEvents event in structured JSON.
    pub body: String,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestHeaders {
    #[serde(rename = "content-type")]
    #[schemars(extend("const" = "application/cloudevents+json"))]
    pub content_type: String,
    #[serde(rename = "webhook-id")]
    #[schemars(regex(pattern = r"^[!--/-~]+$"))]
    pub id: String,
    #[serde(rename = "webhook-timestamp")]
    #[schemars(regex(pattern = r"^[0-9]+$"))]
    pub timestamp: String,
    #[serde(rename = "webhook-signature")]
    #[schemars(regex(pattern = r"^v1,[A-Za-z0-9+/]{43}=$"))]
    pub signature: String,
}

/// What `deliver` makes of each answer.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    #[schemars(extend("const" = 1))]
    pub contract: u16,
    #[schemars(length(min = 1))]
    pub answers: Vec<Answer>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Answer {
    #[schemars(range(min = 100, max = 599))]
    pub status: u16,
    /// The receiver's `Retry-After` header, when it sends one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after: Option<String>,
    /// `delivered`, or the refusal code.
    pub outcome: Outcome,
    /// The wait read from `Retry-After`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_seconds: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Delivered,
    NotAllowed,
    Invalid,
    NotFound,
    Conflict,
    Unavailable,
}

fn path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(path(relative)).unwrap_or_else(|e| panic!("{relative}: {e}"))
}

/// The committed schema of `name`.
pub fn schema(name: &str) -> Value {
    serde_json::from_str(&read(&format!("schema/{name}.schema.json"))).expect("schema is JSON")
}

pub fn assert_valid(name: &str, instance: &Value) {
    let validator = jsonschema::draft202012::new(&schema(name)).expect("schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|e| format!("{e} at {}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{name}: {errors:#?}");
}

/// Reads an example file, validated against its committed schema.
pub fn example<T: DeserializeOwned>(name: &str) -> T {
    let text = read(&format!("conventions/examples/{name}.json"));
    let value: Value = serde_json::from_str(&text).expect("example is JSON");
    assert_valid(name, &value);
    serde_json::from_value(value).expect("example has its shape")
}

#[test]
fn committed_schemas_are_current() {
    for (name, generated) in [
        ("vectors", schema_for!(Vectors)),
        ("request", schema_for!(Request)),
        ("answers", schema_for!(Answers)),
    ] {
        let file = format!("schema/{name}.schema.json");
        let mut text = serde_json::to_string_pretty(&generated).expect("schema prints");
        text.push('\n');
        if std::env::var_os("CGSE_WRITE_SCHEMA").is_some() {
            std::fs::write(path(&file), &text).expect("schema written");
        }
        assert_eq!(
            read(&file),
            text,
            "{file} is stale: run CGSE_WRITE_SCHEMA=1 cargo test"
        );
        assert_eq!(
            schema(name)["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }
}

#[test]
fn every_example_validates_and_every_file_has_a_schema() {
    let mut names: Vec<String> = std::fs::read_dir(path("conventions/examples"))
        .expect("examples")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    names.sort();
    assert_eq!(names, ["answers.json", "request.json", "vectors.json"]);
    example::<Vectors>("vectors");
    example::<Request>("request");
    example::<Answers>("answers");
}

#[test]
fn the_example_request_is_a_signed_envelope() {
    let request: Request = example("request");
    let envelope: Envelope = serde_json::from_str(&request.body).expect("an envelope");
    envelope.check().expect("a valid envelope");
    // The body is what `cal` writes, byte for byte.
    assert_eq!(
        serde_json::to_string(&envelope).expect("JSON"),
        request.body
    );
    assert_eq!(request.headers.id, envelope.id.to_string());
    let seconds: i64 = request.headers.timestamp.parse().expect("seconds");
    let signed = cgse::sign(
        &request.secret,
        &request.headers.id,
        cal::convention::time::Instant::from_unix_ms(seconds * 1000),
        request.body.as_bytes(),
    )
    .expect("signs");
    assert_eq!(signed.signature, request.headers.signature);
}
