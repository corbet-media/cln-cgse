# Conventions of cgse

## The signed delivery

| Item | Value |
|---|---|
| Method | `POST` |
| URL | `https`; plain `http` only to a loopback host: an address in `127.0.0.0/8`, `::1`, or `localhost` when every address it resolves to is loopback |
| `content-type` | `application/cloudevents+json` |
| Body | the `cal` envelope as CloudEvents 1.0 structured JSON |
| `webhook-id` | the envelope's `id`; the same on every attempt |
| `webhook-timestamp` | time of this attempt, whole Unix seconds |
| `webhook-signature` | `v1,<base64 of HMAC-SHA256 over "id.timestamp.body">`; several are separated by a space |
| Secret | `whsec_<base64>`, 24 to 64 bytes, given by the caller |
| Time limit | 20 s for one attempt |
| Redirects | not followed |
| Proxy | the environment's (`HTTPS_PROXY` and the like), never for a loopback host |

## Refusals of `verify` and `sign`

| Code | When |
|---|---|
| `invalid` | no secret; a secret in the wrong form or size; a header missing or given twice; a `webhook-id` that is empty, not visible ASCII or holds a `.`; a `webhook-timestamp` that is not digits; signing a time before 1970 |
| `not_allowed` | the timestamp is outside the tolerance (bounds included in it); no `v1` signature matches any secret |

A refusal never repeats a secret.

## What `deliver` answers

`deliver` gives an `Attempt`: `status` (when the receiver answered), `retry_after` and `outcome`.

| Answer | Outcome |
|---|---|
| 2xx | delivered |
| 3xx | `invalid` (the URL needs updating) |
| 401, 403 | `not_allowed` |
| 404 | `not_found` |
| 410 | `not_found` (the receiver wants no more events: stop sending) |
| 409 | `conflict` |
| 408, 425, 429, 5xx | `unavailable`, with `retry_after` from `Retry-After` (seconds or an HTTP date) |
| other 4xx | `invalid` |
| no answer (not reached, time limit, TLS) | `unavailable` |
| bad URL, plain `http` beyond loopback, bad envelope, bad secret | `invalid`, nothing is sent |

A refusal never repeats the URL: a webhook URL often carries a credential.

## Data files

| File | Schema | Holds |
|---|---|---|
| `conventions/examples/vectors.json` | `schema/vectors.schema.json` | known signatures from the Standard Webhooks reference libraries, with source URL and commit |
| `conventions/examples/request.json` | `schema/request.schema.json` | one delivery as it goes on the wire |
| `conventions/examples/answers.json` | `schema/answers.schema.json` | answers and what `deliver` makes of them; the tests run each |

The schemas are generated from the types in `tests/it/data.rs`; a stale one fails the tests. `CGSE_WRITE_SCHEMA=1 cargo test` rewrites them.

The test secrets in `vectors.json` and `request.json` are public, published by the reference libraries (MIT, Copyright (c) 2023 Svix).

## Where this differs from `cal`

| Point | Here | Why |
|---|---|---|
| `Retry-After` | a field of `Attempt`, and named in the refusal's reason | `cal`'s `Refusal` has no member for it |
| Envelope schema | none here; the example's `body` is a string | `cal`'s types carry no JSON Schema, and the signature covers the exact bytes |

## Where this differs from the Standard Webhooks reference libraries

| Point | Here | Libraries |
|---|---|---|
| Secret | `whsec_` prefix and 24 to 64 bytes required (the specification's size) | prefix optional, any non-empty size |
| `webhook-id` with a `.` | refused when signing and when verifying (the `.` separates the signed parts) | not checked for symmetric signatures |
| `webhook-timestamp` | ASCII digits only | looser integer parsing in some |
| Payload | CloudEvents (`time`), not the specification's suggested `timestamp` | free |

## Not built

| Part of the specification | State |
|---|---|
| asymmetric signatures (`v2a`, ed25519) | not built; such entries in a header are skipped |
| the endpoint verification extension | not built |
| retry schedule, disabling an endpoint | the caller's |
