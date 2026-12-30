# cln-cgse

The crate `cgse`.

The events piece of the content generation system (`cgs`): how generations talk to each other and to other systems.

This crate is the small primitive for delivering an event to another system by [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks). The event is the house envelope (`cal`'s CloudEvents 1.0); refusals are `cal`'s.

| Part | What it does | Feature |
|---|---|---|
| `sign` | makes `webhook-id`, `webhook-timestamp`, `webhook-signature` (`v1`, HMAC-SHA256 over `id.timestamp.body`) | always |
| `verify` | checks them: constant-time comparison, several secrets, several signatures, a timestamp tolerance | always |
| `deliver` | posts a `cal` envelope as CloudEvents structured JSON, signed, once, over `https` (plain `http` only to this same machine) | `net` |

It holds no key, no queue and no state. It does not retry and does not poll.

## Use

```toml
cgse = { git = "https://forge.corbet.ch/corbet-media/cln-cgse.git", rev = "<commit>", features = ["net"] }
```

Sending:

```rust,ignore
let attempt = cgse::deliver(url, &envelope, secret);
match attempt.outcome {
    Ok(()) => {}
    // `unavailable` is the one code worth another attempt, after `attempt.retry_after` if given.
    Err(refusal) => return Err(refusal),
}
```

Receiving:

```rust,ignore
let headers = cgse::Headers::from_pairs(request_headers)?;
cgse::verify(&[current, previous], &headers, raw_body, now, cgse::DEFAULT_TOLERANCE)?;
// Handle each headers.id once.
```

| A receiver must | Why |
|---|---|
| verify the body bytes exactly as received | a re-serialised body does not match the signature |
| handle each `webhook-id` once | the signature does not stop a repeat inside the tolerance |

| A sender must | Why |
|---|---|
| pass only a URL it trusts | `deliver` does not filter internal addresses (server-side request forgery) |
| use `https` for any other machine | plain `http` beyond loopback (`127.0.0.0/8`, `::1`, `localhost`) is refused with `invalid` and nothing is sent: in clear, a signed event could be read and replayed within the tolerance |
| keep the secret and pass it in | nothing here creates or stores one |

To rotate without a gap, a receiver passes both secrets to `verify`. A sender whose receiver holds only one secret can sign once with each and join the two `signature` values with a space.

## Data

Shapes, status mapping and differences from `cal`: [docs/CONVENTIONS.md](docs/CONVENTIONS.md).

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

## Licence

`LGPL-3.0-only WITH LGPL-3.0-linking-exception`, in full in [LICENSE.md](LICENSE.md).
