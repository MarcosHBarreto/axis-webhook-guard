# AXIS Webhook Guard

A lightweight, dependency-free Python toolkit for signing and verifying webhooks between services you control.

**Status:** initial alpha release (0.1.0). No production adoption or independent security audit is claimed.

## Why this exists

Small teams building automation, AI agents and business integrations often implement webhook authentication repeatedly. This project provides a compact, auditable reference implementation with timestamp validation and optional atomic replay detection, without requiring a framework or external service.

## Features

- HMAC-SHA256 verification over the original request bytes
- Constant-time signature comparison
- Configurable timestamp tolerance
- Optional thread-safe memory and persistent SQLite replay stores
- Command-line signing and verification
- No runtime dependencies; Python 3.10+

## Installation

From a local clone of this repository:

```bash
python -m pip install .
```

## Quick start

```python
import secrets
from axis_webhook_guard import sign, verify, MemoryReplayStore

secret = secrets.token_bytes(32)  # Demo only; share securely with the receiver.
payload = b'{"event":"order.created","id":"demo-001"}'
header = sign(secret, payload)

store = MemoryReplayStore()
result = verify(secret, payload, header, replay_store=store)
print(result.fingerprint)
```

Run `python examples/basic.py` after installation.

## Protocol

The sender places the output of `sign` in an agreed request header such as `X-Axis-Signature`. The receiver verifies the exact raw request body before parsing JSON.

Format: `t=<unix-seconds>,v1=<lowercase-hex-digest>`.

The digest is HMAC-SHA256 using the shared secret and the byte sequence `ASCII(timestamp) + b"." + raw_body`. The default allowed clock skew is 300 seconds. Secrets must be bytes of length 32 or greater; use cryptographically random secrets.

This is an AXIS-specific format, not a drop-in verifier for third-party webhook protocols such as Stripe or GitHub. Follow each provider's signature specification instead.

## Replay protection

Use `MemoryReplayStore()` for a single-process development service or `SQLiteReplayStore("replay.db")` for multiple processes on one machine sharing a local database. Keep the store instance across requests. Verification atomically claims a valid signature within its acceptance window, including the final valid second. Without a replay store, verification does not reject duplicate signatures.

A signed retry with a new timestamp can pass verification: persist provider event IDs separately for business-level idempotency. Claiming a signature before processing also means exact retries will be rejected even after handler failures; design your queue and acknowledgement behavior accordingly. For distributed or high-volume services, implement the atomic `claim` protocol with a shared datastore.

## Command line

Set `AXIS_WEBHOOK_SECRET` securely in your environment (minimum 32 bytes). Then:

```bash
signature=$(axis-webhook sign payload.json)
axis-webhook verify payload.json "$signature" --replay-db replay.db
```

## Security boundaries

Use HTTPS, limit incoming body sizes, protect secrets and synchronize clocks. Reject verification errors without exposing diagnostic details to external callers. This library does not encrypt payloads, validate application permissions, or guarantee exactly-once event delivery. It is an alpha implementation, not a security certification.

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Roadmap

- Redis-compatible replay store with documented atomic semantics
- Framework integration examples
- Published package releases and additional interoperability test vectors
- Community feedback and independent security review

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
