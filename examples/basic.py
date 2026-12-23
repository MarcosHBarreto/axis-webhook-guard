"""Local signing and verification example (no real secrets)."""
import secrets
from axis_webhook_guard import MemoryReplayStore, sign, verify, VerificationError

secret = secrets.token_bytes(32)
body = b'{"event":"order.created","id":"demo-001"}'
signature = sign(secret, body)
store = MemoryReplayStore()

print(verify(secret, body, signature, replay_store=store))
try:
    verify(secret, body, signature, replay_store=store)
except VerificationError as exc:
    print("Rejected duplicate:", exc)
