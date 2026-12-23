import concurrent.futures
import hashlib
import hmac
import tempfile
import unittest
from pathlib import Path
from axis_webhook_guard import MemoryReplayStore, SQLiteReplayStore, VerificationError, sign, verify

SECRET = b"0123456789abcdef" * 2
BODY = b'{"event":"demo"}'
NOW = 1_800_000_000


class WebhookTests(unittest.TestCase):
    def setUp(self):
        self.header = sign(SECRET, BODY, timestamp=NOW)

    def test_known_encoding(self):
        digest = hmac.new(SECRET, str(NOW).encode() + b"." + BODY, hashlib.sha256).hexdigest()
        self.assertEqual(self.header, f"t={NOW},v1={digest}")

    def test_valid(self):
        self.assertEqual(verify(SECRET, BODY, self.header, now=NOW).timestamp, NOW)

    def test_tampered_body(self):
        with self.assertRaises(VerificationError):
            verify(SECRET, BODY + b" ", self.header, now=NOW)

    def test_wrong_secret(self):
        with self.assertRaises(VerificationError):
            verify(b"x" * 32, BODY, self.header, now=NOW)

    def test_expired_and_future(self):
        for offset in (301, -301):
            with self.subTest(offset=offset), self.assertRaises(VerificationError):
                verify(SECRET, BODY, self.header, now=NOW + offset)

    def test_boundary(self):
        verify(SECRET, BODY, self.header, now=NOW + 300)

    def test_malformed(self):
        for header in ("", self.header + ",v1=duplicate", self.header.replace("t=", "t=-")):
            with self.subTest(header=header), self.assertRaises(VerificationError):
                verify(SECRET, BODY, header, now=NOW)

    def test_weak_secret(self):
        with self.assertRaises(ValueError):
            sign(b"weak", BODY, timestamp=NOW)

    def test_memory_replay(self):
        store = MemoryReplayStore()
        verify(SECRET, BODY, self.header, replay_store=store, now=NOW)
        with self.assertRaises(VerificationError):
            verify(SECRET, BODY, self.header, replay_store=store, now=NOW + 300)

    def test_invalid_signature_does_not_poison_store(self):
        store = MemoryReplayStore()
        with self.assertRaises(VerificationError):
            verify(SECRET, BODY + b"x", self.header, replay_store=store, now=NOW)
        verify(SECRET, BODY, self.header, replay_store=store, now=NOW)

    def test_sqlite_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "replay.db")
            verify(SECRET, BODY, self.header, replay_store=SQLiteReplayStore(path), now=NOW)
            with self.assertRaises(VerificationError):
                verify(SECRET, BODY, self.header, replay_store=SQLiteReplayStore(path), now=NOW)

    def test_concurrent_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SQLiteReplayStore(str(Path(tmp) / "replay.db"))
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                result = list(pool.map(lambda _: store.claim("same", NOW + 300, NOW), range(16)))
            self.assertEqual(sum(result), 1)

    def test_expiration_cleanup(self):
        store = MemoryReplayStore()
        self.assertTrue(store.claim("a", NOW, NOW))
        self.assertFalse(store.claim("a", NOW, NOW))
        self.assertTrue(store.claim("a", NOW + 1, NOW + 1))
