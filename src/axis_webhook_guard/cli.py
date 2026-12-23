"""Sign or verify a local payload without putting the secret in CLI arguments."""
import argparse
import os
import sys
from pathlib import Path
from .core import sign, verify, SQLiteReplayStore, VerificationError


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    signer = commands.add_parser("sign")
    signer.add_argument("file", type=Path)
    verifier = commands.add_parser("verify")
    verifier.add_argument("file", type=Path)
    verifier.add_argument("header")
    verifier.add_argument("--replay-db")
    args = parser.parse_args()
    try:
        secret = os.environ["AXIS_WEBHOOK_SECRET"].encode("utf-8")
        body = args.file.read_bytes()
        if args.command == "sign":
            print(sign(secret, body))
        else:
            store = SQLiteReplayStore(args.replay_db) if args.replay_db else None
            verify(secret, body, args.header, replay_store=store)
            print("Valid signature")
        return 0
    except (KeyError, OSError, ValueError) as exc:
        print(f"Verification/signing failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
