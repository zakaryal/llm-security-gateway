#!/usr/bin/env python3
"""Mint a local dev token. Refuses unless AUTH_MODE=dev and a valid
DEV_JWT_SECRET (>=32 chars, operator-supplied) are in the environment.

Usage:
  AUTH_MODE=dev DEV_JWT_SECRET=... python scripts/mint_dev_token.py --role admin
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings  # noqa: E402
from app.security.authentication import mint_dev_token  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Mint a dev JWT (local only)")
    parser.add_argument("--username", default="dev-user")
    parser.add_argument("--role", action="append", default=[],
                        choices=["user", "analyst", "admin"],
                        help="repeatable; default: user")
    args = parser.parse_args()
    settings = Settings.from_env()
    try:
        token = mint_dev_token(settings, args.username, args.role or ["user"])
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
