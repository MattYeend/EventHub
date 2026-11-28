#!/usr/bin/env python3
"""Sign in to an EventHub API and print the access token (and nothing else) to stdout.

The password and one-time code are read at hidden prompts, so they never reach shell history
or the process list. Use it as:  TOKEN=$(python scripts/api_login.py admin)

Environment (optional):
  EVENTHUB_URL  base URL, default http://127.0.0.1:8000
  EVENTHUB_CA   CA bundle for HTTPS with a private certificate, for example certs/server.pem
"""

from __future__ import annotations

import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: api_login.py USERNAME", file=sys.stderr)
        return 2
    base = os.environ.get("EVENTHUB_URL", "http://127.0.0.1:8000").rstrip("/")
    if urllib.parse.urlparse(base).scheme not in {"http", "https"}:
        print("EVENTHUB_URL must start with http:// or https://", file=sys.stderr)
        return 2

    username = sys.argv[1]
    password = getpass.getpass(f"Password for {username}: ")
    otp = getpass.getpass("One-time code (press Enter if none): ").strip()
    payload = {"username": username, "password": password}
    if otp:
        payload["otp"] = otp

    # S310 is a false positive here: the scheme was restricted to http and https above,
    # so file: and custom schemes cannot reach the request.
    request = urllib.request.Request(  # noqa: S310
        f"{base}/auth/login",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    context = ssl.create_default_context(cafile=os.environ.get("EVENTHUB_CA") or None)
    try:
        with urllib.request.urlopen(request, timeout=10, context=context) as response:  # noqa: S310
            print(json.load(response)["access_token"])
    except urllib.error.HTTPError as exc:
        print(f"Login failed: HTTP {exc.code}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Could not reach the API: {exc.reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
