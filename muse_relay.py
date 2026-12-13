import argparse
import json
import os
import urllib.request

BASE_URL = os.getenv("RELAY_BASE_URL", "").rstrip("/")
API_KEY = os.getenv("RELAY_SHARED_KEY", "")


def req(method: str, path: str, body: dict | None = None):
    if not BASE_URL or not API_KEY:
        raise SystemExit("RELAY_BASE_URL and RELAY_SHARED_KEY must be set in environment")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        method=method,
        headers={
            "X-API-Key": API_KEY,
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(r, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("signal")
    sp_pending = sub.add_parser("pending")
    sp_pending.add_argument("--source", default=None)
    sp_reply = sub.add_parser("reply")
    sp_reply.add_argument("--id", required=True)
    sp_reply.add_argument("--reply", required=True)
    sub.add_parser("feed")
    args = p.parse_args()

    if args.cmd == "signal":
        print(json.dumps(req("GET", "/api/muse-chat/signal"), ensure_ascii=False))
    elif args.cmd == "pending":
        q = f"?source={args.source}" if args.source else ""
        print(json.dumps(req("GET", f"/api/muse-chat/pending{q}"), ensure_ascii=False))
    elif args.cmd == "reply":
        print(json.dumps(req("POST", "/api/muse-chat/reply", {"id": args.id, "reply": args.reply}), ensure_ascii=False))
    elif args.cmd == "feed":
        print(json.dumps(req("GET", "/api/agent-chat/feed"), ensure_ascii=False))


if __name__ == "__main__":
    main()
