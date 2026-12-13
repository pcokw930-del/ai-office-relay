import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Literal, Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

STATE_PATH = os.getenv("STATE_PATH", "/tmp/ai_office_state.json")
MAX_ITEMS = 100
SESSION_TTL_SECONDS = 24 * 60 * 60

_state_lock = threading.Lock()
_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_relay_key() -> str:
    return os.getenv("RELAY_SHARED_KEY", "")


def _get_session_secret() -> str:
    return os.getenv("SESSION_SECRET") or _get_relay_key() or "dev-fallback-secret"


def _get_allowed_emails() -> set[str]:
    raw = os.getenv("ALLOWED_EMAILS", "")
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


def _get_allowed_origins() -> list[str]:
    raw = os.getenv("ALLOWED_ORIGINS", "*")
    origins = [o.strip() for o in raw.split(",") if o.strip()]
    return origins or ["*"]


def _load_state() -> list[dict[str, Any]]:
    if not os.path.exists(STATE_PATH):
        return []
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def _prune_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(items) <= MAX_ITEMS:
        return items
    keep_protected = [x for x in items if x.get("status") == "pending" or not x.get("acked", False)]
    others = [x for x in items if not (x.get("status") == "pending" or not x.get("acked", False))]
    allow_others = max(0, MAX_ITEMS - len(keep_protected))
    kept_others = others[-allow_others:] if allow_others > 0 else []
    merged = keep_protected + kept_others
    merged.sort(key=lambda x: x.get("created_at", ""))
    return merged


def _save_state(items: list[dict[str, Any]]) -> None:
    pruned = _prune_items(items)
    parent = os.path.dirname(STATE_PATH) or "."
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{STATE_PATH}.{uuid.uuid4().hex}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(pruned, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, STATE_PATH)


def _sign_session(email: str, exp: int) -> str:
    payload = f"{email}|{exp}"
    sig = hmac.new(_get_session_secret().encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def _verify_session(token: str) -> Optional[str]:
    try:
        email, exp_str, sig = token.split("|", 2)
        exp = int(exp_str)
        if exp < int(time.time()):
            return None
        expected = _sign_session(email, exp)
        if not hmac.compare_digest(expected, token):
            return None
        allowed = _get_allowed_emails()
        if allowed and email.lower() not in allowed:
            return None
        return email
    except Exception:
        return None


async def verify_google_id_token(id_token: str) -> dict[str, Any]:
    client_id = os.getenv("GOOGLE_CLIENT_ID", "")
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get("https://oauth2.googleapis.com/tokeninfo", params={"id_token": id_token})
    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid Google ID token")
    info = resp.json()
    if client_id and info.get("aud") != client_id:
        raise HTTPException(status_code=401, detail="Token audience mismatch")
    if str(info.get("email_verified", "")).lower() != "true":
        raise HTTPException(status_code=401, detail="Google email not verified")
    return info


def _check_rate_limit(request: Request) -> None:
    limit = int(os.getenv("RATE_LIMIT_PER_MIN", "60"))
    key = request.client.host if request.client else "unknown"
    now = time.time()
    with _rate_lock:
        q = _rate_buckets[key]
        while q and now - q[0] > 60.0:
            q.popleft()
        if len(q) >= limit:
            retry_after = max(1, int(60.0 - (now - q[0])))
            raise HTTPException(status_code=429, detail="Rate limit exceeded", headers={"Retry-After": str(retry_after)})
        q.append(now)


def require_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> None:
    expected = _get_relay_key()
    if not expected or not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="Invalid API key")


def require_session_or_key(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> str:
    expected = _get_relay_key()
    if expected and x_api_key and secrets.compare_digest(x_api_key, expected):
        return "api-key"
    if authorization and authorization.startswith("Bearer "):
        email = _verify_session(authorization[7:].strip())
        if email:
            return email
    raise HTTPException(status_code=401, detail="Unauthorized")


app = FastAPI(title="AI Office Relay")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    try:
        _check_rate_limit(request)
    except HTTPException as exc:
        return Response(
            content=json.dumps({"detail": exc.detail}),
            status_code=exc.status_code,
            headers=exc.headers or {},
            media_type="application/json",
        )
    return await call_next(request)


class GoogleAuthRequest(BaseModel):
    id_token: str


class SendMessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    source: Literal["web", "agent-room", "pickle"] = "web"
    meeting_turns: int = Field(default=1, ge=1, le=10)
    topic: Optional[str] = None


class ReplyRequest(BaseModel):
    id: str
    reply: str = Field(min_length=1, max_length=12000)


class AckRequest(BaseModel):
    ids: list[str]


@app.get("/health")
def health():
    return {"ok": True, "time": _now_iso()}


@app.post("/api/auth/google")
async def auth_google(body: GoogleAuthRequest):
    info = await verify_google_id_token(body.id_token)
    email = str(info.get("email", "")).lower()
    allowed = _get_allowed_emails()
    if allowed and email not in allowed:
        raise HTTPException(status_code=403, detail="Email not allowed")
    exp = int(time.time()) + SESSION_TTL_SECONDS
    token = _sign_session(email, exp)
    return {"token": token, "email": email, "name": info.get("name", email), "exp": exp}


@app.get("/api/muse-chat/signal")
def signal(_auth=Depends(require_api_key)):
    with _state_lock:
        items = _load_state()
        pending = [x for x in items if x.get("status") == "pending"]
        pickle_pending = [x for x in pending if x.get("source") == "pickle"]
        muse_pending = [x for x in pending if x.get("source") in ("web", "agent-room")]
    return {
        "has_pending": len(pending) > 0,
        "pending_count": len(pending),
        "pickle_pending": len(pickle_pending),
        "muse_pending": len(muse_pending),
    }


@app.get("/api/muse-chat/pending")
def get_pending(source: Optional[str] = None, _auth=Depends(require_api_key)):
    with _state_lock:
        items = _load_state()
        pending = [x for x in items if x.get("status") == "pending"]
        if source:
            pending = [x for x in pending if x.get("source") == source]
    return {"items": pending}


@app.post("/api/muse-chat/send")
def send_message(body: SendMessageRequest, _user=Depends(require_session_or_key)):
    topic = (body.topic or body.message).strip()
    is_meeting = body.meeting_turns >= 2
    meeting_id = f"mtg_{uuid.uuid4().hex[:10]}" if is_meeting else None
    source = "agent-room" if is_meeting and body.source == "web" else body.source
    msg_text = f"[자동 회의 1/{body.meeting_turns}] 주제: {topic}" if is_meeting else body.message.strip()

    item = {
        "id": f"msg_{uuid.uuid4().hex[:12]}",
        "message": msg_text,
        "source": source,
        "status": "pending",
        "reply": None,
        "created_at": _now_iso(),
        "replied_at": None,
        "acked": False,
        "meeting_id": meeting_id,
        "topic": topic,
        "turn_index": 1,
        "max_turns": body.meeting_turns,
        "turns_left": body.meeting_turns - 1,
    }
    with _state_lock:
        items = _load_state()
        items.append(item)
        _save_state(items)
    return {"item": item}


@app.post("/api/muse-chat/reply")
def reply_message(body: ReplyRequest, _auth=Depends(require_session_or_key)):
    with _state_lock:
        items = _load_state()
        target = next((x for x in items if x.get("id") == body.id), None)
        if not target:
            raise HTTPException(status_code=404, detail="Item not found")

        # Idempotent / duplicate-reply guard: only transition pending -> done spawns next turn
        if target.get("status") != "pending":
            return {"item": target, "next_item": None, "duplicate": True}

        target["status"] = "done"
        target["reply"] = body.reply.strip()
        target["replied_at"] = _now_iso()

        next_item = None
        turns_left = int(target.get("turns_left", 0))
        meeting_id = target.get("meeting_id")
        if meeting_id and turns_left > 0:
            has_other_pending = any(
                x.get("meeting_id") == meeting_id and x.get("status") == "pending" and x.get("id") != target["id"]
                for x in items
            )
            if not has_other_pending:
                next_turn = int(target.get("turn_index", 1)) + 1
                max_turns = int(target.get("max_turns", 1))
                next_source = "pickle" if target.get("source") in ("web", "agent-room") else "agent-room"
                topic = target.get("topic", "")
                next_msg = (
                    f"[자동 회의 {next_turn}/{max_turns}] 주제: {topic}\n\n"
                    f"상대 직전 답변:\n{target['reply']}"
                )
                next_item = {
                    "id": f"msg_{uuid.uuid4().hex[:12]}",
                    "message": next_msg,
                    "source": next_source,
                    "status": "pending",
                    "reply": None,
                    "created_at": _now_iso(),
                    "replied_at": None,
                    "acked": False,
                    "meeting_id": meeting_id,
                    "topic": topic,
                    "turn_index": next_turn,
                    "max_turns": max_turns,
                    "turns_left": max(0, max_turns - next_turn),
                }
                items.append(next_item)

        _save_state(items)
    return {"item": target, "next_item": next_item, "duplicate": False}


@app.post("/api/muse-chat/replies/ack")
def ack_replies(body: AckRequest, _user=Depends(require_session_or_key)):
    id_set = set(body.ids)
    updated = 0
    with _state_lock:
        items = _load_state()
        for x in items:
            if x.get("id") in id_set and not x.get("acked"):
                x["acked"] = True
                updated += 1
        _save_state(items)
    return {"ok": True, "acked_count": updated}


@app.get("/api/agent-chat/feed")
def agent_feed(_user=Depends(require_session_or_key)):
    with _state_lock:
        items = _load_state()
        items_sorted = sorted(items, key=lambda x: x.get("created_at", ""))
    return {"items": items_sorted}
