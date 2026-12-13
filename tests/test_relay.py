import os
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

os.environ["RELAY_SHARED_KEY"] = "test-shared-key-1234567890abcdef1234567890"
os.environ["SESSION_SECRET"] = "test-session-secret-abcdef"
os.environ["GOOGLE_CLIENT_ID"] = "test-client-id"
os.environ["ALLOWED_EMAILS"] = "allowed@gmail.com"

import app as relay_app  # noqa: E402


@pytest.fixture(autouse=True)
def reset_state(tmp_path, monkeypatch):
    state_file = tmp_path / "state.json"
    monkeypatch.setattr(relay_app, "STATE_PATH", str(state_file))
    relay_app._rate_buckets.clear()
    yield


client = TestClient(relay_app.app)
API_HEADERS = {"X-API-Key": os.environ["RELAY_SHARED_KEY"]}


def test_api_key_auth():
    r_fail = client.get("/api/muse-chat/signal")
    assert r_fail.status_code == 401

    r_wrong = client.get("/api/muse-chat/signal", headers={"X-API-Key": "wrong"})
    assert r_wrong.status_code == 401

    r_ok = client.get("/api/muse-chat/signal", headers=API_HEADERS)
    assert r_ok.status_code == 200
    assert r_ok.json()["has_pending"] is False


def test_google_login_and_allowed_emails():
    with patch("app.verify_google_id_token", new_callable=AsyncMock) as mock_verify:
        mock_verify.return_value = {"email": "allowed@gmail.com", "name": "Test User", "email_verified": "true"}
        r = client.post("/api/auth/google", json={"id_token": "fake-token"})
        assert r.status_code == 200
        token = r.json()["token"]

        r_feed = client.get("/api/agent-chat/feed", headers={"Authorization": f"Bearer {token}"})
        assert r_feed.status_code == 200

        mock_verify.return_value = {"email": "intruder@gmail.com", "name": "Other", "email_verified": "true"}
        r_denied = client.post("/api/auth/google", json={"id_token": "fake-token-2"})
        assert r_denied.status_code == 403


def test_meeting_turns_out_of_range_422():
    r0 = client.post("/api/muse-chat/send", json={"message": "hi", "meeting_turns": 0}, headers=API_HEADERS)
    assert r0.status_code == 422
    r11 = client.post("/api/muse-chat/send", json={"message": "hi", "meeting_turns": 11}, headers=API_HEADERS)
    assert r11.status_code == 422


def test_auto_meeting_4_turns_and_duplicate_reply_guard():
    r_send = client.post(
        "/api/muse-chat/send",
        json={"message": "신규 수익화 아이디어", "source": "web", "meeting_turns": 4},
        headers=API_HEADERS,
    )
    assert r_send.status_code == 200
    turn1 = r_send.json()["item"]
    assert turn1["source"] == "agent-room"
    assert turn1["turn_index"] == 1
    assert turn1["turns_left"] == 3

    # Turn 1 reply (Muse) -> spawns Turn 2 (pickle)
    r1 = client.post("/api/muse-chat/reply", json={"id": turn1["id"], "reply": "뮤즈 1턴 의견"}, headers=API_HEADERS)
    assert r1.status_code == 200
    turn2 = r1.json()["next_item"]
    assert turn2 is not None
    assert turn2["source"] == "pickle"
    assert turn2["turn_index"] == 2
    assert turn2["turns_left"] == 2
    assert "뮤즈 1턴 의견" in turn2["message"]

    # Duplicate reply on Turn 1 must NOT spawn another turn
    r1_dup = client.post("/api/muse-chat/reply", json={"id": turn1["id"], "reply": "중복 답변"}, headers=API_HEADERS)
    assert r1_dup.status_code == 200
    assert r1_dup.json()["duplicate"] is True
    assert r1_dup.json()["next_item"] is None

    # Turn 2 reply (Pickle) -> spawns Turn 3 (agent-room)
    r2 = client.post("/api/muse-chat/reply", json={"id": turn2["id"], "reply": "피클 2턴 반론"}, headers=API_HEADERS)
    turn3 = r2.json()["next_item"]
    assert turn3["source"] == "agent-room"
    assert turn3["turn_index"] == 3
    assert turn3["turns_left"] == 1

    # Turn 3 reply (Muse) -> spawns Turn 4 (pickle)
    r3 = client.post("/api/muse-chat/reply", json={"id": turn3["id"], "reply": "뮤즈 3턴 보완"}, headers=API_HEADERS)
    turn4 = r3.json()["next_item"]
    assert turn4["source"] == "pickle"
    assert turn4["turn_index"] == 4
    assert turn4["turns_left"] == 0

    # Turn 4 reply (Pickle) -> meeting ends, next_item is None
    r4 = client.post("/api/muse-chat/reply", json={"id": turn4["id"], "reply": "최종 결론 정리"}, headers=API_HEADERS)
    assert r4.json()["next_item"] is None

    # Signal has no pending items left
    sig = client.get("/api/muse-chat/signal", headers=API_HEADERS).json()
    assert sig["has_pending"] is False
