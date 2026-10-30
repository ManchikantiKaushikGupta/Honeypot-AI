import uuid
import pytest
from httpx import AsyncClient
from backend.database.repository import SQLiteRepository


@pytest.mark.asyncio
async def test_sqlite_persistence_via_api(async_client: AsyncClient):
    sid = "sqlite-test-session"
    
    # 1. Execute command
    resp = await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "whoami", "session_id": sid}
    )
    assert resp.status_code == 200
    assert resp.json()["output"] == "admin"

    # 2. Query session commands endpoint
    history_resp = await async_client.get(f"/api/v1/sessions/{sid}/commands")
    assert history_resp.status_code == 200
    commands = history_resp.json()
    assert len(commands) >= 1
    assert commands[0]["command"] == "whoami"
    assert commands[0]["response"] == "admin"


@pytest.mark.asyncio
async def test_sqlite_session_listing(async_client: AsyncClient):
    sid = "sqlite-list-session"
    await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "pwd", "session_id": sid}
    )

    sessions_resp = await async_client.get("/api/v1/sessions")
    assert sessions_resp.status_code == 200
    data = sessions_resp.json()
    session_ids = [s["session_id"] for s in data]
    assert sid in session_ids


@pytest.mark.asyncio
async def test_sqlite_repository_direct():
    sid = f"direct-repo-session-{uuid.uuid4().hex[:8]}"
    s = await SQLiteRepository.get_or_create_session(sid, user="testuser")
    assert s.session_id == sid

    cmd = await SQLiteRepository.record_command(
        session_id=sid,
        command="id",
        response="uid=1000",
        cwd="/home/admin"
    )
    assert cmd.id is not None
    assert cmd.command == "id"

    cmds = await SQLiteRepository.get_session_commands(sid)
    assert len(cmds) == 1
    assert cmds[0]["command"] == "id"

