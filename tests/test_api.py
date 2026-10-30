import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_endpoint(async_client: AsyncClient):
    resp = await async_client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert "llm_connected" in data
    assert "active_sessions" in data


@pytest.mark.asyncio
async def test_execute_endpoint(async_client: AsyncClient):
    payload = {
        "command": "whoami",
        "session_id": "test-session-api"
    }
    resp = await async_client.post("/api/v1/terminal/execute", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["session_id"] == "test-session-api"
    assert data["output"] == "admin"
    assert data["handled_by"] == "deterministic"
    assert data["user"] == "admin"
    assert data["cwd"] == "/home/admin"


@pytest.mark.asyncio
async def test_session_state_persistence_across_requests(async_client: AsyncClient):
    sid = "stateful-session-123"

    # cd config
    resp1 = await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "cd config", "session_id": sid}
    )
    assert resp1.status_code == 200
    assert resp1.json()["cwd"] == "/home/admin/config"

    # pwd
    resp2 = await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "pwd", "session_id": sid}
    )
    assert resp2.status_code == 200
    assert resp2.json()["output"] == "/home/admin/config"


@pytest.mark.asyncio
async def test_session_isolation(async_client: AsyncClient):
    sid1 = "session-alpha"
    sid2 = "session-beta"

    # Session 1 moves to /tmp
    await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "cd /tmp", "session_id": sid1}
    )

    # Session 2 checks pwd (should remain /home/admin)
    resp2 = await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "pwd", "session_id": sid2}
    )
    assert resp2.json()["output"] == "/home/admin"


@pytest.mark.asyncio
async def test_session_reset(async_client: AsyncClient):
    sid = "reset-session-xyz"
    await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "cd /var/log", "session_id": sid}
    )

    # Reset
    reset_resp = await async_client.post(f"/api/v1/sessions/{sid}/reset")
    assert reset_resp.status_code == 200

    # Check pwd after reset
    pwd_resp = await async_client.post(
        "/api/v1/terminal/execute",
        json={"command": "pwd", "session_id": sid}
    )
    assert pwd_resp.json()["output"] == "/home/admin"

