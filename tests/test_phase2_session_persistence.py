import pytest
import json
from httpx import AsyncClient, ASGITransport
from backend.main import app
from backend.honeypot.filesystem import VirtualFileSystem, FSNode
from backend.honeypot.shell import ShellState, SimulatedShell
from backend.honeypot.session import session_manager
from backend.database.repository import SQLiteRepository
from backend.database.connection import init_db


@pytest.mark.asyncio
async def test_filesystem_serialization_and_deserialization():
    """Verify VirtualFileSystem converts to/from dict and JSON losslessly."""
    fs = VirtualFileSystem(default_user="operator")
    fs.mkdir_p("/opt/custom/bin")
    fs.write_file(
        "/opt/custom/bin/payload.sh",
        "#!/bin/bash\necho pwned\n",
        owner="operator",
        group="operator",
        permissions="rwxr-xr-x"
    )

    # Serialize to JSON and back
    json_data = fs.to_json()
    assert isinstance(json_data, str)
    restored_fs = VirtualFileSystem.from_json(json_data)

    assert restored_fs.default_user == "operator"
    node = restored_fs.get_node("/opt/custom/bin/payload.sh")
    assert node is not None
    assert node.content == "#!/bin/bash\necho pwned\n"
    assert node.owner == "operator"
    assert node.group == "operator"
    assert node.permissions == "rwxr-xr-x"
    assert not node.is_directory

    # Verify default files are also preserved
    passwd_node = restored_fs.get_node("/etc/passwd")
    assert passwd_node is not None
    assert "operator" in passwd_node.content


@pytest.mark.asyncio
async def test_shellstate_serialization_and_deserialization():
    """Verify ShellState converts to/from dict cleanly."""
    state = ShellState(session_id="test-state-ser", user="root", hostname="victim", home_dir="/root")
    state.cwd = "/var/log"
    state.history = [{"command": "ls", "output": "auth.log"}]
    state.fs.write_file("/var/log/test.log", "dummy log entry\n")

    data = state.to_dict()
    restored = ShellState.from_dict(data)

    assert restored.session_id == "test-state-ser"
    assert restored.user == "root"
    assert restored.hostname == "victim"
    assert restored.home_dir == "/root"
    assert restored.cwd == "/var/log"
    assert len(restored.history) == 1
    assert restored.history[0]["command"] == "ls"
    assert restored.fs.get_node("/var/log/test.log") is not None


@pytest.mark.asyncio
async def test_session_restoration_after_restart():
    """Verify session cwd and filesystem modifications persist and restore after memory wipe."""
    await init_db()
    sid = "persisted-session-restart-test"

    # Step 1: Create session, execute commands changing directory and creating a file
    session = await session_manager.get_or_create_session(sid)
    await session_manager.shell.execute(session, "cd /tmp")
    # Manually write a file in session fs to test filesystem persistence
    session.fs.write_file("/tmp/attacker_tool.sh", "#!/bin/sh\nexit 0\n")
    # Record command which saves fs_state
    await SQLiteRepository.record_command(
        session_id=sid,
        command="touch /tmp/attacker_tool.sh",
        response="",
        cwd=session.cwd,
        exit_code=0,
        fs_state=session.fs.to_json()
    )

    # Step 2: Simulate backend restart by wiping in-memory session cache
    assert sid in session_manager._sessions
    del session_manager._sessions[sid]
    assert sid not in session_manager._sessions

    # Step 3: Request the same session again; it should be restored from SQLite
    restored_session = await session_manager.get_or_create_session(sid)
    assert restored_session.session_id == sid
    assert restored_session.cwd == "/tmp"
    tool_node = restored_session.fs.get_node("/tmp/attacker_tool.sh")
    assert tool_node is not None
    assert tool_node.content == "#!/bin/sh\nexit 0\n"
    assert len(restored_session.history) >= 1


@pytest.mark.asyncio
async def test_database_backed_session_reset():
    """Verify session reset wipes command history in SQLite, resets counters, and restores clean state."""
    await init_db()
    sid = "session-reset-db-test"

    # Create session and record multiple commands
    session = await session_manager.get_or_create_session(sid)
    await session_manager.shell.execute(session, "cd /etc")
    session.fs.write_file("/etc/modified.conf", "tampered\n")
    await SQLiteRepository.record_command(
        session_id=sid,
        command="cd /etc",
        response="",
        cwd="/etc",
        exit_code=0,
        fs_state=session.fs.to_json()
    )
    await SQLiteRepository.record_command(
        session_id=sid,
        command="cat /etc/passwd",
        response="root:x:0:0",
        cwd="/etc",
        exit_code=0,
        fs_state=session.fs.to_json()
    )

    # Verify commands exist in SQLite
    cmds_before = await SQLiteRepository.get_session_commands(sid)
    assert len(cmds_before) >= 2
    session_rec = await SQLiteRepository.get_session(sid)
    assert session_rec["command_count"] >= 2
    assert session_rec["cwd"] == "/etc"

    # Reset session
    reset_state = await session_manager.reset_session(sid)
    assert reset_state.cwd == "/home/admin"
    assert reset_state.fs.get_node("/etc/modified.conf") is None  # Tampered file gone

    # Verify SQLite database reflects complete reset
    cmds_after = await SQLiteRepository.get_session_commands(sid)
    assert len(cmds_after) == 0  # Command history cleared
    rec_after = await SQLiteRepository.get_session(sid)
    assert rec_after["command_count"] == 0  # Counter reset
    assert rec_after["cwd"] == "/home/admin"
    assert rec_after["summary"] is None


@pytest.mark.asyncio
async def test_api_session_reset_integration():
    """Test session reset via HTTP API endpoint."""
    import uuid
    await init_db()
    transport = ASGITransport(app=app)
    sid = f"api-reset-{uuid.uuid4().hex[:8]}"

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Execute command
        await client.post(
            "/api/v1/terminal/execute",
            json={"command": "cd /var", "session_id": sid}
        )

        # Check session before reset
        cmds = await SQLiteRepository.get_session_commands(sid)
        assert len(cmds) == 1

        # Reset via API
        resp = await client.post(f"/api/v1/sessions/{sid}/reset")
        assert resp.status_code == 200

        # Check commands in SQLite after reset
        cmds_after = await SQLiteRepository.get_session_commands(sid)
        assert len(cmds_after) == 0

        # Execute new command, verifying clean cwd
        exec_resp = await client.post(
            "/api/v1/terminal/execute",
            json={"command": "pwd", "session_id": sid}
        )
        assert exec_resp.json()["output"] == "/home/admin"
