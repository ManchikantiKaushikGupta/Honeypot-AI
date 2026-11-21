import asyncio
import pytest
import uuid
from unittest.mock import patch, MagicMock
from backend.ssh import server as ssh_server
from backend.database.repository import SQLiteRepository
from backend.database.connection import init_db


@pytest.mark.asyncio
async def test_ssh_username_captured_and_persisted():
    """Verify that the actual supplied SSH username is captured and persisted in SQLite."""
    await init_db()
    srv = ssh_server.HoneypotSSHServer()
    srv._client_addr = "192.168.1.55"

    custom_user = f"attacker_{uuid.uuid4().hex[:6]}"
    srv.begin_auth(custom_user)

    with patch("backend.ssh.server._AUTH_DELAY_MIN", 0.0), \
         patch("backend.ssh.server._AUTH_DELAY_MAX", 0.01):
        auth_ok = await srv.validate_password(custom_user, "somepassword")
        assert auth_ok is True

    # Request session
    session = srv.session_requested()
    assert session._username == custom_user

    # Start session and verify state
    session.session_started()
    assert session._state is not None
    assert session._state.user == custom_user
    assert session._state.home_dir == f"/home/{custom_user}"

    # Execute a command in SSH session and verify SQLite record
    mock_channel = MagicMock()
    session._chan = mock_channel
    await session._execute_command("whoami")

    # Give async task time to write to SQLite
    await asyncio.sleep(0.05)

    db_session = await SQLiteRepository.get_session(session._session_id)
    assert db_session is not None
    assert db_session["user"] == custom_user

    # Clean up connection reservation
    srv._release_connection()


@pytest.mark.asyncio
async def test_ssh_root_user_home_dir():
    """Verify that user 'root' gets home_dir '/root'."""
    srv = ssh_server.HoneypotSSHServer()
    srv.begin_auth("root")
    session = srv.session_requested()
    session.session_started()
    assert session._state.user == "root"
    assert session._state.home_dir == "/root"


@pytest.mark.asyncio
async def test_concurrent_connection_limit_no_race_conditions():
    """Verify concurrent connection limit handles bursts without race conditions."""
    ssh_server._active_connections = 0
    max_conn = 5

    # Patch at the outer level so all concurrent coroutines share one consistent value.
    # Patching inside each coroutine independently causes non-deterministic restore order
    # across concurrent tasks, leaving SSH_MAX_CONNECTIONS at the patched value after the test.
    with patch("backend.ssh.server._AUTH_DELAY_MIN", 0.05), \
         patch("backend.ssh.server._AUTH_DELAY_MAX", 0.1), \
         patch("backend.ssh.server.SSH_MAX_CONNECTIONS", max_conn):

        async def attempt_connection(idx: int) -> bool:
            srv = ssh_server.HoneypotSSHServer()
            srv._client_addr = f"10.0.0.{idx}"
            return await srv.validate_password("testuser", "testpass")

        # Launch 25 concurrent authentication requests
        results = await asyncio.gather(*(attempt_connection(i) for i in range(25)))

    success_count = sum(1 for r in results if r is True)
    failure_count = sum(1 for r in results if r is False)

    assert success_count == max_conn
    assert failure_count == 20
    assert ssh_server._active_connections == max_conn

    # Cleanup
    ssh_server._active_connections = 0


@pytest.mark.asyncio
async def test_connection_reservation_released_exactly_once():
    """Verify connection slot is decremented exactly once even with redundant close calls."""
    ssh_server._active_connections = 0

    srv = ssh_server.HoneypotSSHServer()
    srv._client_addr = "10.0.0.99"

    with patch("backend.ssh.server._AUTH_DELAY_MIN", 0.0), \
         patch("backend.ssh.server._AUTH_DELAY_MAX", 0.01):
        assert await srv.validate_password("admin", "admin") is True

    assert ssh_server._active_connections == 1

    session = srv.session_requested()
    # Call connection_lost on session
    session.connection_lost(None)
    assert ssh_server._active_connections == 0

    # Redundant connection_lost on server (e.g. socket close) must NOT double-decrement
    srv.connection_lost(None)
    assert ssh_server._active_connections == 0

    # Calling release again does nothing
    srv._release_connection()
    assert ssh_server._active_connections == 0


@pytest.mark.asyncio
async def test_connection_released_if_client_drops_before_session():
    """Verify connection slot is released if client disconnects after auth without requesting a session."""
    ssh_server._active_connections = 0

    srv = ssh_server.HoneypotSSHServer()
    srv._client_addr = "10.0.0.88"

    with patch("backend.ssh.server._AUTH_DELAY_MIN", 0.0), \
         patch("backend.ssh.server._AUTH_DELAY_MAX", 0.01):
        assert await srv.validate_password("admin", "admin") is True

    assert ssh_server._active_connections == 1

    # Client closes socket before requesting session
    srv.connection_lost(None)
    assert ssh_server._active_connections == 0


@pytest.mark.asyncio
async def test_ssh_terminal_command_execution_and_exit():
    """Verify interactive SSH command execution, logout, and formatting."""
    await init_db()
    srv = ssh_server.HoneypotSSHServer()
    session = srv.session_requested()
    mock_chan = MagicMock()
    session._chan = mock_chan
    session.session_started()

    # Normal command
    await session._execute_command("echo hello")
    # Verify channel was written to
    mock_chan.write.assert_called()

    # Logout / exit command
    mock_chan.reset_mock()
    await session._execute_command("exit")
    mock_chan.write.assert_called_with("logout\r\n")
    mock_chan.close.assert_called_once()
