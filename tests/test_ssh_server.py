"""Tests for SSH server module (unit tests, no actual network connections)."""
import pytest
from unittest.mock import patch


class TestSSHAvailability:
    def test_asyncssh_importable(self):
        try:
            import asyncssh
            assert asyncssh.__version__ is not None
        except ImportError:
            pytest.skip("asyncssh not installed")

    def test_server_module_importable(self):
        from backend.ssh import server
        assert hasattr(server, "start_ssh_server")

    def test_launcher_module_importable(self):
        from backend.ssh import launcher
        assert hasattr(launcher, "launch_ssh_background")


class TestSSHConfiguration:
    def test_default_port(self):
        from backend.ssh import server
        assert server.SSH_PORT == 2222

    def test_max_connections_default(self):
        from backend.ssh import server
        assert server.SSH_MAX_CONNECTIONS == 10

    def test_host_key_path_is_path_object(self):
        from backend.ssh import server
        from pathlib import Path
        assert isinstance(server.SSH_KEY_PATH, Path)


@pytest.mark.asyncio
class TestHoneypotSSHServer:
    async def test_password_auth_supported(self):
        try:
            import asyncssh  # noqa: F401
        except ImportError:
            pytest.skip("asyncssh not installed")

        from backend.ssh.server import HoneypotSSHServer
        srv = HoneypotSSHServer()
        assert srv.password_auth_supported() is True

    async def test_begin_auth_returns_true(self):
        try:
            import asyncssh  # noqa: F401
        except ImportError:
            pytest.skip("asyncssh not installed")

        from backend.ssh.server import HoneypotSSHServer
        srv = HoneypotSSHServer()
        srv._client_addr = "10.0.0.1"
        result = srv.begin_auth("root")
        assert result is True

    async def test_validate_password_accepts_any(self):
        try:
            import asyncssh  # noqa: F401
        except ImportError:
            pytest.skip("asyncssh not installed")

        from backend.ssh import server as ssh_server
        # Reset connection count
        ssh_server._active_connections = 0

        srv = ssh_server.HoneypotSSHServer()
        srv._client_addr = "10.0.0.1"

        with patch("backend.ssh.server._AUTH_DELAY_MIN", 0.0), \
             patch("backend.ssh.server._AUTH_DELAY_MAX", 0.01):
            result = await srv.validate_password("admin", "password123")

        assert result is True
        # Cleanup
        ssh_server._active_connections = 0

    async def test_validate_password_rate_limits(self):
        try:
            import asyncssh  # noqa: F401
        except ImportError:
            pytest.skip("asyncssh not installed")

        from backend.ssh import server as ssh_server
        ssh_server._active_connections = ssh_server.SSH_MAX_CONNECTIONS

        srv = ssh_server.HoneypotSSHServer()
        srv._client_addr = "10.0.0.1"
        result = await srv.validate_password("admin", "password")
        assert result is False

        # Restore
        ssh_server._active_connections = 0
