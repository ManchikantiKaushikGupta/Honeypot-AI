import os
import pytest
import stat
import yaml
from pathlib import Path
from unittest.mock import patch
from httpx import AsyncClient, ASGITransport
from backend.main import app
from backend.config import settings
from backend.ssh.server import HoneypotSSHServer, _generate_host_key, SSH_KEY_PATH


@pytest.mark.asyncio
async def test_admin_api_auth_disabled_by_default():
    """When ADMIN_API_KEY is not set, administrative endpoints are accessible."""
    with patch.object(settings, "admin_api_key", None):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/api/v1/sessions")
            assert resp.status_code == 200


@pytest.mark.asyncio
async def test_admin_api_auth_enforced_when_configured():
    """When ADMIN_API_KEY is configured, requests without valid credentials return 401."""
    with patch.object(settings, "admin_api_key", "super-secret-key-123"):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Without key
            resp_no_key = await client.get("/api/v1/sessions")
            assert resp_no_key.status_code == 401
            assert "Unauthorized" in resp_no_key.json()["detail"]

            # With wrong key
            resp_wrong_key = await client.get("/api/v1/sessions", headers={"X-API-Key": "wrong-key"})
            assert resp_wrong_key.status_code == 401

            # With correct X-API-Key
            resp_valid_key = await client.get("/api/v1/sessions", headers={"X-API-Key": "super-secret-key-123"})
            assert resp_valid_key.status_code == 200

            # With correct Bearer token
            resp_valid_bearer = await client.get(
                "/api/v1/sessions",
                headers={"Authorization": "Bearer super-secret-key-123"}
            )
            assert resp_valid_bearer.status_code == 200


@pytest.mark.asyncio
async def test_terminal_and_health_unauthenticated_even_with_admin_key():
    """Terminal command execution and health checks remain open for honeypot operation."""
    with patch.object(settings, "admin_api_key", "super-secret-key-123"):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Health check is accessible without key
            health_resp = await client.get("/api/v1/health")
            assert health_resp.status_code == 200

            # Terminal execution is accessible without key (attacker honeypot interaction)
            term_resp = await client.post(
                "/api/v1/terminal/execute",
                json={"command": "whoami", "session_id": "test-honeypot-open"}
            )
            assert term_resp.status_code == 200
            assert term_resp.json()["output"] == "admin"


@pytest.mark.asyncio
async def test_ssh_credential_redaction(caplog):
    """Verify passwords are never logged in plaintext."""
    import logging
    srv = HoneypotSSHServer()
    srv._client_addr = "192.168.1.100"

    with patch("backend.ssh.server._AUTH_DELAY_MIN", 0.0), \
         patch("backend.ssh.server._AUTH_DELAY_MAX", 0.01), \
         caplog.at_level(logging.WARNING, logger="honeypot.ssh"):
        success = await srv.validate_password("root", "ExtremelySecretP@ssw0rd!")
        assert success is True

    # Plaintext password must NOT appear in logs
    assert "ExtremelySecretP@ssw0rd!" not in caplog.text
    # Redacted placeholder must appear
    assert "password='***'" in caplog.text
    assert "username='root'" in caplog.text


def test_ssh_host_key_secure_permissions(tmp_path):
    """Host key file and parent directory must have restrictive permissions."""
    test_key_file = tmp_path / "subdir" / "test_host_key"
    with patch("backend.ssh.server.SSH_KEY_PATH", test_key_file):
        generated = _generate_host_key()
        assert generated.exists()
        # Verify file is readable by current user
        assert generated.stat().st_size > 0
        # On POSIX systems, verify permission bits 0600
        if os.name != "nt":
            mode = stat.S_IMODE(generated.stat().st_mode)
            assert mode == 0o600
            parent_mode = stat.S_IMODE(generated.parent.stat().st_mode)
            assert parent_mode == 0o700


def test_docker_compose_security_configuration():
    """Verify docker-compose restrictions: localhost bindings, volume paths, matching env vars."""
    compose_path = Path("docker-compose.yml")
    assert compose_path.exists()

    with open(compose_path, "r", encoding="utf-8") as f:
        compose = yaml.safe_load(f)

    services = compose.get("services", {})
    backend = services.get("backend", {})
    frontend = services.get("frontend", {})

    # Check port bindings are restricted to 127.0.0.1
    for port in backend.get("ports", []):
        assert port.startswith("127.0.0.1:"), f"Backend port {port} is not bound to 127.0.0.1"

    for port in frontend.get("ports", []):
        assert port.startswith("127.0.0.1:"), f"Frontend port {port} is not bound to 127.0.0.1"

    # Check SQLite persistence path in backend env
    backend_env = backend.get("environment", [])
    has_db_url = any("DATABASE_URL=sqlite+aiosqlite:////app/data/" in env for env in backend_env)
    assert has_db_url, "Backend DATABASE_URL is not configured for /app/data volume persistence"

    # Check frontend has BACKEND_API_URL or matching BACKEND_URL
    frontend_env = frontend.get("environment", [])
    has_backend_api_url = any("BACKEND_API_URL=" in env for env in frontend_env)
    assert has_backend_api_url, "Frontend is missing BACKEND_API_URL in docker-compose.yml"
