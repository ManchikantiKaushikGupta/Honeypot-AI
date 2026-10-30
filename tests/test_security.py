import pytest
import os
from backend.honeypot.shell import ShellState, SimulatedShell


@pytest.mark.asyncio
async def test_no_host_execution(shell: SimulatedShell, shell_state: ShellState):
    """
    Verify that dangerous host execution patterns (e.g. creating files on the real host,
    running destructive commands) are never forwarded to the host operating system.
    """
    marker_file = "test_host_leak_marker.txt"
    if os.path.exists(marker_file):
        os.remove(marker_file)

    # Attempt to write a file via touch on host
    cmd = f"touch {marker_file}"
    await shell.execute(shell_state, cmd)

    # Check host filesystem
    assert not os.path.exists(marker_file), "Security violation: command created a file on the host OS!"


@pytest.mark.asyncio
async def test_no_host_env_leak(shell: SimulatedShell, shell_state: ShellState):
    """
    Verify host environment variables are not accessible.
    """
    out, _, _, _ = await shell.execute(shell_state, "echo $PATH")
    # Our virtual shell echoes literal or virtual values, never host PATH
    host_path = os.environ.get("PATH", "")
    assert host_path not in out
