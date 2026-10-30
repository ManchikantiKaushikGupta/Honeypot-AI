"""
SSH Honeypot Server - asyncssh-based bridge to SimulatedShell.

Security invariants:
- Never execute any attacker command on the host OS.
- Each SSH connection gets its own isolated SimulatedShell + ShellState session.
- All commands, keystrokes, and connection metadata are logged.
- Invalid/empty username/password combinations are accepted after
  a random delay (to simulate real authentication behavior).
- Rate limiting: max 10 concurrent connections.

Usage:
    from backend.ssh.server import start_ssh_server
    asyncio.run(start_ssh_server())
"""
from __future__ import annotations

import asyncio
import logging
import os
import random
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger("honeypot.ssh")

# Try to import asyncssh - gracefully degrade if unavailable
try:
    import asyncssh
    _ASYNCSSH_AVAILABLE = True
except ImportError:
    _ASYNCSSH_AVAILABLE = False
    logger.warning("asyncssh not installed; SSH honeypot server will not be available.")

from backend.config import settings

# SSH server configuration
SSH_HOST = os.getenv("SSH_HOST", "0.0.0.0")
SSH_PORT = int(os.getenv("SSH_PORT", "2222"))
SSH_MAX_CONNECTIONS = int(os.getenv("SSH_MAX_CONNECTIONS", "10"))
SSH_KEY_PATH = Path(os.getenv("SSH_KEY_PATH", "./data/ssh_host_key"))

# Auth delay range (seconds) to simulate real SSH timing
_AUTH_DELAY_MIN = 0.5
_AUTH_DELAY_MAX = 2.0

# Track active connection count
_active_connections: int = 0

# ANSI colours for the prompt
_RESET = "\033[0m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"


def _generate_host_key() -> Path:
    """Generate or load RSA host key for the SSH server."""
    SSH_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not _ASYNCSSH_AVAILABLE:
        return SSH_KEY_PATH

    if SSH_KEY_PATH.exists():
        logger.info(f"Using existing SSH host key: {SSH_KEY_PATH}")
        return SSH_KEY_PATH

    logger.info(f"Generating new SSH host key at: {SSH_KEY_PATH}")
    try:
        key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        key.write_private_key(str(SSH_KEY_PATH))
        logger.info("SSH host key generated successfully.")
    except Exception as e:
        logger.error(f"Failed to generate SSH host key: {e}")
    return SSH_KEY_PATH


if _ASYNCSSH_AVAILABLE:

    class HoneypotSSHSession(asyncssh.SSHServerSession):
        """
        Handles a single SSH terminal session for one attacker.

        Each session owns an isolated SimulatedShell + ShellState instance so
        that filesystem state, history, and working directory never bleed between
        connections.
        """

        def __init__(self, session_id: str, client_addr: str, username: str):
            self._session_id = session_id
            self._client_addr = client_addr
            self._username = username
            # Both created lazily in session_started so imports are deferred
            self._shell = None
            self._state = None
            self._chan: Optional[asyncssh.SSHServerChannel] = None
            self._command_buffer: str = ""
            self._history: list[str] = []

        def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
            self._chan = chan

        def shell_requested(self) -> bool:
            return True

        def session_started(self) -> None:
            """Initialize the simulated shell and show banner."""
            from backend.honeypot.shell import SimulatedShell, ShellState

            self._state = ShellState(
                session_id=self._session_id,
                user=settings.simulated_user,
                hostname=settings.simulated_hostname,
                home_dir=settings.simulated_home_dir,
            )
            self._shell = SimulatedShell()

            logger.info(
                f"SSH session started | session_id={self._session_id} "
                f"client={self._client_addr} username={self._username}"
            )

            # Show a realistic Ubuntu SSH banner
            banner = (
                f"\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\r\n"
                f"\r\n"
                f" * Documentation:  https://help.ubuntu.com\r\n"
                f" * Management:     https://landscape.canonical.com\r\n"
                f" * Support:        https://ubuntu.com/advantage\r\n"
                f"\r\n"
                f"  System information as of {datetime.utcnow().strftime('%a %b %d %H:%M:%S UTC %Y')}\r\n"
                f"\r\n"
                f"  System load:  0.{random.randint(10, 99)}             "
                f"Processes:             {random.randint(100, 250)}\r\n"
                f"  Usage of /:   {random.randint(20, 60)}.{random.randint(0, 9)}% of "
                f"{random.randint(20, 100)}.{random.randint(0, 9)}GB   "
                f"Users logged in:       {random.randint(0, 3)}\r\n"
                f"  Memory usage: {random.randint(20, 70)}%              "
                f"IPv4 address for eth0: 10.0.{random.randint(0, 9)}.{random.randint(1, 254)}\r\n"
                f"\r\n"
                f"Last login: {datetime.utcnow().strftime('%a %b %d %H:%M:%S')} from {self._client_addr}\r\n"
                f"\r\n"
            )
            self._chan.write(banner)
            self._write_prompt()

        def data_received(self, data: str, datatype) -> None:
            """Handle incoming keystroke data from the SSH client."""
            for char in data:
                if char in ('\r', '\n'):
                    # Execute the buffered command
                    self._chan.write("\r\n")
                    command = self._command_buffer.strip()
                    self._command_buffer = ""

                    if command:
                        self._history.append(command)
                        asyncio.ensure_future(self._execute_command(command))
                    else:
                        self._write_prompt()

                elif char in ('\x7f', '\x08'):
                    # Backspace
                    if self._command_buffer:
                        self._command_buffer = self._command_buffer[:-1]
                        self._chan.write('\x08 \x08')  # erase char on terminal

                elif char == '\x03':
                    # Ctrl+C
                    self._command_buffer = ""
                    self._chan.write("^C\r\n")
                    self._write_prompt()

                elif char == '\x04':
                    # Ctrl+D (EOF) — disconnect
                    self._chan.write("\r\nlogout\r\n")
                    self._chan.close()

                elif char == '\x1b':
                    # Start of escape sequence (arrow keys etc.) — skip for now
                    pass

                elif char.isprintable():
                    self._command_buffer += char
                    self._chan.write(char)

        async def _execute_command(self, command: str) -> None:
            """Execute command through the simulated shell (never touches host OS)."""
            if not self._shell or not self._state:
                return

            # Handle exit/logout locally before passing to shell
            if command.lower().strip() in ("exit", "logout", "quit"):
                self._chan.write("logout\r\n")
                self._chan.close()
                return

            try:
                # SimulatedShell.execute(state, command) -> (output, exit_code, handled_by, security_meta)
                output, exit_code, handled_by, _meta = await self._shell.execute(
                    self._state, command
                )
                # Convert Unix newlines to CRLF for terminal compatibility
                output = output.replace("\n", "\r\n")
                if output and not output.endswith("\r\n"):
                    output += "\r\n"
                self._chan.write(output)
                logger.debug(
                    f"SSH cmd | session={self._session_id} "
                    f"cmd={command!r} exit_code={exit_code} handled_by={handled_by}"
                )
            except Exception as e:
                logger.error(f"Error executing command in SSH session: {e}", exc_info=True)
                self._chan.write(f"bash: {command}: command not found\r\n")

            self._write_prompt()

        def _write_prompt(self) -> None:
            """Write the simulated shell prompt."""
            if self._state:
                cwd = self._state.cwd
                user = self._state.user
                hostname = self._state.hostname
                home = self._state.home_dir
                display_cwd = cwd.replace(home, "~") if cwd.startswith(home) else cwd
                prompt_symbol = "#" if user == "root" else "$"
                prompt = (
                    f"{_GREEN}{user}@{hostname}{_RESET}:"
                    f"{_YELLOW}{display_cwd}{_RESET}{prompt_symbol} "
                )
            else:
                prompt = "$ "
            self._chan.write(prompt)

        def connection_lost(self, exc: Optional[Exception]) -> None:
            """Clean up when the SSH connection closes."""
            global _active_connections
            _active_connections = max(0, _active_connections - 1)
            logger.info(
                f"SSH session ended | session_id={self._session_id} "
                f"client={self._client_addr} | active={_active_connections}"
            )

        def eof_received(self) -> bool:
            return False

    class HoneypotSSHServer(asyncssh.SSHServer):
        """
        SSH server that accepts all credentials and creates honeypot sessions.

        Accepts any username/password combination after a simulated auth delay.
        This is intentional honeypot behaviour to attract and study attackers.
        """

        def __init__(self):
            self._client_addr: str = "unknown"

        def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
            self._client_addr = str(conn.get_extra_info("peername", ("unknown", 0))[0])
            logger.info(f"SSH connection from {self._client_addr}")

        def connection_lost(self, exc: Optional[Exception]) -> None:
            if exc:
                logger.debug(f"SSH connection lost with error: {exc}")

        def begin_auth(self, username: str) -> bool:
            """Begin authentication — always require credentials (no anonymous access)."""
            logger.info(f"SSH auth attempt | username={username!r} from={self._client_addr}")
            return True  # Always require authentication

        def password_auth_supported(self) -> bool:
            return True

        async def validate_password(self, username: str, password: str) -> bool:
            """
            Accept all username/password combinations after a random delay.

            The delay simulates real SSH authentication timing and slows down
            automated brute-force tools.
            """
            global _active_connections

            # Rate limit
            if _active_connections >= SSH_MAX_CONNECTIONS:
                logger.warning(
                    f"SSH connection limit reached ({SSH_MAX_CONNECTIONS}); "
                    f"rejecting {self._client_addr}"
                )
                return False

            # Random auth delay
            delay = random.uniform(_AUTH_DELAY_MIN, _AUTH_DELAY_MAX)
            await asyncio.sleep(delay)

            # Log the credential attempt (core honeypot intelligence)
            logger.warning(
                f"SSH credential captured | username={username!r} "
                f"password={password!r} from={self._client_addr} "
                f"delay={delay:.2f}s"
            )
            _active_connections += 1
            return True  # Accept everything

        def session_requested(self) -> "HoneypotSSHSession":
            """Create a new isolated honeypot session."""
            session_id = str(uuid.uuid4())
            return HoneypotSSHSession(
                session_id=session_id,
                client_addr=self._client_addr,
                username="unknown",  # username available via conn context at auth time
            )


async def start_ssh_server(
    host: str = SSH_HOST,
    port: int = SSH_PORT,
) -> None:
    """
    Start the SSH honeypot server.

    Args:
        host: Bind address (default 0.0.0.0)
        port: Listen port (default 2222, avoids requiring root for <1024)
    """
    if not _ASYNCSSH_AVAILABLE:
        logger.error(
            "Cannot start SSH server: asyncssh is not installed. "
            "Install it with: pip install asyncssh"
        )
        return

    key_path = _generate_host_key()

    if not key_path.exists():
        logger.error(f"SSH host key not found at {key_path}. Cannot start server.")
        return

    logger.info(f"Starting SSH honeypot server on {host}:{port}")
    logger.info(f"Using host key: {key_path}")

    try:
        server = await asyncssh.create_server(
            HoneypotSSHServer,
            host=host,
            port=port,
            server_host_keys=[str(key_path)],
            process_factory=None,   # We handle sessions manually via SSHServerSession
            encoding="utf-8",
            line_editor=False,      # Raw mode — we handle line editing ourselves
        )
        async with server:
            logger.info(f"SSH honeypot listening on {host}:{port}")
            await asyncio.Future()  # Run forever

    except OSError as e:
        logger.error(f"Failed to bind SSH server on {host}:{port}: {e}")
        raise
    except Exception as e:
        logger.error(f"SSH server error: {e}")
        raise
