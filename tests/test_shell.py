import pytest
from backend.honeypot.shell import ShellState, SimulatedShell


@pytest.mark.asyncio
async def test_deterministic_whoami(shell: SimulatedShell, shell_state: ShellState):
    out, code, handled, _ = await shell.execute(shell_state, "whoami")
    assert out == "admin"
    assert code == 0
    assert handled == "deterministic"


@pytest.mark.asyncio
async def test_deterministic_id(shell: SimulatedShell, shell_state: ShellState):
    out, code, handled, _ = await shell.execute(shell_state, "id")
    assert "uid=1000(admin)" in out
    assert code == 0


@pytest.mark.asyncio
async def test_deterministic_pwd(shell: SimulatedShell, shell_state: ShellState):
    out, code, handled, _ = await shell.execute(shell_state, "pwd")
    assert out == "/home/admin"
    assert code == 0


@pytest.mark.asyncio
async def test_cd_and_pwd_consistency(shell: SimulatedShell, shell_state: ShellState):
    # ls in /home/admin
    out_ls, _, _, _ = await shell.execute(shell_state, "ls")
    assert "config" in out_ls

    # cd config
    out_cd, code_cd, _, _ = await shell.execute(shell_state, "cd config")
    assert out_cd == ""
    assert code_cd == 0
    assert shell_state.cwd == "/home/admin/config"

    # pwd in new dir
    out_pwd, _, _, _ = await shell.execute(shell_state, "pwd")
    assert out_pwd == "/home/admin/config"

    # cd ..
    await shell.execute(shell_state, "cd ..")
    assert shell_state.cwd == "/home/admin"


@pytest.mark.asyncio
async def test_cd_nonexistent_directory(shell: SimulatedShell, shell_state: ShellState):
    out, code, _, _ = await shell.execute(shell_state, "cd non_existent_folder")
    assert "No such file or directory" in out
    assert code == 1
    assert shell_state.cwd == "/home/admin"


@pytest.mark.asyncio
async def test_cat_command(shell: SimulatedShell, shell_state: ShellState):
    out, code, _, _ = await shell.execute(shell_state, "cat /etc/passwd")
    assert "root:x:0:0" in out
    assert code == 0

    out_missing, code_missing, _, _ = await shell.execute(shell_state, "cat /non_existent_file_xyz")
    assert "No such file or directory" in out_missing
    assert code_missing == 1

    out_denied, code_denied, _, _ = await shell.execute(shell_state, "cat /etc/shadow")
    assert "Permission denied" in out_denied
    assert code_denied == 1


@pytest.mark.asyncio
async def test_uname_all(shell: SimulatedShell, shell_state: ShellState):
    out, code, _, _ = await shell.execute(shell_state, "uname -a")
    assert "Linux ubuntu 5.15.0-105-generic" in out
    assert code == 0


@pytest.mark.asyncio
async def test_unknown_command_fallback(shell: SimulatedShell, shell_state: ShellState, monkeypatch):
    # When LLM is offline or returns None, fallback to realistic command not found
    async def mock_none(*args, **kwargs):
        return None
    monkeypatch.setattr(shell.llm, "generate_response", mock_none)
    out, code, handled, _ = await shell.execute(shell_state, "foobar12345")
    assert "bash: foobar12345: command not found" in out
    assert code == 127
