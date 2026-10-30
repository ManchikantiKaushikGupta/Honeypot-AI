import pytest
from backend.honeypot.filesystem import VirtualFileSystem


def test_vfs_initial_structure(vfs: VirtualFileSystem):
    assert vfs.get_node("/etc/passwd") is not None
    assert vfs.get_node("/home/admin") is not None
    assert vfs.get_node("/home/admin/config/db.conf") is not None
    assert vfs.get_node("/var/log/auth.log") is not None


def test_vfs_read_file(vfs: VirtualFileSystem):
    content = vfs.read_file("/etc/hostname")
    assert content is not None
    assert "ubuntu" in content

    passwd = vfs.read_file("/etc/passwd")
    assert passwd is not None
    assert "admin:x:1000:1000" in passwd
    assert "root:x:0:0" in passwd


def test_vfs_directory_resolution(vfs: VirtualFileSystem):
    node = vfs.get_node("config", cwd="/home/admin")
    assert node is not None
    assert node.is_directory

    node_parent = vfs.get_node("..", cwd="/home/admin")
    assert node_parent is not None
    assert node_parent.is_directory


def test_vfs_write_and_read(vfs: VirtualFileSystem):
    success = vfs.write_file("test.txt", "hello world", cwd="/tmp")
    assert success is True

    read_back = vfs.read_file("/tmp/test.txt")
    assert read_back == "hello world"


def test_vfs_path_traversal_safety(vfs: VirtualFileSystem):
    # Attempting to go above root should stay clamped at root
    resolved = vfs.resolve_path_string("../../../etc/passwd", cwd="/home/admin")
    assert resolved == "/etc/passwd"

    resolved_root = vfs.resolve_path_string("../../../../../..", cwd="/home/admin")
    assert resolved_root == "/"

