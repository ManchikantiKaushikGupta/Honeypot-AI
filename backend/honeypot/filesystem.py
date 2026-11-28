from typing import Dict, Optional, List, Any
import copy
import json
from datetime import datetime


class FSNode:
    """Represents a virtual file or directory in the simulated filesystem."""
    def __init__(
        self,
        name: str,
        is_directory: bool = False,
        content: str = "",
        owner: str = "root",
        group: str = "root",
        permissions: str = "rw-r--r--",
        modified_at: Optional[str] = None
    ):
        self.name = name
        self.is_directory = is_directory
        self.content = content
        self.owner = owner
        self.group = group
        self.permissions = permissions if not is_directory else (permissions or "rwxr-xr-x")
        self.modified_at = modified_at or datetime.now().strftime("%b %d %H:%M")
        self.children: Dict[str, "FSNode"] = {} if is_directory else {}

    def to_ls_entry(self) -> str:
        prefix = "d" if self.is_directory else "-"
        size = len(self.content) if not self.is_directory else 4096
        return f"{prefix}{self.permissions} 1 {self.owner} {self.group} {size:>6} {self.modified_at} {self.name}"

    def to_dict(self) -> Dict[str, Any]:
        """Serializes FSNode to dictionary."""
        return {
            "name": self.name,
            "is_directory": self.is_directory,
            "content": self.content,
            "owner": self.owner,
            "group": self.group,
            "permissions": self.permissions,
            "modified_at": self.modified_at,
            "children": {k: v.to_dict() for k, v in self.children.items()}
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FSNode":
        """Deserializes FSNode from dictionary."""
        node = cls(
            name=data["name"],
            is_directory=data.get("is_directory", False),
            content=data.get("content", ""),
            owner=data.get("owner", "root"),
            group=data.get("group", "root"),
            permissions=data.get("permissions", "rw-r--r--"),
            modified_at=data.get("modified_at")
        )
        for child_name, child_data in data.get("children", {}).items():
            node.children[child_name] = cls.from_dict(child_data)
        return node


class VirtualFileSystem:
    """
    Pure Python in-memory Linux filesystem simulator.
    Completely isolated - strictly no interaction with host OS.
    """
    def __init__(self, default_user: str = "admin"):
        self.default_user = default_user
        self.root = FSNode("", is_directory=True, owner="root", group="root")
        self._dirty: bool = True
        self._initialize_default_tree()

    def to_dict(self) -> Dict[str, Any]:
        """Serializes VirtualFileSystem to a dictionary."""
        return {
            "default_user": self.default_user,
            "root": self.root.to_dict()
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VirtualFileSystem":
        """Deserializes VirtualFileSystem from a dictionary."""
        fs = cls.__new__(cls)
        fs.default_user = data.get("default_user", "admin")
        fs._dirty = False
        if "root" in data and isinstance(data["root"], dict):
            fs.root = FSNode.from_dict(data["root"])
        else:
            fs.root = FSNode("", is_directory=True, owner="root", group="root")
            fs._dirty = True
            fs._initialize_default_tree()
        return fs

    def to_json(self) -> str:
        """Serializes VirtualFileSystem to a JSON string."""
        self._dirty = False
        return json.dumps(self.to_dict())

    def consume_dirty_json(self) -> Optional[str]:
        """Returns serialized JSON only if the virtual filesystem changed since last persistence."""
        if not getattr(self, "_dirty", True):
            return None
        return self.to_json()

    @classmethod
    def from_json(cls, json_str: str) -> "VirtualFileSystem":
        """Deserializes VirtualFileSystem from a JSON string."""
        return cls.from_dict(json.loads(json_str))

    def _initialize_default_tree(self):
        """Construct realistic default Linux directories and honey files."""
        # /bin, /etc, /var, /home, /tmp, /usr, /root
        self.mkdir_p("/bin")
        self.mkdir_p("/usr/bin")
        self.mkdir_p("/var/log")
        self.mkdir_p(f"/home/{self.default_user}")
        self.mkdir_p("/tmp")
        self.mkdir_p("/etc")

        # /etc files
        self.write_file(
            "/etc/passwd",
            (
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                f"{self.default_user}:x:1000:1000:{self.default_user}:/home/{self.default_user}:/bin/bash\n"
                "sshd:x:107:65534::/run/sshd:/usr/sbin/nologin\n"
            ),
            owner="root",
            group="root",
            permissions="rw-r--r--"
        )
        self.write_file(
            "/etc/shadow",
            (
                "root:$6$rounds=4096$salt$encryptedrootpass:19700:0:99999:7:::\n"
                "daemon:*:19700:0:99999:7:::\n"
                f"{self.default_user}:$6$rounds=4096$salt$encrypteduserpass:19700:0:99999:7:::\n"
            ),
            owner="root",
            group="shadow",
            permissions="rw-r-----"
        )
        self.write_file(
            "/etc/hostname",
            "ubuntu\n",
            owner="root",
            group="root"
        )
        self.write_file(
            "/etc/os-release",
            (
                'NAME="Ubuntu"\n'
                'VERSION="22.04.4 LTS (Jammy Jellyfish)"\n'
                'ID=ubuntu\n'
                'ID_LIKE=debian\n'
                'PRETTY_NAME="Ubuntu 22.04.4 LTS"\n'
                'VERSION_ID="22.04"\n'
            ),
            owner="root",
            group="root"
        )

        # /var/log/auth.log honey log
        self.write_file(
            "/var/log/auth.log",
            (
                "Oct 30 08:12:01 ubuntu systemd: pam_unix(systemd-user:session): session opened for user admin(uid=1000)\n"
                "Oct 30 09:22:15 ubuntu sshd[1422]: Accepted password for admin from 192.168.1.105 port 54222 ssh2\n"
            ),
            owner="root",
            group="adm"
        )

        # /home/admin honey files
        user_home = f"/home/{self.default_user}"
        self.write_file(
            f"{user_home}/backup.sh",
            (
                "#!/bin/bash\n"
                "# Automated daily backup script\n"
                "tar -czf /tmp/backup_$(date +%Y%m%d).tar.gz /home/admin/config\n"
                "echo 'Backup completed successfully.'\n"
            ),
            owner=self.default_user,
            group=self.default_user,
            permissions="rwxr-xr-x"
        )
        self.mkdir_p(f"{user_home}/config")
        self.write_file(
            f"{user_home}/config/db.conf",
            (
                "[database]\n"
                "host = 127.0.0.1\n"
                "port = 5432\n"
                "user = dbadmin\n"
                "password = Password123!\n"
                "database = production\n"
            ),
            owner=self.default_user,
            group=self.default_user,
            permissions="rw-------"
        )
        self.mkdir_p(f"{user_home}/logs")
        self.write_file(
            f"{user_home}/logs/app.log",
            (
                "[INFO] Server started on port 8080\n"
                "[INFO] Database connection established\n"
                "[WARN] High memory usage detected: 82%\n"
            ),
            owner=self.default_user,
            group=self.default_user
        )

    def _normalize_path(self, path: str, cwd: str) -> List[str]:
        """Resolves relative and absolute paths into canonical list of segments."""
        if not path:
            target = cwd
        elif path.startswith("/"):
            target = path
        elif path.startswith("~"):
            target = path.replace("~", f"/home/{self.default_user}", 1)
        else:
            target = f"{cwd.rstrip('/')}/{path}"

        parts = []
        for segment in target.split("/"):
            if not segment or segment == ".":
                continue
            if segment == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(segment)
        return parts

    def resolve_path_string(self, path: str, cwd: str) -> str:
        parts = self._normalize_path(path, cwd)
        return "/" + "/".join(parts)

    def get_node(self, path: str, cwd: str = "/") -> Optional[FSNode]:
        parts = self._normalize_path(path, cwd)
        current = self.root
        for part in parts:
            if not current.is_directory or part not in current.children:
                return None
            current = current.children[part]
        return current

    def mkdir_p(self, path: str, cwd: str = "/", owner: str = "root", group: str = "root") -> bool:
        parts = self._normalize_path(path, cwd)
        current = self.root
        for part in parts:
            if part not in current.children:
                current.children[part] = FSNode(part, is_directory=True, owner=owner, group=group)
                self._dirty = True
            current = current.children[part]
            if not current.is_directory:
                return False
        return True

    def write_file(
        self,
        path: str,
        content: str,
        cwd: str = "/",
        owner: str = "root",
        group: str = "root",
        permissions: str = "rw-r--r--"
    ) -> bool:
        parts = self._normalize_path(path, cwd)
        if not parts:
            return False
        parent_parts = parts[:-1]
        file_name = parts[-1]

        current = self.root
        for part in parent_parts:
            if part not in current.children:
                current.children[part] = FSNode(part, is_directory=True, owner=owner, group=group)
            current = current.children[part]
            if not current.is_directory:
                return False

        current.children[file_name] = FSNode(
            file_name,
            is_directory=False,
            content=content,
            owner=owner,
            group=group,
            permissions=permissions
        )
        self._dirty = True
        return True

    def read_file(self, path: str, cwd: str = "/") -> Optional[str]:
        node = self.get_node(path, cwd)
        if node and not node.is_directory:
            return node.content
        return None

    def list_dir(self, path: str, cwd: str = "/") -> Optional[Dict[str, FSNode]]:
        node = self.get_node(path, cwd)
        if node and node.is_directory:
            return node.children
        return None

