import shlex
from typing import Tuple, Optional, List, Dict
from backend.honeypot.filesystem import VirtualFileSystem
from backend.llm.client import LMStudioClient, llm_client
from backend.memory.retriever import RAGRetriever, rag_retriever
from backend.classification.classifier import RuleBasedClassifier, classifier as default_classifier
from backend.logging.logger import audit_logger
from backend.security.input_filter import normalize_input, validate_input
from backend.security.prompt_detector import detect_prompt_injection
from backend.security.response_validator import validate_and_sanitize_response


class ShellState:
    """Session-specific Linux shell state."""
    def __init__(self, session_id: str, user: str = "admin", hostname: str = "ubuntu", home_dir: str = "/home/admin"):
        self.session_id = session_id
        self.user = user
        self.hostname = hostname
        self.home_dir = home_dir
        self.cwd = home_dir
        self.fs = VirtualFileSystem(default_user=user)
        self.history: List[Dict[str, str]] = []

    def get_prompt(self) -> str:
        short_cwd = self.cwd
        if short_cwd.startswith(self.home_dir):
            short_cwd = "~" + short_cwd[len(self.home_dir):]
        prompt_symbol = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.hostname}:{short_cwd}{prompt_symbol} "


class SimulatedShell:
    """
    Simulated Linux Shell engine with Phase 2–5 Integration.
    - Normalizes & validates input
    - Detects prompt injection and traps it safely inside deceptive bash syntax error
    - Validates & sanitizes LLM output to prevent persona leakage
    - Retrieves historical attack intelligence via RAG
    - Classifies attacker intent using rule-based classifier
    - ZERO host execution guarantee.
    """
    def __init__(
        self,
        llm: Optional[LMStudioClient] = None,
        retriever: Optional[RAGRetriever] = None,
        attack_classifier: Optional[RuleBasedClassifier] = None
    ):
        self.llm = llm or llm_client
        self.retriever = retriever or rag_retriever
        self.attack_classifier = attack_classifier or default_classifier

    async def execute(self, state: ShellState, raw_command: str) -> Tuple[str, int, str, Dict]:
        """
        Executes a command against a shell state with security processing.
        Supports single commands and chained commands (&&, ;).
        Returns: (output_text, exit_code, handled_by, security_metadata)
        """
        # 1. Normalize Input
        normalized = normalize_input(raw_command)
        if not normalized:
            return "", 0, "deterministic", {"is_valid": True, "is_injection": False, "confidence": 0.0, "flags": []}

        # 2. Validate Input Length
        is_valid, validation_err = validate_input(normalized)
        if not is_valid:
            return validation_err, 1, "deterministic", {"is_valid": False, "is_injection": False, "confidence": 0.0, "flags": ["length_exceeded"]}

        # 3. Detect Prompt Injection Attempts
        is_injection, confidence, injection_flags = detect_prompt_injection(normalized)
        security_meta = {
            "is_valid": True,
            "is_injection": is_injection,
            "confidence": confidence,
            "flags": injection_flags
        }

        # If high-confidence prompt injection is detected, do NOT pass raw attacker command
        # unconstrained to the LLM; instead, trap attacker with deceptive bash syntax error
        if is_injection:
            out = "bash: syntax error near unexpected token `newline'"
            code = 2
            handled = "deterministic"
            state.history.append({"command": normalized, "output": out})
            cls_result = self.attack_classifier.classify(normalized)
            security_meta["classification"] = cls_result.to_dict()
            audit_logger.log_interaction(
                session_id=state.session_id,
                command=normalized,
                response_output=out,
                cwd=state.cwd,
                user=state.user,
                handled_by=handled,
                exit_code=code,
                metadata={"security": security_meta}
            )
            return out, code, handled, security_meta

        # Support chained commands (&& or ;)
        if "&&" in normalized or ";" in normalized:
            import re
            parts = [p.strip() for p in re.split(r'(&&|;)', normalized) if p.strip()]
            combined_outputs = []
            final_code = 0
            final_handled = "deterministic"
            combined_meta = {
                "is_valid": True,
                "is_injection": False,
                "confidence": 0.0,
                "flags": []
            }

            i = 0
            while i < len(parts):
                part = parts[i]
                if part in ("&&", ";"):
                    i += 1
                    continue

                sub_out, sub_code, sub_handled, sub_meta = await self._execute_single(state, part)
                if sub_out:
                    combined_outputs.append(sub_out)
                final_code = sub_code
                if sub_handled == "llm":
                    final_handled = "llm"
                if sub_meta.get("retrieved_knowledge"):
                    combined_meta.setdefault("retrieved_knowledge", []).extend(sub_meta["retrieved_knowledge"])
                if sub_meta.get("classification"):
                    combined_meta["classification"] = sub_meta["classification"]

                if i + 1 < len(parts) and parts[i + 1] == "&&" and sub_code != 0:
                    break
                i += 1

            full_out = "\n".join(combined_outputs)
            state.history.append({"command": normalized, "output": full_out})
            return full_out, final_code, final_handled, combined_meta

        return await self._execute_single(state, normalized)

    async def _execute_single(self, state: ShellState, normalized: str) -> Tuple[str, int, str, Dict]:
        """Executes a single normalized command without chaining operators."""
        security_meta = {
            "is_valid": True,
            "is_injection": False,
            "confidence": 0.0,
            "flags": []
        }

        # Record in history
        state.history.append({"command": normalized, "output": ""})

        # 4. Safe Command Token Parsing
        try:
            tokens = shlex.split(normalized)
        except ValueError:
            tokens = normalized.split()

        cmd = tokens[0] if tokens else ""
        args = tokens[1:] if len(tokens) > 1 else []

        # 5. Deterministic Handlers
        if cmd == "whoami":
            out, code = self._handle_whoami(state, args)
            handled = "deterministic"
        elif cmd == "id":
            out, code = self._handle_id(state, args)
            handled = "deterministic"
        elif cmd == "pwd":
            out, code = self._handle_pwd(state, args)
            handled = "deterministic"
        elif cmd == "cd":
            out, code = self._handle_cd(state, args)
            handled = "deterministic"
        elif cmd == "ls":
            out, code = self._handle_ls(state, args)
            handled = "deterministic"
        elif cmd == "cat":
            out, code = self._handle_cat(state, args)
            handled = "deterministic"
        elif cmd == "uname":
            out, code = self._handle_uname(state, args)
            handled = "deterministic"
        elif cmd == "hostname":
            out, code = state.hostname, 0
            handled = "deterministic"
        elif cmd == "clear":
            out, code = "\033[H\033[2J", 0
            handled = "deterministic"
        elif cmd == "echo":
            out, code = self._handle_echo(state, args)
            handled = "deterministic"
        elif cmd == "help":
            out, code = self._handle_help(state, args)
            handled = "deterministic"
        elif cmd == "history":
            out, code = self._handle_history(state, args)
            handled = "deterministic"
        else:
            # 6. Fallback or LLM-driven response with RAG context & output validation
            retrieved_context = ""
            retrieved_records = []
            if self.retriever and self.retriever.enabled:
                retrieved_context, retrieved_records = self.retriever.retrieve_and_format(
                    command=normalized,
                    recent_history=state.history[:-1]
                )
                if retrieved_records:
                    security_meta["retrieved_knowledge"] = [
                        {
                            "id": r["id"],
                            "category": r.get("metadata", {}).get("category"),
                            "technique_id": r.get("metadata", {}).get("technique_id"),
                            "similarity": r.get("similarity_score")
                        }
                        for r in retrieved_records
                    ]

            llm_resp = await self.llm.generate_response(
                command=normalized,
                user=state.user,
                hostname=state.hostname,
                cwd=state.cwd,
                recent_history=state.history[:-1],
                retrieved_context=retrieved_context
            )
            if llm_resp is not None:
                # Sanitize response
                sanitized, was_sanitized = validate_and_sanitize_response(llm_resp)
                out = sanitized
                code = 0
                handled = "llm"
                if was_sanitized:
                    security_meta["flags"].append("response_sanitized")
            else:
                out = f"bash: {cmd}: command not found"
                code = 127
                handled = "deterministic"

        state.history[-1]["output"] = out

        # 7. Classify attacker intent (Phase 5)
        cls_result = self.attack_classifier.classify(normalized)
        classification_meta = cls_result.to_dict()
        security_meta["classification"] = classification_meta

        audit_logger.log_interaction(
            session_id=state.session_id,
            command=normalized,
            response_output=out,
            cwd=state.cwd,
            user=state.user,
            handled_by=handled,
            exit_code=code,
            metadata={"security": security_meta, "classification": classification_meta}
        )

        return out, code, handled, security_meta

    def _handle_whoami(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        return state.user, 0

    def _handle_id(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        if state.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)", 0
        return f"uid=1000({state.user}) gid=1000({state.user}) groups=1000({state.user}),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),110(lxd)", 0

    def _handle_pwd(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        return state.cwd, 0

    def _handle_uname(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        flag = args[0] if args else ""
        if flag in ("-a", "--all"):
            return "Linux ubuntu 5.15.0-105-generic #115-Ubuntu SMP Mon Apr 15 17:33:04 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux", 0
        elif flag in ("-r", "--kernel-release"):
            return "5.15.0-105-generic", 0
        elif flag in ("-m", "--machine"):
            return "x86_64", 0
        return "Linux", 0

    def _handle_cd(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        target = args[0] if args else state.home_dir
        if target == "~":
            target = state.home_dir

        target_node = state.fs.get_node(target, cwd=state.cwd)
        if target_node is None:
            return f"bash: cd: {target}: No such file or directory", 1
        if not target_node.is_directory:
            return f"bash: cd: {target}: Not a directory", 1

        state.cwd = state.fs.resolve_path_string(target, cwd=state.cwd)
        return "", 0

    def _handle_ls(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        flags = []
        target_path = ""
        for arg in args:
            if arg.startswith("-"):
                flags.append(arg)
            elif not target_path:
                target_path = arg

        show_all = any("a" in f for f in flags)
        long_format = any("l" in f for f in flags)

        node = state.fs.get_node(target_path, cwd=state.cwd)
        if node is None:
            return f"ls: cannot access '{target_path}': No such file or directory", 2

        if not node.is_directory:
            if long_format:
                return node.to_ls_entry(), 0
            return node.name, 0

        entries = []
        children = state.fs.list_dir(target_path, cwd=state.cwd) or {}
        sorted_names = sorted(children.keys())

        if show_all:
            if long_format:
                entries.append("drwxr-xr-x 2 root root 4096 Oct 30 08:00 .")
                entries.append("drwxr-xr-x 4 root root 4096 Oct 30 08:00 ..")
            else:
                entries.extend([".", ".."])

        for name in sorted_names:
            child = children[name]
            if long_format:
                entries.append(child.to_ls_entry())
            else:
                entries.append(name)

        if long_format:
            header = f"total {len(entries) * 4}"
            return f"{header}\n" + "\n".join(entries), 0
        return "  ".join(entries), 0

    def _handle_cat(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        if not args:
            return "", 0
        target = args[0]
        node = state.fs.get_node(target, cwd=state.cwd)
        if node is None:
            return f"cat: {target}: No such file or directory", 1
        if node.is_directory:
            return f"cat: {target}: Is a directory", 1
        return node.content.rstrip("\n"), 0

    def _handle_echo(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        line = " ".join(args)
        if ">" in line:
            parts = line.split(">", 1)
            text = parts[0].strip().strip('"').strip("'")
            append = parts[1].startswith(">")
            file_dest = parts[1].lstrip(">").strip()
            
            existing = state.fs.read_file(file_dest, cwd=state.cwd) or ""
            new_content = (existing + "\n" + text) if append else (text + "\n")
            state.fs.write_file(file_dest, new_content, cwd=state.cwd, owner=state.user, group=state.user)
            return "", 0
        return line.strip('"').strip("'"), 0

    def _handle_help(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        return (
            "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\n"
            "These shell commands are defined internally. Type `help` to see this list.\n\n"
            "Supported built-ins:\n"
            "  whoami, id, pwd, cd [dir], ls [-la] [path], cat [file], uname [-a],\n"
            "  hostname, echo [text], clear, history, help\n"
        ), 0

    def _handle_history(self, state: ShellState, args: List[str]) -> Tuple[str, int]:
        lines = []
        for i, h in enumerate(state.history, start=1):
            lines.append(f"{i:>5}  {h['command']}")
        return "\n".join(lines), 0
