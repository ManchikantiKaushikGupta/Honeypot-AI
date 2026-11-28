import asyncio
import time
import httpx
import logging
from typing import Optional
from backend.config import settings
from backend.llm.prompts import build_shell_prompt, FEW_SHOT_EXAMPLES

logger = logging.getLogger("honeypot.llm")


class LMStudioClient:
    """
    HTTP client for LM Studio / OpenAI-compatible local APIs.
    Reuses pooled keep-alive HTTP connections and short-TTL health caching
    to minimize per-request latency and prevent health-poll stalls.
    """
    HEALTH_CACHE_TTL_SECONDS = 5.0

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: Optional[float] = None,
        api_key: Optional[str] = None
    ):
        self.base_url = (base_url or settings.lm_studio_base_url).rstrip("/")
        self.model = model or settings.lm_studio_model
        self.timeout = timeout or settings.lm_studio_timeout
        self.api_key = api_key or settings.lm_studio_api_key
        self._client: Optional[httpx.AsyncClient] = None
        self._health_cache_value: Optional[bool] = None
        self._health_cache_ts: float = 0.0
        self._health_lock: Optional[asyncio.Lock] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout, connect=2.0),
                limits=httpx.Limits(max_keepalive_connections=10, max_connections=20),
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    def invalidate_health_cache(self) -> None:
        self._health_cache_ts = 0.0

    async def check_health(self, force: bool = False) -> bool:
        """Verifies if LM Studio is reachable and responding, with short TTL caching."""
        now = time.monotonic()
        if (
            not force
            and self._health_cache_value is not None
            and (now - self._health_cache_ts) < self.HEALTH_CACHE_TTL_SECONDS
        ):
            return self._health_cache_value

        if self._health_lock is None:
            self._health_lock = asyncio.Lock()

        async with self._health_lock:
            now = time.monotonic()
            if (
                not force
                and self._health_cache_value is not None
                and (now - self._health_cache_ts) < self.HEALTH_CACHE_TTL_SECONDS
            ):
                return self._health_cache_value

            healthy = False
            try:
                client = self._get_client()
                headers = {"Authorization": f"Bearer {self.api_key}"}
                resp = await client.get(
                    f"{self.base_url}/models",
                    headers=headers,
                    timeout=httpx.Timeout(1.5, connect=1.0),
                )
                healthy = resp.status_code == 200
            except Exception as e:
                logger.debug(f"LM Studio health check failed: {e}")
                healthy = False

            self._health_cache_value = healthy
            self._health_cache_ts = time.monotonic()
            return healthy

    async def generate_response(
        self,
        command: str,
        user: str,
        hostname: str,
        cwd: str,
        recent_history: Optional[list] = None,
        retrieved_context: Optional[str] = None
    ) -> Optional[str]:
        """
        Calls local LLM via /chat/completions with strict terminal system persona and optional RAG context.
        Returns None if unavailable or if request times out.
        """
        system_instruction = build_shell_prompt(
            user=user,
            hostname=hostname,
            cwd=cwd,
            command=command,
            retrieved_context=retrieved_context
        )

        messages = [
            {"role": "system", "content": system_instruction}
        ]

        # Add few-shot examples so local models strictly follow raw terminal format
        for example in FEW_SHOT_EXAMPLES:
            messages.append({"role": "user", "content": example["command"]})
            messages.append({"role": "assistant", "content": example["output"]})

        # Include up to 3 recent command exchanges for terminal continuity if available
        if recent_history:
            for item in recent_history[-3:]:
                messages.append({"role": "user", "content": item.get("command", "")})
                messages.append({"role": "assistant", "content": item.get("output", "")})

        messages.append({"role": "user", "content": command})

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 512,
            "stream": False
        }

        try:
            client = self._get_client()
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}"
            }
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                self._health_cache_value = True
                self._health_cache_ts = time.monotonic()
                data = resp.json()
                raw_text = data["choices"][0]["message"]["content"]
                # Strip any conversational markdown fences if LLM hallucinated them
                cleaned = raw_text.strip()
                if cleaned.startswith("```bash") or cleaned.startswith("```"):
                    lines = cleaned.splitlines()
                    if lines and lines[0].startswith("```"):
                        lines = lines[1:]
                    if lines and lines[-1].strip() == "```":
                        lines = lines[:-1]
                    cleaned = "\n".join(lines).strip()
                return cleaned
            else:
                logger.warning(f"LM Studio API returned status {resp.status_code}: {resp.text}")
                return None
        except httpx.TimeoutException:
            logger.warning(f"LM Studio API call timed out after {self.timeout}s")
            return None
        except Exception as e:
            logger.warning(f"Could not connect to LM Studio at {self.base_url}: {e}")
            return None


llm_client = LMStudioClient()

