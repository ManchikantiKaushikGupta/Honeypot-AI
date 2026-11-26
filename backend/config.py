from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator


class Settings(BaseSettings):
    backend_host: str = Field(default="127.0.0.1", alias="BACKEND_HOST")
    backend_port: int = Field(default=8000, alias="BACKEND_PORT")
    debug: bool = Field(default=True, alias="DEBUG")

    # Database
    database_url: str = Field(default="sqlite+aiosqlite:///./data/honeypot.db", alias="DATABASE_URL")

    # Security & API Authentication
    admin_api_key: Optional[str] = Field(default=None, alias="ADMIN_API_KEY")
    cors_origins: str = Field(
        default="http://localhost:8501,http://127.0.0.1:8501,http://localhost:3000,http://127.0.0.1:3000",
        alias="CORS_ORIGINS",
    )

    # SSH Service
    ssh_enabled: bool = Field(default=False, alias="SSH_ENABLED")

    @field_validator("debug", mode="before")
    @classmethod
    def parse_debug(cls, v):
        if isinstance(v, str):
            return v.lower() in ("true", "1", "yes", "debug")
        return bool(v)

    # LM Studio configuration (OpenAI-compatible)
    lm_studio_base_url: str = Field(default="http://localhost:1234/v1", alias="LM_STUDIO_BASE_URL")
    lm_studio_model: str = Field(default="local-model", alias="LM_STUDIO_MODEL")
    lm_studio_timeout: float = Field(default=15.0, alias="LM_STUDIO_TIMEOUT")
    lm_studio_api_key: str = Field(default="not-needed", alias="LM_STUDIO_API_KEY")

    # Honeypot defaults
    simulated_user: str = Field(default="admin", alias="SIMULATED_USER")
    simulated_hostname: str = Field(default="ubuntu", alias="SIMULATED_HOSTNAME")
    simulated_home_dir: str = Field(default="/home/admin", alias="SIMULATED_HOME_DIR")

    # Long-term memory & ChromaDB / RAG
    chroma_persist_dir: str = Field(default="./data/chroma_db", alias="CHROMA_PERSIST_DIR")
    embedding_model_name: str = Field(default="all-MiniLM-L6-v2", alias="EMBEDDING_MODEL_NAME")
    rag_top_k: int = Field(default=3, alias="RAG_TOP_K")
    rag_score_threshold: float = Field(default=1.0, alias="RAG_SCORE_THRESHOLD")
    rag_enabled: bool = Field(default=True, alias="RAG_ENABLED")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
