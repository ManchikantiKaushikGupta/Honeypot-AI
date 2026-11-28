from sqlalchemy import event
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from backend.database.models import Base
from backend.config import settings
import os
from pathlib import Path

# Resolve database URL from settings / env with backward-compatibility for existing ./honeypot.db
DATABASE_URL = os.environ.get("DATABASE_URL") or settings.database_url
IS_SQLITE = "sqlite" in DATABASE_URL

# Ensure target directory exists for SQLite
if IS_SQLITE:
    # If DATABASE_URL was not explicitly set in env and ./honeypot.db already exists locally, use it
    if not os.environ.get("DATABASE_URL") and not Path("./data/honeypot.db").exists() and Path("./honeypot.db").exists():
        DATABASE_URL = "sqlite+aiosqlite:///./honeypot.db"
    else:
        db_path_part = DATABASE_URL.split("///")[-1] if "///" in DATABASE_URL else ""
        if db_path_part and db_path_part != ":memory:":
            db_dir = Path(db_path_part).parent
            if db_dir and str(db_dir) != ".":
                db_dir.mkdir(parents=True, exist_ok=True)

engine = create_async_engine(
    DATABASE_URL,
    echo=False,
    connect_args={"check_same_thread": False, "timeout": 15} if IS_SQLITE else {}
)

if IS_SQLITE:
    @event.listens_for(engine.sync_engine, "connect")
    def _configure_sqlite_pragmas(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        try:
            # WAL enables concurrent readers + writers and dramatically lowers write latency on disk.
            if ":memory:" not in DATABASE_URL:
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA temp_store=MEMORY")
            cursor.execute("PRAGMA cache_size=-32000")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False
)


async def init_db():
    """Initializes tables asynchronously and ensures schema columns are synchronized."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

        def _migrate_columns(sync_conn):
            cursor = sync_conn.connection.cursor()
            cursor.execute("PRAGMA table_info(commands)")
            existing = {row[1] for row in cursor.fetchall()}
            migrations = [
                ("attack_category", "VARCHAR(64)"),
                ("attack_label", "VARCHAR(128)"),
                ("classification_confidence", "FLOAT"),
                ("classification_method", "VARCHAR(32)"),
                ("mitre_tactic_id", "VARCHAR(32)"),
                ("mitre_technique_ids", "VARCHAR(256)"),
                ("is_uncertain", "BOOLEAN"),
            ]
            for col_name, col_type in migrations:
                if col_name not in existing:
                    cursor.execute(f"ALTER TABLE commands ADD COLUMN {col_name} {col_type}")

            # Migrate sessions table
            cursor.execute("PRAGMA table_info(sessions)")
            existing_sessions = {row[1] for row in cursor.fetchall()}
            if "fs_state" not in existing_sessions:
                cursor.execute("ALTER TABLE sessions ADD COLUMN fs_state TEXT")

            cursor.execute("PRAGMA table_info(deception_events)")
            existing_deception = {row[1] for row in cursor.fetchall()}
            if "interaction_commands_json" not in existing_deception:
                cursor.execute("ALTER TABLE deception_events ADD COLUMN interaction_commands_json TEXT DEFAULT '[]'")

            cursor.execute("PRAGMA table_info(ioc_records)")
            existing_iocs = {row[1] for row in cursor.fetchall()}
            for col_name, col_type in [
                ("scope", "VARCHAR(24)"),
                ("source_sessions_json", "TEXT DEFAULT '[]'"),
                ("evidence_json", "TEXT DEFAULT '[]'"),
            ]:
                if col_name not in existing_iocs:
                    cursor.execute(f"ALTER TABLE ioc_records ADD COLUMN {col_name} {col_type}")

            # Performance indexes for dashboard, analytics, monitoring, and CTI queries
            index_statements = [
                "CREATE INDEX IF NOT EXISTS ix_sessions_last_active_at ON sessions (last_active_at DESC)",
                "CREATE INDEX IF NOT EXISTS ix_sessions_command_count ON sessions (command_count)",
                "CREATE INDEX IF NOT EXISTS ix_commands_session_ts ON commands (session_id, timestamp)",
                "CREATE INDEX IF NOT EXISTS ix_commands_timestamp ON commands (timestamp DESC)",
                "CREATE INDEX IF NOT EXISTS ix_commands_attack_category ON commands (attack_category)",
                "CREATE INDEX IF NOT EXISTS ix_commands_classification_method ON commands (classification_method)",
                "CREATE INDEX IF NOT EXISTS ix_progressions_updated_at ON attack_progressions (updated_at DESC)",
                "CREATE INDEX IF NOT EXISTS ix_deception_created_at ON deception_events (created_at DESC)",
            ]
            for stmt in index_statements:
                cursor.execute(stmt)

            sync_conn.connection.commit()

        await conn.run_sync(_migrate_columns)


async def get_db():
    """FastAPI dependency for DB session."""
    async with AsyncSessionLocal() as session:
        yield session

