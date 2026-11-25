from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from backend.database.models import Base
from backend.config import settings
import os
from pathlib import Path

# Resolve database URL from settings / env with backward-compatibility for existing ./honeypot.db
DATABASE_URL = os.environ.get("DATABASE_URL") or settings.database_url

# Ensure target directory exists for SQLite
if "sqlite" in DATABASE_URL:
    # If DATABASE_URL was not explicitly set in env and ./honeypot.db already exists locally, use it
    if not os.environ.get("DATABASE_URL") and not Path("./data/honeypot.db").exists() and Path("./honeypot.db").exists():
        DATABASE_URL = "sqlite+aiosqlite:///./honeypot.db"
    else:
        db_path_part = DATABASE_URL.split("///")[-1] if "///" in DATABASE_URL else ""
        if db_path_part:
            db_dir = Path(db_path_part).parent
            if db_dir and str(db_dir) != ".":
                db_dir.mkdir(parents=True, exist_ok=True)

engine = create_async_engine(
    DATABASE_URL,
    echo=False,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {}
)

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

            sync_conn.connection.commit()

        await conn.run_sync(_migrate_columns)


async def get_db():
    """FastAPI dependency for DB session."""
    async with AsyncSessionLocal() as session:
        yield session

