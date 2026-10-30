from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from backend.database.models import Base
import os

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite+aiosqlite:///./honeypot.db")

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
                ("mitre_tactic_id", "VARCHAR(32)"),
                ("mitre_technique_ids", "VARCHAR(256)"),
                ("is_uncertain", "BOOLEAN"),
            ]
            for col_name, col_type in migrations:
                if col_name not in existing:
                    cursor.execute(f"ALTER TABLE commands ADD COLUMN {col_name} {col_type}")
            sync_conn.connection.commit()

        await conn.run_sync(_migrate_columns)


async def get_db():
    """FastAPI dependency for DB session."""
    async with AsyncSessionLocal() as session:
        yield session

