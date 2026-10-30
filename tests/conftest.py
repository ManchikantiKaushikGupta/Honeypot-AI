import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport

from backend.main import app
from backend.honeypot.filesystem import VirtualFileSystem
from backend.honeypot.shell import ShellState, SimulatedShell
from backend.honeypot.session import SessionManager
from backend.database.connection import init_db
from backend.memory.long_term import LongTermMemory, long_term_memory
from backend.memory.embeddings import HoneypotEmbeddingFunction
from backend.memory.retriever import RAGRetriever
from backend.memory.curated_seed import seed_default_knowledge


@pytest_asyncio.fixture(autouse=True)
async def setup_database():
    """Ensure database schema is created before tests run."""
    await init_db()
    yield


@pytest.fixture
def test_embedding_function():
    return HoneypotEmbeddingFunction(use_fallback=True)


@pytest.fixture
def ephemeral_memory(test_embedding_function):
    return LongTermMemory(is_ephemeral=True, embedding_function=test_embedding_function)


@pytest.fixture
def test_retriever(ephemeral_memory):
    seed_default_knowledge(ephemeral_memory)
    return RAGRetriever(memory=ephemeral_memory, top_k=3, score_threshold=1.0)


@pytest.fixture
def vfs():
    return VirtualFileSystem(default_user="admin")


@pytest.fixture
def shell_state():
    return ShellState(session_id="test-session-1", user="admin", hostname="ubuntu", home_dir="/home/admin")


@pytest.fixture
def shell():
    return SimulatedShell()


@pytest.fixture
def session_mgr():
    return SessionManager()


@pytest_asyncio.fixture
async def async_client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
