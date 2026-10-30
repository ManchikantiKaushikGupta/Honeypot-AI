import pytest
from httpx import AsyncClient
from backend.honeypot.shell import SimulatedShell, ShellState
from backend.llm.client import LMStudioClient
from backend.memory.retriever import RAGRetriever


class MockLLMClient(LMStudioClient):
    def __init__(self):
        super().__init__()
        self.last_retrieved_context = None
        self.last_prompt = None

    async def generate_response(
        self,
        command: str,
        user: str,
        hostname: str,
        cwd: str,
        recent_history=None,
        retrieved_context=None
    ):
        self.last_retrieved_context = retrieved_context
        if "curl" in command:
            return "curl: (7) Failed to connect to 169.254.169.254 port 80"
        return f"mock output for {command}"


@pytest.mark.asyncio
async def test_simulated_shell_with_rag(test_retriever: RAGRetriever):
    mock_llm = MockLLMClient()
    shell = SimulatedShell(llm=mock_llm, retriever=test_retriever)
    state = ShellState(session_id="rag-test-session")

    # Issue an unknown / network command that triggers fallback to LLM with RAG
    output, code, handled, security_meta = await shell.execute(
        state,
        "curl http://169.254.169.254/latest/meta-data/"
    )

    assert handled == "llm"
    assert "retrieved_knowledge" in security_meta
    assert len(security_meta["retrieved_knowledge"]) > 0

    # Ensure mock LLM received retrieved context
    assert mock_llm.last_retrieved_context is not None
    assert "HISTORICAL DECEPTION INTELLIGENCE" in mock_llm.last_retrieved_context


@pytest.mark.asyncio
async def test_api_memory_endpoints(async_client: AsyncClient):
    # 1. Health check includes long_term_memory_records
    health_resp = await async_client.get("/api/v1/health")
    assert health_resp.status_code == 200
    data = health_resp.json()
    assert "long_term_memory_records" in data
    assert data["long_term_memory_records"] >= 0

    # 2. Add curated knowledge
    new_doc = {
        "id": "ATTACK-API-TEST-001",
        "document": "Attacker scanning for Spring4Shell vulnerabilities in Tomcat app.",
        "metadata": {
            "category": "Initial Access",
            "technique_id": "T1190"
        }
    }
    post_resp = await async_client.post("/api/v1/memory/knowledge", json=new_doc)
    assert post_resp.status_code == 200
    res_data = post_resp.json()
    assert res_data["id"] == "ATTACK-API-TEST-001"
    assert res_data["metadata"]["technique_id"] == "T1190"

    # 3. List curated knowledge
    list_resp = await async_client.get("/api/v1/memory/knowledge?limit=10")
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert len(items) > 0
    item_ids = [i["id"] for i in items]
    assert "ATTACK-API-TEST-001" in item_ids

    # 4. Test retrieval endpoint
    retrieve_payload = {
        "query": "scanning Spring4Shell Tomcat",
        "top_k": 3
    }
    retrieve_resp = await async_client.post("/api/v1/memory/retrieve", json=retrieve_payload)
    assert retrieve_resp.status_code == 200
    ret_data = retrieve_resp.json()
    assert "matches" in ret_data
    assert "formatted_context" in ret_data
    assert len(ret_data["matches"]) > 0

