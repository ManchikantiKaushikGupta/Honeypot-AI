import pytest
from backend.memory.embeddings import HoneypotEmbeddingFunction
from backend.memory.long_term import LongTermMemory
from backend.memory.curated_seed import seed_default_knowledge, CURATED_ATTACK_KNOWLEDGE


def test_embedding_function():
    emb = HoneypotEmbeddingFunction(use_fallback=True)
    vec = emb.embed_query("cat /etc/shadow")
    assert isinstance(vec, list)
    assert len(vec) == 384
    # Check normalization: sum of squares ~= 1.0
    norm_sq = sum(x * x for x in vec)
    assert 0.99 <= norm_sq <= 1.01

    batch = emb.embed_documents(["whoami", "curl http://evil.com"])
    assert len(batch) == 2
    assert len(batch[0]) == 384
    assert len(batch[1]) == 384


def test_long_term_memory_crud(ephemeral_memory: LongTermMemory):
    # Empty at first
    assert ephemeral_memory.count() == 0

    # Add item
    ephemeral_memory.add_knowledge(
        doc_id="TEST-001",
        document="Attacker attempting SQL injection into simulated auth service.",
        metadata={"category": "Initial Access", "technique_id": "T1190"}
    )
    assert ephemeral_memory.count() == 1

    # Get item
    item = ephemeral_memory.get_knowledge("TEST-001")
    assert item is not None
    assert item["id"] == "TEST-001"
    assert "SQL injection" in item["document"]
    assert item["metadata"]["category"] == "Initial Access"
    assert item["metadata"]["technique_id"] == "T1190"

    # List items
    records = ephemeral_memory.list_knowledge()
    assert len(records) == 1
    assert records[0]["id"] == "TEST-001"

    # Delete item
    assert ephemeral_memory.delete_knowledge("TEST-001") is True
    assert ephemeral_memory.count() == 0
    assert ephemeral_memory.get_knowledge("TEST-001") is None


def test_seed_default_knowledge(ephemeral_memory: LongTermMemory):
    count = seed_default_knowledge(ephemeral_memory)
    assert count == len(CURATED_ATTACK_KNOWLEDGE)
    assert ephemeral_memory.count() == len(CURATED_ATTACK_KNOWLEDGE)

    # Calling again without force_reload should not duplicate
    count_again = seed_default_knowledge(ephemeral_memory, force_reload=False)
    assert count_again == len(CURATED_ATTACK_KNOWLEDGE)

    # Verify specific seeded knowledge
    cred_doc = ephemeral_memory.get_knowledge("ATTACK-CRED-001")
    assert cred_doc is not None
    assert "AWS credential" in cred_doc["document"]
    assert cred_doc["metadata"]["category"] == "Credential Access"
    assert cred_doc["metadata"]["technique_id"] == "T1552.001"


def test_semantic_query(ephemeral_memory: LongTermMemory):
    seed_default_knowledge(ephemeral_memory)

    # Query for password hash / shadow files
    results = ephemeral_memory.query_similar("reading /etc/shadow password hashes", n_results=3)
    assert len(results) > 0

    top_result = results[0]
    assert "id" in top_result
    assert "document" in top_result
    assert "distance" in top_result
    assert "similarity_score" in top_result
    assert top_result["similarity_score"] >= 0.0

