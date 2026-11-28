import os
import logging
from typing import List, Dict, Any, Optional
import chromadb
from chromadb.config import Settings as ChromaSettings
from backend.config import settings
from backend.memory.embeddings import HoneypotEmbeddingFunction, default_embedding_function

logger = logging.getLogger("honeypot.memory.long_term")


class LongTermMemory:
    """
    Manages long-term vector storage in ChromaDB for curated attack summaries,
    attack sequences, deception strategies, and MITRE technique knowledge.
    """
    DEFAULT_COLLECTION = "curated_attack_knowledge"

    def __init__(
        self,
        persist_dir: Optional[str] = None,
        embedding_function: Optional[HoneypotEmbeddingFunction] = None,
        is_ephemeral: bool = False
    ):
        self.persist_dir = persist_dir or settings.chroma_persist_dir
        self.embedding_function = embedding_function or default_embedding_function
        self.is_ephemeral = is_ephemeral

        if is_ephemeral or self.persist_dir == ":memory:":
            self.client = chromadb.EphemeralClient()
            logger.info("Initialized in-memory (ephemeral) ChromaDB client.")
        else:
            os.makedirs(self.persist_dir, exist_ok=True)
            self.client = chromadb.PersistentClient(path=self.persist_dir)
            logger.info(f"Initialized persistent ChromaDB client at: {self.persist_dir}")

        self.collection = self.client.get_or_create_collection(
            name=self.DEFAULT_COLLECTION,
            embedding_function=self.embedding_function,
            metadata={"hnsw:space": "cosine"}
        )
        self._cached_count: Optional[int] = None

    def add_knowledge(
        self,
        doc_id: str,
        document: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> None:
        """
        Adds or updates a curated knowledge record with structured metadata and provenance.
        """
        meta = metadata or {}
        # Ensure metadata values are str, int, float, or bool for ChromaDB compatibility
        sanitized_meta = {
            k: (str(v) if not isinstance(v, (str, int, float, bool)) else v)
            for k, v in meta.items()
        }
        self.collection.upsert(
            ids=[doc_id],
            documents=[document],
            metadatas=[sanitized_meta]
        )
        self._cached_count = None
        logger.debug(f"Stored curated knowledge [{doc_id}]: {sanitized_meta.get('category', 'general')}")

    def find_by_metadata(self, key: str, value: Any) -> Optional[Dict[str, Any]]:
        """Find a curated record by an exact metadata value (used for deduplication)."""
        try:
            res = self.collection.get(where={key: value}, limit=1, include=["documents", "metadatas"])
            if res and res.get("ids"):
                return {"id": res["ids"][0], "document": res["documents"][0],
                        "metadata": (res.get("metadatas") or [{}])[0]}
        except Exception:
            logger.warning("Chroma metadata lookup failed", exc_info=True)
        return None

    def get_knowledge(self, doc_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single knowledge record by ID."""
        res = self.collection.get(ids=[doc_id], include=["documents", "metadatas"])
        if res and res["ids"]:
            return {
                "id": res["ids"][0],
                "document": res["documents"][0],
                "metadata": res["metadatas"][0] if res["metadatas"] else {}
            }
        return None

    def query_similar(
        self,
        query_text: str,
        n_results: int = 3,
        filter_metadata: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Performs semantic similarity retrieval against curated knowledge.
        Returns structured list of matches with distance and similarity scores.
        """
        total = self.count()
        if total == 0:
            return []

        limit = min(n_results, total)
        query_args: Dict[str, Any] = {
            "query_texts": [query_text],
            "n_results": limit,
            "include": ["documents", "metadatas", "distances"]
        }
        if filter_metadata:
            query_args["where"] = filter_metadata

        results = self.collection.query(**query_args)
        parsed: List[Dict[str, Any]] = []

        if not results or not results["ids"] or not results["ids"][0]:
            return []

        ids = results["ids"][0]
        docs = results["documents"][0] if results["documents"] else [""] * len(ids)
        metas = results["metadatas"][0] if results["metadatas"] else [{}] * len(ids)
        distances = results["distances"][0] if results.get("distances") else [0.0] * len(ids)

        for doc_id, doc, meta, dist in zip(ids, docs, metas, distances):
            # For cosine distance, similarity is 1.0 - distance
            similarity = max(0.0, 1.0 - dist)
            parsed.append({
                "id": doc_id,
                "document": doc,
                "metadata": meta,
                "distance": float(dist),
                "similarity_score": round(float(similarity), 4)
            })

        return parsed

    def list_knowledge(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Lists stored knowledge records up to limit."""
        res = self.collection.get(limit=limit, include=["documents", "metadatas"])
        records = []
        if res and res["ids"]:
            for i, doc_id in enumerate(res["ids"]):
                records.append({
                    "id": doc_id,
                    "document": res["documents"][i],
                    "metadata": res["metadatas"][i] if res["metadatas"] else {}
                })
        return records

    def delete_knowledge(self, doc_id: str) -> bool:
        """Deletes a record by ID."""
        self.collection.delete(ids=[doc_id])
        self._cached_count = None
        return True

    def count(self) -> int:
        """Returns the number of curated records stored (cached in-process)."""
        if self._cached_count is None:
            self._cached_count = self.collection.count()
        return self._cached_count

    def reset(self) -> None:
        """Clears all records in the collection."""
        self.client.delete_collection(name=self.DEFAULT_COLLECTION)
        self.collection = self.client.get_or_create_collection(
            name=self.DEFAULT_COLLECTION,
            embedding_function=self.embedding_function,
            metadata={"hnsw:space": "cosine"}
        )
        self._cached_count = 0


# Global default long-term memory instance
long_term_memory = LongTermMemory()

