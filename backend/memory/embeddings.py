import hashlib
import logging
import math
from typing import List, Optional, Any
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from backend.config import settings

logger = logging.getLogger("honeypot.memory.embeddings")


class HoneypotEmbeddingFunction(EmbeddingFunction[Documents]):
    """
    Embedding function integrating SentenceTransformers with ChromaDB.
    Supports lazy loading and a deterministic offline fallback for isolated testing.
    """
    def __init__(
        self,
        model_name: Optional[str] = None,
        use_fallback: bool = False
    ):
        self.model_name = model_name or settings.embedding_model_name
        self.use_fallback = use_fallback
        self._st_func = None
        self._initialized = False

    @staticmethod
    def name() -> str:
        return "honeypot_embedding"

    def get_config(self) -> dict:
        return {"model_name": self.model_name, "use_fallback": self.use_fallback}

    @staticmethod
    def build_from_config(config: dict) -> "HoneypotEmbeddingFunction":
        return HoneypotEmbeddingFunction(
            model_name=config.get("model_name"),
            use_fallback=config.get("use_fallback", False)
        )

    def _init_model(self):
        if self._initialized:
            return
        if self.use_fallback:
            self._initialized = True
            return

        try:
            from chromadb.utils import embedding_functions
            self._st_func = embedding_functions.SentenceTransformerEmbeddingFunction(
                model_name=self.model_name
            )
            self._initialized = True
            logger.info(f"Loaded SentenceTransformer model: {self.model_name}")
        except Exception as e:
            logger.warning(
                f"Could not load SentenceTransformer model '{self.model_name}' ({e}). "
                "Falling back to deterministic token embeddings."
            )
            self.use_fallback = True
            self._initialized = True

    def _fallback_embed(self, text: str, dim: int = 384) -> List[float]:
        """
        Deterministic, normalized pseudo-embedding based on sha256 & token n-grams.
        Ensures consistent vector dimensions and semantic closeness for matching terms
        without downloading heavy model weights during tests or offline development.
        """
        vec = [0.0] * dim
        tokens = text.lower().strip().split()
        if not tokens:
            return vec

        for token in tokens:
            # Hash token to distribute across dimensions
            h = int(hashlib.sha256(token.encode("utf-8")).hexdigest(), 16)
            idx = h % dim
            weight = 1.0 + (len(token) / 10.0)
            vec[idx] += weight

        # Normalize L2
        norm = math.sqrt(sum(x * x for x in vec))
        if norm > 0:
            vec = [x / norm for x in vec]
        return vec

    def __call__(self, input: Documents) -> Embeddings:
        """Embeds a list of document strings."""
        self._init_model()
        if isinstance(input, str):
            input = [input]

        if not self.use_fallback and self._st_func is not None:
            try:
                res = self._st_func(input)
                converted: List[List[float]] = []
                for item in res:
                    if hasattr(item, "tolist"):
                        converted.append(item.tolist())
                    else:
                        converted.append(list(item))
                return converted
            except Exception as e:
                logger.warning(f"SentenceTransformer embedding error: {e}. Using fallback.")
                return [self._fallback_embed(doc) for doc in input]
        else:
            return [self._fallback_embed(doc) for doc in input]

    def embed_query(self, input: Any = None, query: Any = None) -> Any:
        """
        Embeds query text. Compatible with both ChromaDB query calls
        (which pass input=List[str]) and direct calls (passing single query string).
        """
        target = input if input is not None else query
        if target is None:
            return []

        if isinstance(target, str):
            res = self([target])[0]
            if hasattr(res, "tolist"):
                return res.tolist()
            return list(res)
        elif isinstance(target, list):
            res = self(target)
            return [x.tolist() if hasattr(x, "tolist") else list(x) for x in res]
        return self([str(target)])

    def embed_documents(self, input: Any = None, documents: Any = None) -> Any:
        """
        Embeds multiple documents. Compatible with both ChromaDB document calls
        and direct calls.
        """
        target = input if input is not None else documents
        if target is None:
            return []
        if isinstance(target, str):
            res = self([target])
        else:
            res = self(target)
        return [x.tolist() if hasattr(x, "tolist") else list(x) for x in res]


# Global default embedding function instance
default_embedding_function = HoneypotEmbeddingFunction()
