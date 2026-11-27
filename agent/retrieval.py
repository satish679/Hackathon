import json
import os
import re
from pathlib import Path
from typing import Optional

import numpy as np
from dotenv import load_dotenv
from openai import OpenAI
from rank_bm25 import BM25Okapi

load_dotenv()

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
CACHE_PATH = DATA_DIR / "embeddings_cache.npz"
EMBED_MODEL = "text-embedding-3-small"


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_\-]+", text.lower())


class HybridPrecedentRetriever:
    def __init__(self, data_dir: Path = DATA_DIR):
        self.data_dir = data_dir
        self.docs: list[dict] = []
        self.embeddings: Optional[np.ndarray] = None
        self.mode: str = "bm25_only"
        self._client: Optional[OpenAI] = None

        self._load_corpus()
        self._init_embeddings()

    def _load_corpus(self) -> None:
        changes = json.loads((self.data_dir / "changes.json").read_text())
        incidents = json.loads((self.data_dir / "incidents.json").read_text())
        pirs = json.loads((self.data_dir / "pirs.json").read_text())

        for c in changes:
            self.docs.append({
                "id": c["change_id"],
                "type": "CHANGE",
                "ci": c["ci"],
                "ci_type": c["ci_type"],
                "change_type": c["change_type"],
                "date": c["date"],
                "outcome": c["outcome"],
                "summary": c["summary"],
                "source": f"changes.json#{c['change_id']}",
                "text": f"{c['change_id']} {c['ci']} {c['ci_type']} {c['change_type']} {c['summary']} outcome:{c['outcome']} linked_incident:{c.get('linked_incident_id') or 'none'}"
            })

        for inc in incidents:
            self.docs.append({
                "id": inc["incident_id"],
                "type": "INCIDENT",
                "ci": inc["ci"],
                "ci_type": inc["ci_type"],
                "change_type": inc["change_type"],
                "date": inc["date"],
                "outcome": f"INCIDENT ({inc['severity']})",
                "summary": f"{inc['summary']} — {inc['impact']}",
                "source": f"incidents.json#{inc['incident_id']}",
                "text": f"{inc['incident_id']} {inc['linked_change_id']} {inc['ci']} {inc['ci_type']} {inc['severity']} {inc['summary']} {inc['impact']}"
            })

        for p in pirs:
            self.docs.append({
                "id": p["pir_id"],
                "type": "PIR",
                "ci": p["ci"],
                "ci_type": p["ci_type"],
                "change_type": p["change_type"],
                "date": p["date"],
                "outcome": "POST_IMPLEMENTATION_REVIEW",
                "summary": f"Root cause: {p['root_cause']} | Recommendation: {p['recommendations']}",
                "source": f"pirs.json#{p['pir_id']}",
                "text": f"{p['pir_id']} {p['linked_incident_id']} {p['linked_change_id']} {p['ci']} {p['ci_type']} {p['root_cause']} {p['recommendations']}"
            })

    def _get_client(self) -> Optional[OpenAI]:
        if self._client is not None:
            return self._client
        key = os.getenv("OPENAI_API_KEY")
        if not key:
            return None
        self._client = OpenAI(api_key=key, timeout=20.0)
        return self._client

    def _init_embeddings(self) -> None:
        doc_ids = [d["id"] for d in self.docs]

        # Try loading cached embeddings first
        if CACHE_PATH.exists():
            try:
                cached = np.load(CACHE_PATH, allow_pickle=True)
                if list(cached["ids"]) == doc_ids:
                    self.embeddings = cached["vectors"].astype(np.float32)
                    self.mode = "hybrid_bm25_openai_rrf"
                    return
            except Exception:
                pass

        # Otherwise compute via OpenAI embeddings if available
        client = self._get_client()
        if client is None:
            self.mode = "bm25_only"
            return

        try:
            texts = [d["text"] for d in self.docs]
            vectors = []
            batch_size = 64
            for i in range(0, len(texts), batch_size):
                resp = client.embeddings.create(model=EMBED_MODEL, input=texts[i:i + batch_size])
                vectors.extend([item.embedding for item in resp.data])

            mat = np.array(vectors, dtype=np.float32)
            norms = np.linalg.norm(mat, axis=1, keepdims=True)
            norms[norms == 0] = 1.0
            self.embeddings = mat / norms

            np.savez(CACHE_PATH, ids=np.array(doc_ids, dtype=object), vectors=self.embeddings)
            self.mode = "hybrid_bm25_openai_rrf"
        except Exception:
            self.embeddings = None
            self.mode = "bm25_only"

    def search(
        self,
        query: str,
        ci_type: Optional[str] = None,
        change_type: Optional[str] = None,
        k: int = 5,
    ) -> list[dict]:
        # Strict metadata filtering BEFORE ranking
        candidate_indices = []
        for idx, doc in enumerate(self.docs):
            if ci_type and doc["ci_type"].lower() != ci_type.lower():
                continue
            if change_type and doc["change_type"].lower() != change_type.lower():
                continue
            candidate_indices.append(idx)

        if not candidate_indices:
            return []

        # 1. BM25 ranking over filtered candidates
        tokenized_corpus = [_tokenize(self.docs[i]["text"]) for i in candidate_indices]
        bm25 = BM25Okapi(tokenized_corpus)
        bm25_scores = bm25.get_scores(_tokenize(query))
        bm25_order = np.argsort(bm25_scores)[::-1]
        bm25_rank = {candidate_indices[pos]: rank + 1 for rank, pos in enumerate(bm25_order)}

        # 2. Dense vector ranking (if hybrid mode active)
        vec_rank: dict[int, int] = {}
        if self.mode == "hybrid_bm25_openai_rrf" and self.embeddings is not None:
            client = self._get_client()
            if client is not None:
                try:
                    q_resp = client.embeddings.create(model=EMBED_MODEL, input=query)
                    q_vec = np.array(q_resp.data[0].embedding, dtype=np.float32)
                    q_norm = np.linalg.norm(q_vec) or 1.0
                    q_vec = q_vec / q_norm

                    sub_mat = self.embeddings[candidate_indices]
                    cos_scores = sub_mat @ q_vec
                    vec_order = np.argsort(cos_scores)[::-1]
                    vec_rank = {candidate_indices[pos]: rank + 1 for rank, pos in enumerate(vec_order)}
                except Exception:
                    vec_rank = {}

        # 3. Reciprocal Rank Fusion (RRF, k=60)
        rrf_k = 60
        scored = []
        for idx in candidate_indices:
            score = 1.0 / (rrf_k + bm25_rank[idx])
            if idx in vec_rank:
                score += 1.0 / (rrf_k + vec_rank[idx])
            scored.append((score, idx))

        scored.sort(key=lambda x: x[0], reverse=True)

        results = []
        for score, idx in scored[:k]:
            d = self.docs[idx]
            results.append({
                "id": d["id"],
                "type": d["type"],
                "ci": d["ci"],
                "ci_type": d["ci_type"],
                "change_type": d["change_type"],
                "date": d["date"],
                "outcome": d["outcome"],
                "summary": d["summary"],
                "source": d["source"],
                "score": round(float(score), 5),
                "retrieval_mode": self.mode,
            })
        return results


_RETRIEVER: Optional[HybridPrecedentRetriever] = None


def get_retriever() -> HybridPrecedentRetriever:
    global _RETRIEVER
    if _RETRIEVER is None:
        _RETRIEVER = HybridPrecedentRetriever()
    return _RETRIEVER
