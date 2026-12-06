import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path
from threading import Lock

import httpx
import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

DATA = Path(os.environ.get("DKE_DATA", Path(__file__).resolve().parents[1] / "data"))
MODEL = Path(os.environ.get("DKE_MODEL", "/assets/models"))
INCIDENTS = json.loads((DATA / "incidents.json").read_text())
DOCS = {d["id"]: d for d in INCIDENTS}
# A new corpus gets a new index. Previous deployments can still finish requests.
FINGERPRINT = hashlib.sha256((DATA / "incidents.json").read_bytes()).hexdigest()[:12]
INDEX = "dke-incidents-v1-" + FINGERPRINT
BUCKETS = "dke-auth-minutes-v1"
embed_lock = Lock()

@lru_cache(maxsize=1)
def encoder():
    tok = Tokenizer.from_file(str(MODEL / "tokenizer.json"))
    tok.enable_truncation(max_length=256)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 2
    opts.inter_op_num_threads = 1
    session = ort.InferenceSession(str(MODEL / "model.onnx"), sess_options=opts, providers=["CPUExecutionProvider"])
    return tok, session

def embed(text):
    # Bound concurrent CPU work to the Pod's CPU budget.
    with embed_lock:
        tok, session = encoder()
        enc = tok.encode(text)
        inputs = {"input_ids": enc.ids, "attention_mask": enc.attention_mask, "token_type_ids": enc.type_ids}
        feed = {node.name: np.array([inputs[node.name]], dtype=np.int64) for node in session.get_inputs()}
        hidden = session.run(None, feed)[0][0]
        pooled = np.average(hidden, axis=0, weights=enc.attention_mask)
        return (pooled / np.linalg.norm(pooled)).astype(np.float32).tolist()

def client(user="dke_reader", variable="ES_PASSWORD"):
    return httpx.Client(base_url=os.getenv("ES_URL", "http://es:9200"), auth=(user, os.environ[variable]),
                        timeout=12, trust_env=False)

@lru_cache(maxsize=1)
def reader():
    return client()

def index_mapping():
    return {"settings":{"number_of_shards":1,"number_of_replicas":0,
                        "analysis":{"analyzer":{"bigrams":{"type":"custom","tokenizer":"standard",
                                                          "filter":["lowercase","pairs"]}},
                                    "filter":{"pairs":{"type":"ngram","min_gram":2,"max_gram":2}}}},
            "mappings":{"dynamic":"strict","properties":{
                "id":{"type":"keyword"},"kind":{"type":"keyword"},"title":{"type":"text"},
                "body":{"type":"text","fields":{"bi":{"type":"text","analyzer":"bigrams"}}},
                "codes":{"type":"keyword"},"vector":{"type":"dense_vector","dims":384,
                                                       "index":True,"similarity":"cosine"}}}}

def matched_codes(query):
    # Literal marker boundaries are ASCII so Korean postpositions can follow an English code.
    return {code for doc in INCIDENTS for code in doc["codes"]
            if re.search(r"(?<![a-z0-9])" + re.escape(code) + r"(?![a-z0-9])", query, re.I)}

def ranked(query, mode, kind, depth=20):
    filters = [] if kind == "all" else [{"term":{"kind":kind}}]
    lexical, dense = [], []
    def hits(body):
        response = reader().post(f"/{INDEX}/_search", json={**body, "size":depth, "_source":False})
        response.raise_for_status()
        return [(h["_id"], h["_score"]) for h in response.json()["hits"]["hits"]]
    if mode in ("bm25", "hybrid"):
        codes = matched_codes(query)
        clauses = [{"multi_match":{"query":query,"fields":["title^3","body","body.bi^0.25"]}}]
        if codes:
            clauses.append({"terms":{"codes":sorted(codes),"boost":7}})
        lexical = hits({"query":{"bool":{"filter":filters,"should":clauses,"minimum_should_match":1}}})
    if mode in ("dense", "hybrid"):
        knn = {"field":"vector","query_vector":embed("query: " + query),"k":depth,"num_candidates":64}
        if filters:
            knn["filter"] = {"bool":{"filter":filters}}
        dense = hits({"knn":knn})
    if mode == "hybrid":
        scores = {}
        for group in (lexical, dense):
            for rank, (did, _) in enumerate(group, 1):
                scores[did] = scores.get(did, 0) + 1 / (60 + rank)
        # A complete error signature is stronger evidence than a paraphrase.
        normalized = query.strip().casefold()
        exact = {d["id"] for d in INCIDENTS if any(normalized == c.casefold() for c in d["codes"])}
        for did in exact.intersection(scores):
            scores[did] += 1.0
        ordered = sorted(scores.items(), key=lambda pair: (-pair[1], pair[0]))
    else:
        ordered = lexical if mode == "bm25" else dense
    return ordered, dict(lexical), dict(dense)

def search(query, mode="hybrid", kind="all", limit=5):
    ordered, lexical, dense = ranked(query, mode, kind)
    return [{"id":did,"title":DOCS[did]["title"],"kind":DOCS[did]["kind"],
             "score":round(score,6),"bm25":lexical.get(did),"dense":dense.get(did),
             "evidence":f"/evidence/{did}"} for did,score in ordered[:limit]]
