"""One embedding per (level, source, normalized message) across all nodes and days."""
from collections import OrderedDict
import hashlib
import json
import time

from .log_store import GROUPS, PATTERNS
from .search import embed


class RetryBulk(RuntimeError):
    """A transient item error. Retry the batch without advancing Kafka offsets."""


def pattern_id(group):
    identity = [group[field] for field in ("level", "source", "pattern")]
    encoded = json.dumps(identity, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def send_bulk(es, actions, *, wait_visible=False):
    if not actions:
        return []
    lines = []
    for op, meta, body in actions:
        lines.append(json.dumps({op: meta}, separators=(",", ":")))
        if body is not None:
            lines.append(json.dumps(body, ensure_ascii=True, separators=(",", ":")))
    result = es.post("/_bulk", params={"refresh": "wait_for"} if wait_visible else {},
                     content=("\n".join(lines) + "\n").encode(),
                     headers={"Content-Type": "application/x-ndjson"}, timeout=60)
    result.raise_for_status()
    items = result.json()["items"]
    if len(items) != len(actions):
        raise RetryBulk("Incomplete bulk response")
    return [item[op] for (op, _, _), item in zip(actions, items)]


def conflict(item):
    return item["status"] == 409 and item.get("error", {}).get("type") == "version_conflict_engine_exception"


def check_item(item):
    status = item["status"]
    if status >= 300:
        reason = item.get("error", {}).get("type", "unknown")
        error = RetryBulk if status in (408, 429, 502, 503, 504) else RuntimeError
        raise error(f"Elasticsearch bulk item {status}: {reason}")


def checked_search(es, path, body):
    reply = es.post(path, params={"allow_partial_search_results": "false"}, json=body, timeout=45)
    reply.raise_for_status()
    data = reply.json()
    if data.get("timed_out") or data.get("_shards", {}).get("failed", 0):
        raise RetryBulk("Incomplete Elasticsearch search")
    return data


def day_now():
    return int(time.time() // 86400)


class PatternCatalog:
    def __init__(self, es):
        self.es = es
        self.known = OrderedDict()
        self.day = None

    def ensure(self, groups, *, wait_visible=False):
        """Persist the vector before a group can reference it. Eviction only causes a lookup."""
        today = day_now()
        if today != self.day:
            self.known.clear()
            self.day = today
        pending = {}
        for group in groups:
            key = pattern_id(group)
            group["pattern_id"] = key
            if key in self.known:
                self.known.move_to_end(key)
            else:
                pending.setdefault(key, group)
        if not pending:
            return
        deadline = today + 9
        response = self.es.post(f"/{PATTERNS}/_mget", params={"_source_includes": "gc_after_day"},
                                json={"ids": list(pending)})
        response.raise_for_status()
        rows = response.json()["docs"]
        if len(rows) != len(pending):
            raise RetryBulk("Incomplete pattern lookup")
        actions = []
        for key, row in zip(pending, rows):
            if row.get("_id") != key or "found" not in row:
                raise RetryBulk("Pattern lookup failed")
            meta = {"_index": PATTERNS, "_id": key}
            if not row["found"]:
                group = pending[key]
                doc = {k: group[k] for k in ("level", "source", "pattern")}
                vector = group.get("vector")
                if vector is None:
                    vector = embed(f"passage: {doc['level']} {doc['source']} {doc['pattern']}")
                actions.append(("create", meta, {**doc, "vector": vector, "gc_after_day": deadline}))
            elif row["_source"]["gc_after_day"] < deadline:
                # A GC pass and two writers can overlap at a day boundary. Only extend a lease.
                script = {"source": "if (ctx._source.gc_after_day < params.d) { ctx._source.gc_after_day = params.d } else { ctx.op = 'noop' }",
                          "params": {"d": deadline}}
                actions.append(("update", {**meta, "retry_on_conflict": 3}, {"script": script}))
        for (op, _, _), item in zip(actions, send_bulk(self.es, actions, wait_visible=wait_visible)):
            if op == "create" and conflict(item):
                continue
            if op == "update" and (item["status"] == 404 or conflict(item)):
                raise RetryBulk("Pattern changed during lease renewal")
            check_item(item)
        for key in pending:
            self.known[key] = None
            if len(self.known) > 8192:
                self.known.popitem(last=False)


def prune_patterns(es, size=256):
    """Check one bounded batch. Remove only expired vectors with no retained group."""
    today = day_now()
    candidates = checked_search(es, f"/{PATTERNS}/_search", {
        "size": size, "track_total_hits": False, "_source": False, "seq_no_primary_term": True,
        "query": {"range": {"gc_after_day": {"lte": today}}}, "sort": [{"gc_after_day": "asc"}],
    })["hits"]["hits"]
    if not candidates:
        return 0
    ids = [h["_id"] for h in candidates]
    refs = checked_search(es, f"/{GROUPS}*/_search", {
        "size": 0, "query": {"terms": {"pattern_id": ids}},
        "aggs": {"refs": {"terms": {"field": "pattern_id", "size": len(ids)}}},
    })["aggregations"]["refs"]["buckets"]
    retained = {b["key"] for b in refs}
    actions = []
    for hit in candidates:
        key = hit["_id"]
        meta = {"_index": PATTERNS, "_id": key, "if_seq_no": hit["_seq_no"],
                "if_primary_term": hit["_primary_term"]}
        if key in retained:
            actions.append(("update", meta, {"doc": {"gc_after_day": today + 1}}))
        else:
            actions.append(("delete", meta, None))
    for item in send_bulk(es, actions):
        if item["status"] != 404 and not conflict(item):
            check_item(item)
    return len(candidates)
