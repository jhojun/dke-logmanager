from unittest import TestCase
from unittest.mock import Mock, patch

from dke_logmanager import log_patterns as patterns, log_rag
from dke_logmanager.log_store import PATTERNS


class SharedPatterns(TestCase):
    def test_reuse_after_restart_and_across_nodes_windows_and_days(self):
        stored = {}
        es = Mock()
        es.post.side_effect = lambda path, params, json: Mock(json=lambda: {"docs": [
            {"_id": k, "found": k in stored, "_source": {"gc_after_day": stored.get(k)}} for k in json["ids"]]})

        def write(es, actions, **kwargs):
            for op, meta, body in actions:
                stored[meta["_id"]] = body["gc_after_day"] if op == "create" else body["script"]["params"]["d"]
            return [{"status": 201} for _ in actions]

        a = {"node": "sn01", "level": "ERROR", "source": "pods", "pattern": "retry <value>", "window_start": 0}
        b = {**a, "node": "sn08", "window_start": 300000}
        with patch.object(patterns, "day_now", return_value=10) as day, \
             patch.object(patterns, "send_bulk", side_effect=write), \
             patch.object(patterns, "embed", return_value=[0.5] * 384) as encode:
            catalog = patterns.PatternCatalog(es)
            catalog.ensure([a, b])
            self.assertEqual(a["pattern_id"], b["pattern_id"])
            catalog = patterns.PatternCatalog(es)
            catalog.ensure([b])
            day.return_value = 11
            catalog.ensure([b])
            self.assertEqual(stored, {a["pattern_id"]: 20})
            self.assertNotEqual(patterns.pattern_id({**a, "source": "kubelet"}), a["pattern_id"])
            self.assertNotEqual(patterns.pattern_id({**a, "level": "WARN"}), a["pattern_id"])
            encode.assert_called_once_with("passage: ERROR pods retry <value>")

    def test_failed_create_does_not_cache_or_allow_reference(self):
        es = Mock()
        d = {"level": "WARN", "source": "pods", "pattern": "retry", "vector": [0.5] * 384}
        es.post.return_value.json.return_value = {"docs": [{"_id": patterns.pattern_id(d), "found": False}]}
        catalog = patterns.PatternCatalog(es)
        with patch.object(patterns, "embed") as encode, patch.object(patterns, "send_bulk") as write:
            write.return_value = [{"status": 429}]
            with self.assertRaises(patterns.RetryBulk):
                catalog.ensure([d])
            self.assertFalse(catalog.known)
            write.return_value = [{"status": 409, "error": {"type": "version_conflict_engine_exception"}}]
            catalog.ensure([d])
            self.assertIn(d["pattern_id"], catalog.known)
            encode.assert_not_called()

    def test_cleanup_checks_all_retained_groups_and_guards_concurrent_reuse(self):
        candidates = [{"_id": k, "_seq_no": n, "_primary_term": 1} for n, k in enumerate(("retained", "orphan"))]
        responses = [{"hits": {"hits": candidates}}, {"aggregations": {"refs": {"buckets": [{"key": "retained"}]}}}]
        with patch.object(patterns, "checked_search", side_effect=responses) as searches, \
             patch.object(patterns, "send_bulk", return_value=[
                 {"status": 200}, {"status": 409, "error": {"type": "version_conflict_engine_exception"}}]) as writes:
            self.assertEqual(patterns.prune_patterns(Mock()), 2)
            self.assertEqual(searches.call_args.args[2]["query"], {"terms": {"pattern_id": ["retained", "orphan"]}})
            renew, delete = writes.call_args.args[1]
            self.assertEqual((renew[0], renew[1]["_id"]), ("update", "retained"))
            self.assertEqual(delete, ("delete", {"_index": PATTERNS, "_id": "orphan", "if_seq_no": 1,
                                                "if_primary_term": 1}, None))

    def test_filtered_dense_reaches_rare_pattern_beyond_first_page(self):
        scope = log_rag.scope_for("SN07 kubelet retry 로그")
        keys = [str(i) for i in range(2048)]
        def page(ids, after=None):
            return {"buckets": [{"key": {"id": k}} for k in ids], "after_key": after}
        queried = []
        def search(es, path, body):
            if "aggs" in body:
                if "legacy" in body["aggs"]:
                    return {"aggregations": {"ids": page(keys, {"id": keys[-1]}),
                                             "legacy": {"indices": {"buckets": []}}}}
                return {"aggregations": {"ids": page(["rare"])}}
            if path == f"/{PATTERNS}/_search":
                ids = body["knn"]["filter"].get("ids", {}).get("values")
                queried.append(ids)
                key = ids[0] if ids else "outside"
                return {"hits": {"hits": [{"_id": key, "_score": 0.99 if key == "rare" else 0.6}]}}
            query = body["query"]["bool"]
            self.assertEqual(query["filter"], scope.filters())
            key = query["should"][0]["constant_score"]["filter"]["term"]["pattern_id"]
            return {"hits": {"hits": [{"_id": "sn07-group"}] if key == "rare" else []}}
        with patch.object(log_rag, "reader"), patch.object(log_rag, "checked_search", side_effect=search):
            self.assertEqual(log_rag.dense_occurrences(scope, [0.5] * 384, 1), [{"_id": "sn07-group"}])
        self.assertEqual(queried, [None, keys, ["rare"]])
