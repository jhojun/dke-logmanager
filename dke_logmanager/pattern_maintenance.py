"""Prepare the shared catalog and convert legacy occurrences without interrupting ingestion."""
import argparse
import time

from .log_patterns import PatternCatalog, check_item, checked_search, conflict, send_bulk
from .log_store import GROUPS, PATTERN_RIGHTS, provision_patterns
from .search import client


def setup(es):
    provision_patterns(es)
    for name, grants in PATTERN_RIGHTS.items():
        path = "/_security/role/" + name
        result = es.get(path)
        result.raise_for_status()
        role = result.json()[name]
        role.pop("transient_metadata", None)
        existing = role["indices"]
        for grant in grants:
            if not any(set(grant["names"]) <= set(entry["names"]) and
                       set(grant["privileges"]) <= set(entry["privileges"]) for entry in existing):
                existing.append(grant)
        es.put(path, json=role).raise_for_status()


def migrate(es, size=384):
    catalog = PatternCatalog(es)
    after = None
    seen = batches = 0
    # group_id is unique and includes its UTC index date. Re-running starts with only unfinished rows.
    legacy = {"bool": {"should": [{"bool": {"must_not": [{"exists": {"field": "pattern_id"}}]}},
                                  {"exists": {"field": "vector"}}], "minimum_should_match": 1}}
    while True:
        body = {"size": size, "track_total_hits": False, "seq_no_primary_term": True,
                "_source": {"includes": ["level", "source", "pattern", "vector"], "exclude_vectors": False},
                "query": legacy, "sort": [{"group_id": "asc"}]}
        if after:
            body["search_after"] = after
        hits = checked_search(es, f"/{GROUPS}*/_search", body)["hits"]["hits"]
        if not hits:
            if after is None:
                break
            after = None
            time.sleep(3)  # wait for group refresh; recheck skipped concurrent writes as well
            continue
        catalog.ensure((h["_source"] for h in hits), wait_visible=True)
        actions = []
        for h in hits:
            # Change only the vector and its reference. A concurrent Kafka update wins.
            meta = {"_index": h["_index"], "_id": h["_id"], "if_seq_no": h["_seq_no"],
                    "if_primary_term": h["_primary_term"]}
            script = {"source": "ctx._source.remove('vector'); ctx._source.pattern_id = params.id",
                      "params": {"id": h["_source"]["pattern_id"]}}
            actions.append(("update", meta, {"script": script}))
        for item in send_bulk(es, actions):
            if item["status"] != 404 and not conflict(item):
                check_item(item)
        seen += len(hits)
        batches += 1
        if batches % 20 == 0:
            print(f"Checked {seen} legacy occurrences", flush=True)
        after = hits[-1]["sort"]
    print(f"Legacy occurrences remaining: 0. Checked {seen} rows.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["setup", "migrate"])
    args = parser.parse_args()
    if args.action == "setup":
        with client("elastic", "ES_ADMIN") as es:
            setup(es)
    else:
        with client("dke_indexer", "ES_PASSWORD") as es:
            migrate(es)
