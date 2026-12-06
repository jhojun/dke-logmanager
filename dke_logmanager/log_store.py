"""Daily Elasticsearch indices for collected log evidence and derived groups."""
from datetime import datetime, timezone
import re

EVENTS = "dke-logs-events-v1-"
GROUPS = "dke-logs-groups-v1-"
PATTERNS = "dke-logs-patterns-e5-v1"
POLICY = "dke-logs-retain-eight-days"
ID = re.compile(r"[0-9]{8}-[0-9a-f]{64}")

def index_for(prefix, identifier):
    if not ID.fullmatch(identifier):
        raise ValueError("invalid log identifier")
    return prefix+identifier[:8]

def iso_ms(stamp):
    return datetime.fromtimestamp(stamp/1000,timezone.utc).isoformat(timespec="milliseconds")

def template(prefix):
    keyword={"type":"keyword","ignore_above":1024}
    date={"type":"date","format":"strict_date_optional_time||epoch_millis"}
    mapping={k:keyword for k in ("node","source","namespace","pod","pod_uid","container","level","group_id")}
    mapping.update({"verification":{"type":"boolean"},"window_start":date,"pattern":{"type":"text"}})
    if prefix==GROUPS:
        mapping.update({"first_seen":date,"last_seen":date,"count":{"type":"long"},"sample_ids":keyword,
                        "pattern_id":{"type":"keyword"}})
    else:
        mapping.update({"at":date,"event_id":keyword,"stream":keyword,"message":{"type":"text"}})
    return {"index_patterns":[prefix+"*"],"priority":140,"template":{
        "settings":{"number_of_shards":1,"number_of_replicas":0,"index.lifecycle.name":POLICY,
                    "refresh_interval":"2s"},"mappings":{"dynamic":"strict","properties":mapping}}}

def provision_patterns(es):
    catalog = {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {"dynamic": "strict", "properties": {
            "level": {"type": "keyword"}, "source": {"type": "keyword"},
            "pattern": {"type": "text", "index": False}, "gc_after_day": {"type": "integer"},
            "vector": {"type": "dense_vector", "dims": 384, "similarity": "cosine",
                       "index": True, "index_options": {"type": "bbq_hnsw", "m": 16, "ef_construction": 100}},
        }},
    }
    check = es.head("/" + PATTERNS)
    if check.status_code == 404:
        result = es.put("/" + PATTERNS, json=catalog)
        if result.is_error and result.json().get("error", {}).get("type") != "resource_already_exists_exception":
            result.raise_for_status()
    else:
        check.raise_for_status()
    es.put("/_index_template/" + GROUPS.rstrip("-"), json=template(GROUPS)).raise_for_status()
    es.put("/" + GROUPS + "*/_mapping", params={"allow_no_indices": "true"},
           json={"properties": {"pattern_id": {"type": "keyword"}}}).raise_for_status()

PATTERN_RIGHTS = {
    "dke_reader": [{"names": [PATTERNS], "privileges": ["read", "view_index_metadata"]}],
    "dke_indexer": [{"names": [PATTERNS], "privileges": ["read", "index", "delete"]},
                    {"names": [GROUPS + "*"], "privileges": ["read"]}],
}

def provision(es):
    es.put("/_ilm/policy/"+POLICY,json={"policy":{"phases":{"delete":{"min_age":"8d","actions":{"delete":{}}}}}}).raise_for_status()
    day=datetime.now(timezone.utc).strftime("%Y%m%d")
    for prefix in (EVENTS,GROUPS):
        es.put("/_index_template/"+prefix.rstrip("-"),json=template(prefix)).raise_for_status()
        name="/"+prefix+day
        check=es.head(name)
        if check.status_code==404:
            es.put(name,json={}).raise_for_status()
        else:
            check.raise_for_status()
    provision_patterns(es)
