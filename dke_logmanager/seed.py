"""Idempotent index provisioning and offline document embedding. Run only in the seed Job."""
import os
from .host_schema import AUDIT,METRICS,provision_host
from .log_store import EVENTS, GROUPS, PATTERN_RIGHTS, provision
from .search import BUCKETS, INCIDENTS, INDEX, client, embed, index_mapping

def main():
    es = client("elastic", "ES_ADMIN")
    def put(path, body):
        es.put(path, json=body).raise_for_status()
    def ensure(name, mapping):
        check = es.head("/" + name)
        if check.status_code == 404:
            put("/" + name, mapping)
        else:
            check.raise_for_status()
    ensure(INDEX, index_mapping())
    props = {"host":{"type":"keyword"},"minute":{"type":"date"},
             **{key:{"type":"integer"} for key in ("ssh_failed","ssh_login","sudo_count")}}
    ensure(BUCKETS, {"settings":{"number_of_shards":1,"number_of_replicas":0},
                     "mappings":{"dynamic":"strict","properties":props}})
    provision(es)
    provision_host(es)
    for role, indices, rights, env in [
        ("reader", ["dke-incidents-v1-*", BUCKETS, EVENTS+"*", GROUPS+"*", AUDIT+"*", METRICS+"*"], ["read","view_index_metadata"], "ES_READER"),
        ("indexer", [EVENTS+"*", GROUPS+"*"], ["auto_configure","create_index","index"], "ES_INDEXER"),
        ("auditor", [AUDIT+"*"], ["read","index","auto_configure","create_index"], "ES_AUDITOR"),
        ("sampler", [AUDIT+"*",METRICS+"*"], ["index","auto_configure","create_index"], "ES_SAMPLER"),
        ("shipper", [BUCKETS], ["index"], "ES_SHIPPER")]:
        name = "dke_" + role
        put("/_security/role/" + name, {"indices":[{"names":indices,"privileges":rights}, *PATTERN_RIGHTS.get(name, [])]})
        put("/_security/user/" + name, {"password":os.environ[env],"roles":[name]})
    for d in INCIDENTS:
        body = " ".join([d["title"], d["symptom"], d["action"], *d["codes"]])
        put(f"/{INDEX}/_doc/{d['id']}", {"id":d["id"],"kind":d["kind"],"title":d["title"],
                                         "codes":d["codes"],"body":body,"vector":embed("passage: "+body)})
    es.post(f"/{INDEX}/_refresh").raise_for_status()
    count = es.get(f"/{INDEX}/_count")
    count.raise_for_status()
    if count.json()["count"] != len(INCIDENTS):
        raise RuntimeError("Seed document count mismatch")
    print(f"Indexed and verified {len(INCIDENTS)} incidents in {INDEX}", flush=True)

if __name__ == "__main__":
    main()
