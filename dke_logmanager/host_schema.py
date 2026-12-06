"""Mappings shared by host history, audit events, their indexers and query endpoints."""
from datetime import datetime, timezone
AUDIT="dke-host-audit-v1-"
METRICS="dke-host-metrics-v1-"
TEXT=("node","category","action","dataset","boot","session","pid","tty","user","uid","login_user","target_user","command","cwd",
      "source_ip","dest_ip","source_port","dest_port","transport","method","path","file_hash","package","package_version","process","executable",
      "audit_type","beat_id","sequence","session_link","login_event","event_id","quality")
NUM=("cpu_percent","memory_percent","memory_total_bytes","memory_available_bytes","load1","network_rx_bytes","network_tx_bytes","interval_seconds")
def day(stamp):
    return datetime.fromtimestamp(stamp,timezone.utc).strftime("%Y%m%d")
def provision_host(es):
    for prefix in (AUDIT,METRICS):
        mapping={k:{"type":"keyword","ignore_above":1024} for k in (TEXT if prefix==AUDIT else ("node",))}
        if prefix==METRICS:
            mapping.update({k:{"type":"double" if k in ("cpu_percent","memory_percent","load1","interval_seconds") else "long"} for k in NUM})
        mapping["@timestamp"]={"type":"date"}
        obj={"index_patterns":[prefix+"*"],"priority":145,"template":{"settings":{"number_of_shards":1,"number_of_replicas":0,
            "index.lifecycle.name":"dke-logs-retain-eight-days"},"mappings":{"dynamic":"strict","properties":mapping}}}
        es.put("/_index_template/"+prefix.rstrip("-"),json=obj).raise_for_status()
        target="/"+prefix+day(datetime.now(timezone.utc).timestamp())
        if es.head(target).status_code==404: es.put(target,json={}).raise_for_status()
