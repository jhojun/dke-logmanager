"""Persist projected Kafka audit events. Per-node partitioning preserves source order."""
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import signal
import time
from confluent_kafka import Consumer,KafkaException
from .host_schema import AUDIT,TEXT,day
from .search import client

def normalize(raw,clock=None):
    if raw["node"] not in ["mn",*(f"sn{i:02d}" for i in range(1,9))]:
        raise ValueError("unknown source node")
    ts=raw["sec"]+raw["nano"]/1e9
    if raw.get("observed_at"):
        ts=datetime.fromisoformat(raw["observed_at"].replace("Z","+00:00")).timestamp()
    clock=time.time() if clock is None else clock
    if ts<clock-8*86400 or ts>clock+300: return None
    doc={k:str(raw[k])[:1024] for k in TEXT if k in raw and raw[k] not in ("",None)}
    if doc.get("session")=="0": doc.pop("session")
    if doc.get("tty","").startswith("/dev/"): doc["tty"]=doc["tty"][5:]
    if doc.get("path") or "file_integrity" in doc.get("dataset",""): doc["category"]="file"
    if doc.get("audit_type") in ("user_login","user_start","user_end"): doc["category"]="auth"
    if doc.get("dataset")=="system.login": doc["category"]="auth"
    doc["@timestamp"]=datetime.fromtimestamp(ts,timezone.utc).isoformat(timespec="milliseconds")
    raw_id=json.dumps([doc,raw.get("nano") if not raw.get("observed_at") else raw["observed_at"]],sort_keys=True,separators=(",",":"))
    doc["event_id"]=day(ts)+"-"+hashlib.sha256(raw_id.encode()).hexdigest()
    dataset=doc.get("dataset","").removeprefix("system.")
    if dataset in ("login","user","package","process","host","file","socket"):
        doc["category"]="auth" if dataset=="login" else dataset
    if isinstance(raw.get("action"),list): doc["action"]="_".join(str(x) for x in raw["action"]) or "observed"
    return doc

def linked(es,doc):
    # Only bind a login origin when there is corroborating session identity. Unresolved origins remain unknown.
    if doc.get("source_ip") or doc.get("action")!="sudo_command": return doc
    def latest(criteria):
        terms=[{"term":{"node":doc["node"]}},{"range":{"@timestamp":{"lte":doc["@timestamp"],"gte":str(int(datetime.fromisoformat(doc["@timestamp"]).timestamp()*1000)-8*86400000)}}},*criteria]
        body={"size":1,"query":{"bool":{"filter":terms}},"sort":[{"@timestamp":"desc"},{"event_id":"desc"}]}
        reply=es.post("/"+AUDIT+"*/_search",json=body)
        reply.raise_for_status()
        hits=reply.json()["hits"]["hits"]
        return hits[0]["_source"] if hits else {}
    close={"session_close","ssh_logout","user_end","user_logout","logged-out","user-logout","wtmp_logout"}
    for by in ("session","tty"):
        if not doc.get(by): continue
        identity=[{"term":{by:doc[by]}},{"term":{"category":"auth"}}]
        if by=="session" and not doc.get("boot"): continue
        if by=="session": identity.append({"term":{"boot":doc["boot"]}})
        else:
            if not doc.get("user"): continue
            identity.append({"bool":{"should":[{"term":{"user":doc["user"]}},{"term":{"action":"wtmp_logout"}}],"minimum_should_match":1}})
        activity={"bool":{"should":[{"exists":{"field":"source_ip"}},{"terms":{"action":sorted(close)}}],"minimum_should_match":1}}
        prev=latest([*identity,activity])
        if prev.get("action") in close: return doc
        if prev.get("action") in ("ssh_failed","user_login_failed"): continue
        if prev.get("source_ip") and prev.get("user",doc.get("user"))==doc.get("user"):
            return {**doc,"source_ip":prev["source_ip"],"login_event":prev["event_id"],"session_link":by}
        if by=="session":
            # A completed SSH transport also records peer IP at logout. The kernel session
            # number, boot ID, account and node must all match this sudo event.
            if doc.get("user"):
                t=int(datetime.fromisoformat(doc["@timestamp"]).timestamp()*1000)
                q={"size":1,"query":{"bool":{"filter":[*identity,{"term":{"action":"ssh_logout"}},
                        {"term":{"user":doc["user"]}},{"exists":{"field":"source_ip"}},
                        {"range":{"@timestamp":{"gte":t,"lte":t+8*86400000}}}]}},"sort":[{"@timestamp":"asc"}]}
                res=es.post("/"+AUDIT+"*/_search",json=q); res.raise_for_status()
                future=res.json()["hits"]["hits"]
                if future:
                    found=future[0]["_source"]
                    return {**doc,"source_ip":found["source_ip"],"login_event":found["event_id"],"session_link":"session_and_sshd_logout"}
            opened=latest([*identity,{"term":{"action":"session_open"}}])
            if opened.get("pid"):
                before=latest([{"term":{"boot":doc["boot"]}},{"term":{"pid":opened["pid"]}},{"term":{"user":doc.get("user","")}},
                    {"terms":{"action":["ssh_login","ssh_logout","session_close"]}},
                    {"range":{"@timestamp":{"lte":opened["@timestamp"],"gte":int(datetime.fromisoformat(opened["@timestamp"]).timestamp()*1000)-60000}}}])
                if before.get("action")=="ssh_login" and before.get("source_ip"):
                    return {**doc,"source_ip":before["source_ip"],"login_event":before["event_id"],"session_link":"session_and_sshd_pid"}
    return doc
def reconcile(es,cursor):
    body={"size":32,"query":{"bool":{"filter":[{"term":{"action":"sudo_command"}},{"range":{"@timestamp":{"gte":"now-8d"}}}],
                                     "must_not":[{"exists":{"field":"source_ip"}}]}},
          "sort":[{"@timestamp":"asc"},{"event_id":"asc"}]}
    if cursor: body["search_after"]=cursor
    response=es.post("/"+AUDIT+"*/_search",json=body); response.raise_for_status()
    hits=response.json()["hits"]["hits"]
    for hit in hits:
        doc=linked(es,hit["_source"])
        if doc.get("login_event"):
            patch={k:doc[k] for k in ("source_ip","login_event","session_link")}
            result=es.post("/"+hit["_index"]+"/_update/"+hit["_id"],json={"doc":patch})
            result.raise_for_status()
    return hits[-1]["sort"] if len(hits)==32 else None

def main():
    es=client("dke_auditor","ES_PASSWORD")
    consumer=Consumer({"bootstrap.servers":"broker-0:9092,broker-1:9092,broker-2:9092","group.id":"dke-host-es-v1",
                       "enable.auto.commit":False,"auto.offset.reset":"earliest","isolation.level":"read_committed"})
    running=True
    def stop(*_):
        nonlocal running
        running=False
    signal.signal(signal.SIGTERM,stop)
    consumer.subscribe(["dke.host.audit"])
    last_check=0; cursor=None
    try:
        while running:
            if time.monotonic()-last_check>=25:
                last_check=time.monotonic()
                try: cursor=reconcile(es,cursor)
                except Exception as err: print("session enrichment deferred",type(err).__name__,flush=True)
            batch=consumer.consume(400,timeout=1)
            if not batch:
                if consumer.assignment(): Path("/tmp/host-index-ready").touch()
                continue
            while running:
                try:
                    lines=[]
                    for m in batch:
                        if m.error(): raise KafkaException(m.error())
                        doc=normalize(json.loads(m.value()))
                        if doc is None: continue
                        doc=linked(es,doc)
                        id_=doc["event_id"]
                        lines.extend([json.dumps({"index":{"_index":AUDIT+id_[:8],"_id":id_}}),json.dumps(doc,ensure_ascii=False)])
                    if not lines:
                        consumer.commit(asynchronous=False); Path("/tmp/host-index-ready").touch(); break
                    r=es.post("/_bulk",content=("\n".join(lines)+"\n").encode(),headers={"Content-Type":"application/x-ndjson"},timeout=45)
                    r.raise_for_status()
                    if r.json()["errors"]: raise RuntimeError("bulk item failure")
                    consumer.commit(asynchronous=False); Path("/tmp/host-index-ready").touch()
                    break
                except Exception as err:
                    Path("/tmp/host-index-ready").unlink(missing_ok=True)
                    print("audit batch deferred",type(err).__name__,flush=True)
                    time.sleep(2)
    finally: consumer.close(); es.close()
if __name__=="__main__": main()
