"""Kafka-to-Elasticsearch sink. Acknowledge Kafka only after every bulk item succeeded."""
import json
from pathlib import Path
import signal
import time

from confluent_kafka import Consumer, KafkaException, TopicPartition
import httpx

from .log_store import EVENTS,GROUPS,index_for
from .log_patterns import PatternCatalog, RetryBulk, check_item, conflict, prune_patterns, send_bulk
from .search import client

TOPICS={"dke.logs.events":EVENTS,"dke.logs.groups":GROUPS}

def bulk(es,messages,catalog):
    # Coalesce consecutive materialized views in a batch. Full individual events are retained.
    docs={}
    offsets={}
    for msg in messages:
        if msg.error():
            raise KafkaException(msg.error())
        topic=msg.topic()
        prefix=TOPICS[topic]
        d=json.loads(msg.value())
        is_group=prefix==GROUPS
        identifier=d["group_id" if is_group else "event_id"]
        if msg.key().decode()!=identifier:
            raise ValueError("record key does not identify payload")
        target=(index_for(prefix,identifier),identifier)
        if not is_group or target not in docs or d["count"]>=docs[target].get("count",0):
            docs[target]=d
        part=(topic,msg.partition())
        offsets[part]=max(offsets.get(part,0),msg.offset()+1)
    # Publish newly created patterns to search before publishing their first occurrence.
    catalog.ensure((doc for (index, _), doc in docs.items() if index.startswith(GROUPS)), wait_visible=True)
    actions=[]
    for (index,identifier),doc in docs.items():
        group=index.startswith(GROUPS)
        action={"_index":index,"_id":identifier}
        if group:
            action.update(version_type="external_gte",version=doc["count"])
        actions.append(("index",action,doc))
    for (_, action, _), item in zip(actions, send_bulk(es, actions)):
        if action["_index"].startswith(GROUPS) and conflict(item):
            continue
        check_item(item)
    return [TopicPartition(t,p,o) for (t,p),o in offsets.items()]

def main():
    consumer=Consumer({"bootstrap.servers":"broker-0:9092,broker-1:9092,broker-2:9092",
        "group.id":"dke-es-indexer-v1","auto.offset.reset":"earliest","enable.auto.commit":False,
        "enable.auto.offset.store":False,"isolation.level":"read_committed","max.poll.interval.ms":600000})
    es=client("dke_indexer","ES_PASSWORD")
    catalog=PatternCatalog(es)
    next_gc=0
    running=True
    def stop(*_):
        nonlocal running
        running=False
    signal.signal(signal.SIGTERM,stop)
    consumer.subscribe(list(TOPICS))
    ready=Path("/tmp/indexer-ready")
    try:
        while running:
            if time.monotonic() >= next_gc:
                try:
                    checked = prune_patterns(es)
                    next_gc = time.monotonic() + (8 if checked == 256 else 3600)
                except (httpx.HTTPError, RuntimeError) as exc:
                    print("Pattern cleanup deferred:",type(exc).__name__,flush=True)
                    next_gc = time.monotonic() + 60
            batch=consumer.consume(256,timeout=1.0)
            if not batch:
                if consumer.assignment():
                    ready.touch()
                continue
            while running:
                try:
                    positions=bulk(es,batch,catalog)
                    break
                except (httpx.HTTPError, RetryBulk) as exc:
                    ready.unlink(missing_ok=True)
                    print("Elasticsearch temporarily unavailable:",type(exc).__name__,flush=True)
                    time.sleep(2)
            if running:
                committed=consumer.commit(offsets=positions,asynchronous=False)
                if any(p.error for p in committed):
                    raise RuntimeError("offset commit failed")
                ready.touch()
    finally:
        consumer.close()
        es.close()

if __name__=="__main__":
    main()
