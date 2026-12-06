"""Run in the indexer Pod for a labeled transport replay and alert-routing verification."""
from collections import Counter
import json
import re
import sys
import time
from confluent_kafka import Consumer, Producer, TopicPartition

marker,start=sys.argv[1],int(sys.argv[2])
assert re.fullmatch("dkecheck[a-z]{10}",marker)
bootstrap="broker-0:9092,broker-1:9092,broker-2:9092"

def read_marker(topic):
    c=Consumer({"bootstrap.servers":bootstrap,"group.id":"proof-reader-"+marker,
                "enable.auto.commit":False,"isolation.level":"read_committed","auto.offset.reset":"earliest"})
    try:
        parts=list(c.list_topics(topic,8).topics[topic].partitions)
        offsets=c.offsets_for_times([TopicPartition(topic,p,start) for p in parts],timeout=8)
        starts=[]
        for p in offsets:
            lo,hi=c.get_watermark_offsets(p,timeout=8)
            if p.offset>=0:
                starts.append(TopicPartition(topic,p.partition,max(lo,p.offset)))
        if not starts: return []
        c.assign(starts)
        result=[]
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            m=c.poll(1)
            if m is None:
                if result: break
                continue
            if m.error(): continue
            if marker.encode() in m.value():
                result.append((m.key(),m.value(),json.loads(m.value())))
        return result
    finally:
        c.close()

raw=read_marker("dke.logs.raw")
sample=next((k,v) for k,v,d in raw if d.get("node")=="sn07" and marker in d.get("message","")
            and '"ERROR"' in d["message"] and d.get("pod","").startswith("logproof-"))
# Replay an exact byte copy of one of the deliberately emitted test records.
producer=Producer({"bootstrap.servers":bootstrap,"acks":"all","enable.idempotence":True})
receipt=[]
def delivered(err,msg):
    if err: raise RuntimeError(str(err))
    receipt.append((msg.partition(),msg.offset()))
producer.produce("dke.logs.raw",key=sample[0],value=sample[1],on_delivery=delivered)
if producer.flush(10) or not receipt: raise RuntimeError("test replay not acknowledged")
partition,offset=receipt[0]
monitor=Consumer({"bootstrap.servers":bootstrap,"group.id":"dke-log-streams-v1","enable.auto.commit":False})
try:
    end=time.monotonic()+30
    while time.monotonic()<end:
        p=monitor.committed([TopicPartition("dke.logs.raw",partition)],timeout=5)[0]
        if p.offset>offset: break
        time.sleep(1)
    else: raise RuntimeError("Streams has not committed the replay")
finally:
    monitor.close()

def counts(topic):
    rows=[d for _,_,d in read_marker(topic) if d.get("verification") is True and marker in d.get("message","")]
    return dict(Counter(d["level"] for d in rows))
expected={"INFO":9,"WARN":9,"ERROR":108,"UNKNOWN":9}
end=time.monotonic()+50
while True:
    alerts,events=counts("dke.logs.alerts"),counts("dke.logs.events")
    if alerts=={"WARN":9,"ERROR":108} and events==expected: break
    if time.monotonic()>end: raise RuntimeError(f"proof counts: {alerts}, {events}")
    time.sleep(1)
print(json.dumps({"events":events,"alerts":alerts,"replayed_raw_records":1,"consumed_replay_offset":offset}))
