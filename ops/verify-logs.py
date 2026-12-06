#!/usr/bin/env python3
"""Produce real, explicitly labeled validation Pod logs on nine nodes and follow their evidence."""
import json
import os
from pathlib import Path
import secrets
import string
import subprocess
import time
from urllib.request import urlopen

from deploy import IMAGE,K,GUARD,context
from query import connection,request

ROOT=Path(__file__).resolve().parents[1]
def get(base,path):
    with urlopen(base+path,timeout=15) as response:
        return json.load(response)

def main():
    (ROOT / "results").mkdir(exist_ok=True)
    marker="dkecheck"+"".join(secrets.choice(string.ascii_lowercase) for _ in range(10))
    name="logproof-"+marker[-10:]
    start=int(time.time()*1000)-5000
    label={"app":name}
    emit="""import sys,time,os,json
mark=os.environ['MARK']
def log(level,text):
    print(json.dumps({'level':level,'message':text+' '+mark}),flush=True)
log('INFO','component started validation')
log('warning','degraded queue validation')
print('unclassified validation '+mark,file=sys.stderr,flush=True)
for _ in range(100 if os.environ['NODE']=='sn07' else 1):
    log('ERROR','storage replication retry validation')
time.sleep(600)
"""
    c={"name":"emitter","image":IMAGE,"command":["python","-c",emit],"securityContext":GUARD,
       "env":[{"name":"MARK","value":marker},{"name":"NODE","valueFrom":{"fieldRef":{"fieldPath":"spec.nodeName"}}}],
       "resources":{"requests":{"cpu":"5m","memory":"18Mi"},"limits":{"cpu":"80m","memory":"52Mi"}}}
    manifest={"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":name},"spec":{
        "selector":{"matchLabels":label},"template":{"metadata":{"labels":label},"spec":{
          "nodeSelector":{"kubernetes.io/os":"linux"},"automountServiceAccountToken":False,
          "securityContext":context,"tolerations":[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}],
          "terminationGracePeriodSeconds":1,"containers":[c]}}}}
    subprocess.run(K+["create","-f","-"],input=json.dumps(manifest).encode(),check=True)
    try:
        subprocess.run(K+["rollout","status","ds/"+name,"--timeout=3m"],check=True)
        q=f"최근 30분 SN07 {marker} 검증 ERROR 로그가 몇 건이야?"
        with connection() as base:
            deadline=time.monotonic()+240
            while True:
                h=request(base,"/search",{"query":q})["hits"]
                if sum(x["count"] for x in h)==100: break
                if time.monotonic()>deadline: raise RuntimeError("Failed to find all 100 SN07 test events")
                time.sleep(3)
            # Each occurrence must resolve to a distinct source record, even across a window boundary.
            ids=[]
            for row in h:
                page=get(base,row["evidence"]+"/events?limit=100")
                assert page["total"]==row["count"]
                ids.extend(page["events"])
            assert len(set(ids))==len(ids)==100
            event=get(base,ids[0])
            assert event["node"]=="sn07" and event["level"]=="ERROR" and marker in event["message"]
            assert event["verification"]
            raw_consumer=subprocess.run(K+["exec","-i","deployment/indexer","-c","indexer","--",
                      "python","-",marker,str(start)],input=(ROOT/"ops/proof_kafka.py").read_bytes(),
                      check=True,stdout=subprocess.PIPE,timeout=165)
            routing=json.loads(raw_consumer.stdout)
            post=request(base,"/search",{"query":q})["hits"]
            assert sum(x["count"] for x in post)==100
            cloud=request(base,"/ask",{"query":q,"use_llm":True})
            assert cloud["llm"]["status"]=="ok" and cloud["cited_ids"]
            assert set(cloud["cited_ids"]).issubset({g["id"] for g in post})
            assert all(s["href"].startswith("/logs/groups/") for s in cloud["sources"])
            coverage=get(base,"/logs/coverage")
            assert not coverage["missing"] and len(coverage["nodes"])==9
            assert all(set(v["sources"])=={"pods","kubelet"} for v in coverage["nodes"].values())
            operational=request(base,"/ask",{"query":"최근 2시간 SN07에서 어떤 오류가 반복됐어?","use_llm":False})
            assert operational["corpus"]=="collected_logs"
            assert all(not get(base,s["href"])["verification"] for s in operational["sources"])
            ready=request(base,"/status",{"query":"현재 Ready 노드 수"})
            assert ready["total"]==9
            report={"checked_at":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"marker":marker,
                    "coverage":coverage,"nodes_ready":ready["ready"],"sn07_emitted":100,"sn07_unique_evidence":len(set(ids)),
                    "groups":[{"href":g["evidence"],"count":g["count"]} for g in post],
                    "sample_event":ids[0],"kafka":routing,"openai":cloud["llm"],"generated_answer":cloud["answer"],
                    "cited_ids":cloud["cited_ids"],"operational_sn07_groups":[s["href"] for s in operational["sources"]]}
            (ROOT/"results/logs-live-check.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
            print("Verified",marker,"9 nodes, both sources, 100 unique SN07 events,",routing,"OpenAI:",cloud["llm"]["status"],flush=True)
    finally:
        subprocess.run(K+["delete","ds",name,"--ignore-not-found","--wait=false"],check=False)

if __name__=="__main__":
    main()
