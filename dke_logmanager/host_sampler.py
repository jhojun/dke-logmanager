"""Durable node-local metric and socket sampling with idempotent writes to daily indices."""
import base64
from datetime import datetime,timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import time
from urllib.request import Request,urlopen
from session_origin import logind,history
from host_schema import AUDIT,METRICS,day

NODE=os.environ.get("NODE_NAME","")
STATE=Path("/state")
def stamp(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat(timespec="milliseconds")
def cpu():
    x=list(map(int,Path("/host/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(x),x[3]+x[4]
def metrics(prev,cur,elapsed):
    mem={line.split(":")[0]:int(line.split()[1])*1024 for line in Path("/host/meminfo").read_text().splitlines()}
    totals=[line.split(":")[1].split() for line in Path("/hostnet/dev").read_text().splitlines() if ":" in line and line.split(":")[0].strip()!="lo"]
    return {"cpu_percent":round(100*(1-(cur[1]-prev[1])/max(1,cur[0]-prev[0])),2),
            "memory_percent":round(100*(1-mem["MemAvailable"]/mem["MemTotal"]),2),"memory_total_bytes":mem["MemTotal"],
            "memory_available_bytes":mem["MemAvailable"],"load1":float(Path("/host/loadavg").read_text().split()[0]),
            "network_rx_bytes":sum(int(x[0]) for x in totals),"network_tx_bytes":sum(int(x[8]) for x in totals),
            "interval_seconds":round(elapsed,2)}
def address(field):
    a,p=field.split(":")
    raw=b"".join(bytes.fromhex(a[i:i+8])[::-1] for i in range(0,len(a),8))
    return str(ipaddress.ip_address(raw)),str(int(p,16))
def sockets():
    out={}
    for table in ("tcp","tcp6","udp","udp6"):
        path=Path("/hostnet")/table
        if not path.exists() and table.endswith("6"): continue
        for line in path.read_text().splitlines()[1:]:
            parts=line.split()
            if len(parts)<10 or parts[9]=="0": continue
            local,sp=address(parts[1]); remote,dp=address(parts[2])
            if ipaddress.ip_address(local).is_loopback or ipaddress.ip_address(remote).is_loopback: continue
            key=(table,parts[9],local,sp,remote,dp)
            out[key]={"transport":table,"source_ip":local,"source_port":sp,"dest_ip":remote,"dest_port":dp,"uid":parts[7]}
    return out
def queue(db,prefix,key,ts,doc):
    id_=day(ts)+"-"+hashlib.sha256((NODE+"|"+key).encode()).hexdigest()
    body={**doc,"node":NODE,"@timestamp":stamp(ts)}
    if prefix==AUDIT: body["event_id"]=id_
    db.execute("INSERT OR REPLACE INTO pending(id,idx,body) VALUES(?,?,?)",(id_,prefix+day(ts),json.dumps(body)))
def flush(db):
    rows=db.execute("SELECT id,idx,body FROM pending ORDER BY rowid LIMIT 300").fetchall()
    if not rows: return
    body="\n".join(line for id_,idx,doc in rows for line in (json.dumps({"index":{"_id":id_,"_index":idx}}),doc))+"\n"
    cred=base64.b64encode(("dke_sampler:"+os.environ["ES_PASSWORD"]).encode()).decode()
    req=Request("http://es:9200/_bulk",data=body.encode(),headers={"Content-Type":"application/x-ndjson","Authorization":"Basic "+cred})
    with urlopen(req,timeout=8) as r: reply=json.load(r)
    if reply["errors"]: raise RuntimeError("bulk item failure")
    with db: db.executemany("DELETE FROM pending WHERE id=?",[(r[0],) for r in rows])
def main():
    with sqlite3.connect(STATE/"host-samples.sqlite") as db:
        db.execute("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY,idx TEXT,body TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS wtmp_cursor(file TEXT PRIMARY KEY,pos INTEGER)")
        boot=Path("/host/boot-id").read_text().strip(); recent_origins={}
        prev_cpu=cpu(); prev_time=time.monotonic(); minute=None; previous=None
        while True:
            time.sleep(3)
            now=time.time()
            current=sockets()
            with db:
                history(db,Path("/hostlogs"),now,lambda key,ts,row:queue(db,AUDIT,key,ts,row))
                origins=logind(Path("/host-sessions"),boot)
                for sid,(started,row) in origins.items():
                    if sid not in recent_origins or now-recent_origins[sid]>1800:
                        observed=started if sid not in recent_origins and now-7*86400<started<=now else now
                        queue(db,AUDIT,"logind|"+boot+"|"+sid+"|"+str(int(observed)),observed,row)
                        recent_origins[sid]=now
                recent_origins={sid:v for sid,v in recent_origins.items() if sid in origins}
                for key in current.keys()-(previous or {}).keys():
                    action="socket_present" if previous is None else "socket_open"
                    queue(db,AUDIT,f"{action}|{key}|{now}",now,{**current[key],"category":"socket","action":action,"dataset":"proc.net","quality":"sampled_3s"})
                if previous is not None:
                    for key in previous.keys()-current.keys():
                        queue(db,AUDIT,f"close|{key}|{now}",now,{**previous[key],"category":"socket","action":"socket_close","dataset":"proc.net","quality":"sampled_3s"})
                if minute!=int(now)//60:
                    new=cpu(); mono=time.monotonic()
                    queue(db,METRICS,str(int(now)//60),now,metrics(prev_cpu,new,mono-prev_time))
                    prev_cpu,prev_time,minute=new,mono,int(now)//60
            previous=current
            try:
                flush(db); Path("/tmp/sampler-ready").touch()
            except (OSError,RuntimeError) as e:
                Path("/tmp/sampler-ready").unlink(missing_ok=True)
                print("deferred write",type(e).__name__,flush=True)
if __name__=="__main__": main()
