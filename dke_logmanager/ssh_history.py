"""Publish MN's narrow, read-only handoff; the SSH timer sends alerts without Kubernetes."""
import hashlib
import json
from pathlib import Path
import time
from datetime import datetime
from host_sampler import flush
from host_schema import AUDIT,day
import sqlite3
def main():
    last=None
    with sqlite3.connect("/tmp/ssh-history.sqlite") as db:
        db.execute("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY,idx TEXT,body TEXT)")
        while True:
            try:
                latest=json.loads(Path("/snapshots/status.json").read_text())
                if latest["at"]!=last:
                    samples={}
                    for arch in sorted(Path("/snapshots").glob("????-??-??.jsonl")):
                        for record in arch.read_text().splitlines():
                            try: item=json.loads(record)
                            except ValueError: continue
                            if (last is None or item["at"]>last) and time.time()-datetime.fromisoformat(item["at"]).timestamp()<8*86400:
                                samples[item["at"]]=item
                    samples[latest["at"]]=latest
                    with db:
                        for data in samples.values():
                            ts=datetime.fromisoformat(data["at"]).timestamp()
                            for node,result in data["nodes"].items():
                                id_=day(ts)+"-"+hashlib.sha256((node+"|"+data["at"]).encode()).hexdigest()
                                doc={"node":node,"@timestamp":data["at"],"category":"ssh","action":"ssh_reachable" if result=="up" else "ssh_unreachable",
                                     "dataset":"mn.ssh_monitor","event_id":id_,"quality":"응답 정상" if result=="up" else result}
                                db.execute("INSERT OR REPLACE INTO pending VALUES(?,?,?)",(id_,AUDIT+day(ts),json.dumps(doc)))
                    last=latest["at"]
                flush(db)
                Path("/tmp/sampler-ready").touch()
            except (OSError,ValueError,RuntimeError,KeyError) as e:
                Path("/tmp/sampler-ready").unlink(missing_ok=True)
                print("SSH sample deferred",type(e).__name__,flush=True)
            time.sleep(15)
if __name__=="__main__": main()
