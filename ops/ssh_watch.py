"""MN timer: verify fresh SSH transports and queue state transitions transactionally."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timedelta,timezone
import json
import logging
import os
from pathlib import Path
import socket
import sqlite3
import time
from urllib.request import Request,urlopen

STATE=Path.home()/".local/state/dke-logmanager"
ADDRESS = os.environ.get("DKE_SSH_HOST", "")
BASE_PORT = int(os.environ.get("DKE_SSH_BASE_PORT", "22000"))
if not 1 <= BASE_PORT <= 65527:
    raise ValueError("DKE_SSH_BASE_PORT must leave room for nine consecutive ports")
PORTS = {BASE_PORT: "MN", **{BASE_PORT+i: f"SN{i:02d}" for i in range(1, 9)}}
def probe(port,known):
    import paramiko
    target = ADDRESS if port == 22 else f"[{ADDRESS}]:{port}"
    keys=known.lookup(target)
    if not keys: return "호스트 키 미등록"
    try:
        with socket.create_connection((ADDRESS,port),timeout=4) as sock, paramiko.Transport(sock) as ssh:
            ssh.banner_timeout=4
            ssh.start_client(timeout=5)
            key=ssh.get_remote_server_key()
            if not known.check(target,key): return "호스트 키 불일치"
            return "up"
    except (socket.timeout,TimeoutError): return "시간 초과"
    except ConnectionRefusedError: return "연결 거부"
    except (OSError,EOFError,paramiko.SSHException): return "SSH 협상 또는 경로 오류"

def transitions(db,states,stamp):
    prev=dict(db.execute("SELECT port,state FROM nodes"))
    down=[p for p,v in states.items() if v!="up" and prev.get(p,"up")=="up"]
    recovered=[p for p,v in states.items() if v=="up" and p in prev and prev[p]!="up"]
    alerts=[]
    if len(states)==9 and all(v!="up" for v in states.values()) and down:
        alerts.append("공통 접속 주소에서 9개 SSH 포트 모두 응답 검증 실패")
    else:
        alerts.extend(f"{PORTS[p]} SSH 가용성 점검 실패 · 포트 {p} · {states[p]}" for p in down)
    if recovered:
        alerts.append("SSH 응답 복구 · "+", ".join(f"{PORTS[p]} ({p})" for p in recovered))
    with db:
        db.executemany("INSERT OR REPLACE INTO nodes(port,state,at) VALUES(?,?,?)",
                       [(p,v,stamp) for p,v in states.items()])
        db.executemany("INSERT INTO outbox(message) VALUES(?)",[(f"{stamp} · {m}",) for m in alerts])
def main():
    if not ADDRESS:
        raise SystemExit("Set DKE_SSH_HOST to the SSH gateway hostname")
    import paramiko
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    known=paramiko.HostKeys(str(Path.home()/".ssh/known_hosts"))
    with ThreadPoolExecutor(max_workers=9) as pool:
        states=dict(zip(PORTS,pool.map(lambda p:probe(p,known),PORTS)))
        retry=[p for p,v in states.items() if v!="up"]
        if retry:
            time.sleep(10)
            states.update(zip(retry,pool.map(lambda p:probe(p,known),retry)))
    STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
    with sqlite3.connect(STATE/"ssh-watch.sqlite") as db:
        db.executescript("CREATE TABLE IF NOT EXISTS nodes(port INTEGER PRIMARY KEY,state TEXT,at TEXT);"
                         "CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY,message TEXT);")
        stamp=datetime.now(timezone.utc).isoformat(timespec="seconds")
        transitions(db,states,stamp)
        public=Path(os.environ.get("DKE_SSH_SNAPSHOT_DIR", "/var/lib/dke-logmanager/ssh-public"))
        public.mkdir(mode=0o755,exist_ok=True)
        public.chmod(0o755)
        line=json.dumps({"at":stamp,"nodes":{PORTS[p].lower():v for p,v in states.items()}})
        dayfile=public/(stamp[:10]+".jsonl")
        with dayfile.open("a") as fp: fp.write(line+"\n")
        dayfile.chmod(0o644)
        oldest=(datetime.now(timezone.utc)-timedelta(days=8)).date().isoformat()
        for archive in public.glob("????-??-??.jsonl"):
            if archive.stem<oldest: archive.unlink()
        tmp=public/"status.next"
        tmp.write_text(line)
        tmp.chmod(0o644)
        tmp.replace(public/"status.json")
        hook=STATE/"discord-webhook"
        if hook.is_file():
            for id_,msg in db.execute("SELECT id,message FROM outbox ORDER BY id LIMIT 16").fetchall():
                body=json.dumps({"content":msg,"allowed_mentions":{"parse":[]}}).encode()
                req=Request(hook.read_text().strip()+"?wait=true",data=body,headers={"Content-Type":"application/json","User-Agent":"DKE-LogManager/1.0"})
                try:
                    with urlopen(req,timeout=8) as r: r.read()
                except OSError as e:
                    print("Discord delivery deferred",getattr(e,"code",type(e).__name__))
                    break
                with db: db.execute("DELETE FROM outbox WHERE id=?",(id_,))
        print("SSH verified",sum(v=="up" for v in states.values()),"/ 9; queued",db.execute("SELECT count(*) FROM outbox").fetchone()[0])
if __name__=="__main__": main()
