"""Minute-level authentication counters. Stable per-node counters from the current and previous authentication file."""
import base64
import json
import os
import re
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

KST = timezone(timedelta(hours=9))
ROOT = Path(os.getenv("AUTH_LOG_DIR", "/hostlogs"))
INDEX = "dke-auth-minutes-v1"
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
STAMP = re.compile(r"^([A-Z][a-z]{2})\s+(\d+) (\d\d):(\d\d):(\d\d) ")
CATEGORIES = ("ssh_failed","ssh_login","sudo_count")

def minute_of(line, now):
    m = STAMP.match(line)
    if m:
        month, day, h, minute, sec = m.groups()
        local = now.astimezone(KST)
        t = datetime(local.year, MONTHS.index(month)+1, int(day), int(h), int(minute), int(sec), tzinfo=KST)
        if t > local + timedelta(days=1):
            t = t.replace(year=t.year-1)
    else:
        t = datetime.fromisoformat(line.split(" ",1)[0].replace("Z","+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=KST)
    return int(t.timestamp())//60

def classify(line):
    if re.search(r"\bsshd(?:-session)?\[\d+\]: Failed (?:password|publickey|keyboard-interactive)",line):
        return "ssh_failed"
    if re.search(r"\bsshd(?:-session)?\[\d+\]: Accepted (?:password|publickey|keyboard-interactive)",line):
        return "ssh_login"
    if re.search(r"\bsudo(?:\[\d+\])?:",line) and "COMMAND=" in line:
        return "sudo_count"
    return None

def snapshot(start, end, now):
    current = ROOT / "auth.log"
    identity = current.stat().st_ino
    earliest, counts = None, {}
    for path in (ROOT / "auth.log.1", current):
        if not path.exists():
            continue
        with path.open(errors="replace") as handle:
            for line in handle:
                try:
                    t = minute_of(line, now)
                except (ValueError, IndexError):
                    if classify(line):
                        raise ValueError("unrecognized authentication event timestamp")
                    continue
                earliest = t if earliest is None else min(earliest,t)
                if start <= t < end:
                    kind = classify(line)
                    if kind:
                        counts.setdefault(t, Counter())[kind] += 1
    if current.stat().st_ino != identity:
        raise OSError("rotation in progress")
    # The minute containing the earliest retained line can be incomplete.
    rows = []
    for t in range(max(start,earliest+1) if earliest is not None else end,end):
        events = counts.get(t,{})
        rows.append({"host":os.environ["NODE_NAME"],"minute":datetime.fromtimestamp(t*60,timezone.utc).isoformat(),
                     **{k:events.get(k,0) for k in CATEGORIES}})
    return rows

def publish(rows):
    if not rows:
        return
    bulk = []
    for row in rows:
        bulk.extend([json.dumps({"index":{"_id":row["host"]+"_"+row["minute"]}}),json.dumps(row)])
    credential = base64.b64encode(("dke_shipper:"+os.environ["ES_PASSWORD"]).encode()).decode()
    req = Request("http://es:9200/"+INDEX+"/_bulk",data=("\n".join(bulk)+"\n").encode(),
                  headers={"Content-Type":"application/x-ndjson","Authorization":"Basic "+credential})
    with urlopen(req, timeout=12) as resp:
        if json.load(resp)["errors"]:
            raise RuntimeError("bulk index failed")

if __name__ == "__main__":
    last = 0
    while True:
        now = datetime.now(timezone.utc)
        end = int(now.timestamp())//60
        if end != last:
            try:
                # Re-read two completed minutes for delayed syslog writes. Retry after transient failure.
                start = max(end-1440,last-2) if last else end-1440
                rows = snapshot(start,end,now)
                publish(rows)
                last = end
                print("Published minute buckets:",len(rows),flush=True)
            except Exception as exc:
                print("Telemetry unavailable:",type(exc).__name__,flush=True)
        time.sleep(10)
