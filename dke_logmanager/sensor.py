"""Node-local measurements from two narrowly mounted, read-only Linux proc files."""
import json
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

latest = None

def cpu():
    values = [int(x) for x in Path("/host/stat").read_text().splitlines()[0].split()[1:9]]
    return sum(values), values[3] + values[4]

def sample():
    global latest
    previous = cpu()
    while True:
        time.sleep(2)
        current = cpu()
        period = current[0] - previous[0]
        idle = current[1] - previous[1]
        previous = current
        if period <= 0:
            continue
        memory = {line.split(":")[0]: int(line.split()[1]) for line in Path("/host/meminfo").read_text().splitlines()}
        latest = {"observed_at":datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  "cpu_percent":round(100*(1-idle/period),2),"cpu_interval_seconds":2,
                  "memory_percent":round(100*(1-memory["MemAvailable"]/memory["MemTotal"]),2),
                  "memory_total_bytes":memory["MemTotal"]*1024,"memory_available_bytes":memory["MemAvailable"]*1024}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/snapshot":
            self.send_error(404)
            return
        body = json.dumps(latest or {}).encode()
        self.send_response(200 if latest else 503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_):
        pass

if __name__ == "__main__":
    Thread(target=sample, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 9108), Handler).serve_forever()
