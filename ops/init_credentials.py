"""Initialize only missing project passwords without putting secrets in arguments or files."""
import base64
import json
import secrets
import subprocess
import sys

for name in ("es-admin", "es-reader", "es-shipper", "es-indexer", "es-sampler", "es-auditor"):
    cmd = ["kubectl", "-n", "dke-logmanager"]
    present = subprocess.check_output(cmd + ["get", "secret", name, "--ignore-not-found", "-o", "name"])
    if present.strip():
        continue
    value = base64.b64encode(secrets.token_urlsafe(35).encode()).decode()
    secret = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name}, "data": {"password": value}}
    subprocess.run(cmd + ["create", "-f", "-"], input=json.dumps(secret).encode(), check=True)
