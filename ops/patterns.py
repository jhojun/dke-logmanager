"""Upgrade only the operational log reader and writer, then migrate already stored groups."""
import json
from pathlib import Path
import subprocess

from deploy import K, cm, secret


def job(action, code):
    # Reuse the running indexer's offline wheelhouse, dependency lock, mounts and pod security.
    live = json.loads(subprocess.check_output(K + ["get", "deploy/indexer", "-o", "json"]))
    spec = live["spec"]["template"]["spec"]
    spec["restartPolicy"] = "Never"
    for volume in spec["volumes"]:
        if volume["name"] == "code":
            volume["configMap"]["name"] = code
    worker = next(c for c in spec["containers"] if c["name"] == "indexer")
    worker["name"] = action
    worker["command"] = ["python", "-m", "dke_logmanager.pattern_maintenance", action]
    worker.pop("readinessProbe", None)
    if action == "setup":
        worker["env"] = [v for v in worker["env"] if v["name"] != "ES_PASSWORD"] + [secret("ES_ADMIN", "es-admin")]
    manifest = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"generateName": f"pattern-{action}-"},
                "spec": {"backoffLimit": 2, "ttlSecondsAfterFinished": 3600, "activeDeadlineSeconds": 5400,
                         "template": {"spec": spec}}}
    name = subprocess.check_output(K + ["create", "-f", "-", "-o", "name"],
                                   input=json.dumps(manifest).encode()).decode().strip()
    print(name, flush=True)
    subprocess.run(K + ["wait", "--for=condition=complete", name, "--timeout=90m"], check=True)


def main():
    code = cm("code", sorted(p for p in Path("dke_logmanager").glob("*.py") if not p.name.startswith("discord_")))
    job("setup", code)
    for name in ("api", "indexer"):
        patch = {"spec": {"template": {"spec": {"volumes": [{"name": "code", "configMap": {"name": code}}]}}}}
        subprocess.run(K + ["patch", "deploy/" + name, "--type=strategic", "-p", json.dumps(patch)], check=True)
        subprocess.run(K + ["rollout", "status", "deploy/" + name, "--timeout=5m"], check=True)
    job("migrate", code)


if __name__ == "__main__":
    main()
