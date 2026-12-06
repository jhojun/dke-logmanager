"""Deploy immutable app/config snapshots, seed Elasticsearch, then publish the query API."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
K = ["kubectl","-n","dke-logmanager"]
IMAGE = "docker.io/library/python:3.10-slim-bookworm@sha256:5be5aaecb962a41567bc8041f1e9e3432cb085b037fe057f9a562630b2e4b370"
GUARD = {"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}
context = {"runAsUser":10001,"runAsGroup":10001,"runAsNonRoot":True,"seccompProfile":{"type":"RuntimeDefault"}}

def apply(kind,name,**fields):
    version = {"Job":"batch/v1","Deployment":"apps/v1"}.get(kind,"v1")
    body={"apiVersion":version,"kind":kind,"metadata":{"name":name},**fields}
    subprocess.run(K+["apply","-f","-"],input=json.dumps(body).encode(),check=True)

def cm(label,paths):
    data={p.name:p.read_text() for p in paths}
    digest=hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()[:12]
    name="dke-"+label+"-"+digest
    apply("ConfigMap",name,immutable=True,data=data)
    return name

def secret(env,name):
    return {"name":env,"valueFrom":{"secretKeyRef":{"name":name,"key":"password"}}}

def mount(name,path,ro=True):
    return {"name":name,"mountPath":path,"readOnly":ro}

def container(name,cmd,env,mounts,mem="1Gi",cpu="2"):
    return {"name":name,"image":IMAGE,"command":cmd,"env":env,"volumeMounts":mounts,"securityContext":GUARD,
            "resources":{"requests":{"cpu":"100m","memory":"96Mi"},"limits":{"cpu":cpu,"memory":mem}}}

def config(name,cmname):
    return {"name":name,"configMap":{"name":cmname}}

def deployment(name,spec):
    label={"app":"dke-"+name}
    strategy={"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":0,"maxSurge":1}} if name=="api" else {"type":"Recreate"}
    apply("Deployment",name,spec={"replicas":1,"strategy":strategy,"selector":{"matchLabels":label},
                                "template":{"metadata":{"labels":label},"spec":spec}})

def main():
    subprocess.run(["python3","ops/init_credentials.py"],check=True)
    code=cm("code",sorted(f for f in Path("dke_logmanager").glob("*.py") if not f.name.startswith("discord_")))
    data=cm("casebook",[Path("data/incidents.json")])
    locks=cm("lock",[Path("requirements.lock")])
    revision=hashlib.sha256((code+data+locks+Path(__file__).read_text()).encode()).hexdigest()[:12]
    base={"nodeSelector":{"kubernetes.io/hostname":"sn01"},"automountServiceAccountToken":False,
          "securityContext":{**context,"fsGroup":10001,"fsGroupChangePolicy":"OnRootMismatch"}}
    vols=[config("code",code),config("data",data),config("lock",locks),
          {"name":"deps","emptyDir":{}},{"name":"tmp","emptyDir":{}},
          {"name":"assets","persistentVolumeClaim":{"claimName":"assets","readOnly":True}}]
    mounts=[mount("code","/app/dke_logmanager"),mount("data","/app/data"),mount("deps","/deps"),
            mount("assets","/assets"),mount("tmp","/tmp",False)]
    env=[{"name":"DKE_DATA","value":"/app/data"},{"name":"PYTHONPATH","value":"/app:/deps"},{"name":"PYTHONDONTWRITEBYTECODE","value":"1"},
         {"name":"OPENBLAS_NUM_THREADS","value":"1"},{"name":"TOKENIZERS_PARALLELISM","value":"false"}]
    installer=container("packages",["python","-m","pip","--disable-pip-version-check","install","--no-cache-dir",
                        "--no-index","--require-hashes","--find-links=/assets/wheelhouse","--target=/deps","-r","/spec/requirements.lock"],
                        [],[mount("assets","/assets"),mount("deps","/deps",False),mount("lock","/spec"),mount("tmp","/tmp",False)])
    common={**base,"volumes":vols,"initContainers":[installer]}
    seed=container("seed",["python","-m","dke_logmanager.seed"],env+[secret("ES_ADMIN","es-admin"),
                   secret("ES_READER","es-reader"),secret("ES_SHIPPER","es-shipper"),secret("ES_INDEXER","es-indexer"),secret("ES_AUDITOR","es-auditor"),secret("ES_SAMPLER","es-sampler")],mounts,"1800Mi")
    job="seed-"+revision
    apply("Job",job,spec={"backoffLimit":2,"activeDeadlineSeconds":420,
                        "template":{"spec":{**common,"restartPolicy":"Never","containers":[seed]}}})
    subprocess.run(K+["wait","--for=condition=complete","job/"+job,"--timeout=7m"],check=True)
    worker=container("indexer",["python","-m","dke_logmanager.log_indexer"],
                     env+[secret("ES_PASSWORD","es-indexer")],mounts,"2300Mi","3")
    worker["readinessProbe"]={"exec":{"command":["test","-f","/tmp/indexer-ready"]},"periodSeconds":8}
    deployment("indexer",{**common,"containers":[worker]})
    audit=container("host-indexer",["python","-m","dke_logmanager.host_indexer"],env+[secret("ES_PASSWORD","es-auditor")],mounts,"400Mi","1")
    audit["readinessProbe"]={"exec":{"command":["test","-f","/tmp/host-index-ready"]},"periodSeconds":8}
    deployment("host-indexer",{**common,"containers":[audit]})
    from host_workloads import install
    install()
    if "--ingest-only" in sys.argv:
        return
    api=container("api",["python","-m","uvicorn","dke_logmanager.app:app","--host","0.0.0.0","--port","8000","--no-access-log"],
                  env+[secret("ES_PASSWORD","es-reader"),{"name":"OPENAI_MODEL","value":os.getenv("OPENAI_MODEL","gpt-4.1-mini")}],
                  mounts+[mount("openai","/run/openai")],"2Gi","3")
    api.update({"ports":[{"containerPort":8000}],
                "readinessProbe":{"httpGet":{"path":"/readyz","port":8000},"periodSeconds":8,"timeoutSeconds":4},
                "livenessProbe":{"httpGet":{"path":"/healthz","port":8000},"periodSeconds":20,"failureThreshold":4}})
    deployment("api",{**common,"serviceAccountName":"query-api","automountServiceAccountToken":True,
                     "volumes":vols+[{"name":"openai","secret":{"secretName":"openai-api","optional":True,"defaultMode":288}}],
                     "containers":[api]})
    apply("Service","api",spec={"selector":{"app":"dke-api"},"ports":[{"name":"http","port":8000}]})
    subprocess.run(K+["rollout","status","deployment/api","--timeout=4m"],check=True)

if __name__=="__main__":
    main()
