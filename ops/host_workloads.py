"""Construct the two host-history DaemonSets from node-local read-only sources."""
import os
import json
import subprocess
from pathlib import Path
from deploy import K,IMAGE,GUARD,config,mount,secret,deployment,cm

def daemon(name,code,script,host_inputs,credentials,user,extra_volumes=(),extra_mounts=()):
    labels={"app":"dke-"+name}
    vols=[config("code",code),{"name":"tmp","emptyDir":{}},*extra_volumes]
    mounts=[mount("code","/app"),mount("tmp","/tmp",False),*extra_mounts]
    for vol,path,dest,typ in host_inputs:
        vols.append({"name":vol,"hostPath":{"path":path,"type":typ}})
        mounts.append(mount(vol,dest))
    c={"name":name,"image":IMAGE,"command":["python","-B","/app/"+script],
       "env":[secret("ES_PASSWORD",credentials),{"name":"NODE_NAME","valueFrom":{"fieldRef":{"fieldPath":"spec.nodeName"}}}],
       "securityContext":GUARD,"volumeMounts":mounts,"resources":{"requests":{"cpu":"15m","memory":"30Mi"},"limits":{"cpu":"350m","memory":"128Mi"}}}
    if name=="host-sampler": c["readinessProbe"]={"exec":{"command":["test","-f","/tmp/sampler-ready"]},"periodSeconds":8}
    pod={"terminationGracePeriodSeconds":5,"nodeSelector":{"kubernetes.io/os":"linux"},"automountServiceAccountToken":False,"volumes":vols,"containers":[c],
         "securityContext":{"runAsNonRoot":True,"runAsUser":user,"runAsGroup":user,"supplementalGroups":[4],"seccompProfile":{"type":"RuntimeDefault"}},
         "tolerations":[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}]}
    doc={"kind":"DaemonSet","apiVersion":"apps/v1","metadata":{"name":name},
         "spec":{"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":3}},"selector":{"matchLabels":labels},"template":{"metadata":{"labels":labels},"spec":pod}}}
    subprocess.run(K+["apply","-f","-"],input=json.dumps(doc).encode(),check=True)
def install():
    base=Path("dke_logmanager")
    auth=cm("auth-minutes",[base/"shipper.py"])
    sampler=cm("node-sampler",[base/n for n in ("host_sampler.py","session_origin.py","host_schema.py")])
    code=cm("ssh-history",[base/n for n in ("ssh_history.py","host_sampler.py","session_origin.py","host_schema.py")])
    daemon("auth-minutes",auth,"shipper.py",[("logs","/var/log","/hostlogs","Directory")],"es-shipper",10001)
    daemon("host-sampler",sampler,"host_sampler.py",[
        ("stat","/proc/stat","/host/stat","File"),("mem","/proc/meminfo","/host/meminfo","File"),
        ("boot","/proc/sys/kernel/random/boot_id","/host/boot-id","File"),("sessions","/run/systemd/sessions","/host-sessions","Directory"),
        ("logs","/var/log","/hostlogs","Directory"),("load","/proc/loadavg","/host/loadavg","File"),("net","/proc/1/net","/hostnet","Directory")],"es-sampler",1000,
        [{"name":"state","hostPath":{"path":"/var/lib/dke-logmanager/fluent-state","type":"Directory"}}],[mount("state","/state",False)])
    subprocess.run(K+["rollout","status","ds/auth-minutes","--timeout=4m"],check=True)
    subprocess.run(K+["delete","deployment","auth-counter","--ignore-not-found"],check=True)

    service={"name":"ssh-history","image":IMAGE,"command":["python","-B","/app/ssh_history.py"],"env":[secret("ES_PASSWORD","es-sampler")],
             "volumeMounts":[mount("code","/app"),mount("snapshots","/snapshots"),mount("tmp","/tmp",False)],"securityContext":GUARD,
             "resources":{"requests":{"cpu":"5m","memory":"20Mi"},"limits":{"cpu":"120m","memory":"64Mi"}},
             "readinessProbe":{"exec":{"command":["test","-f","/tmp/sampler-ready"]},"periodSeconds":8}}
    deployment("ssh-history",{"nodeSelector":{"kubernetes.io/hostname":"mn"},"automountServiceAccountToken":False,
        "tolerations":[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}],
        "securityContext":{"runAsNonRoot":True,"runAsUser":10001,"runAsGroup":10001,"seccompProfile":{"type":"RuntimeDefault"}},
        "containers":[service],"volumes":[config("code",code),{"name":"tmp","emptyDir":{}},
                {"name":"snapshots","hostPath":{"path":os.environ.get("DKE_SSH_SNAPSHOT_DIR", "/var/lib/dke-logmanager/ssh-public"),"type":"Directory"}}]})
