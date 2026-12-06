"""Deploy one read-only pod/journal collector on each Linux node including MN."""
import json
from pathlib import Path
import subprocess
import time
from deploy import K, GUARD, apply, cm, config, mount

IMAGE="cr.fluentbit.io/fluent/fluent-bit:4.2.3@sha256:a5761fa961cb22dd0875883a4d446b1acd99d4935d77358aa9f50ee177e44fe2"

def main():
    cfg=cm("fluent",sorted(Path("pipeline/fluent-bit").glob("*")))
    existing=subprocess.check_output(K+["get","cm","log-collection-start","--ignore-not-found","-o","name"])
    if not existing.strip():
        apply("ConfigMap","log-collection-start",immutable=True,data={"epoch":str(int(time.time())-7200)})
    label={"app":"dke-collector"}
    cont={"name":"fluent-bit","image":IMAGE,"args":["-c","/conf/fluent-bit.conf"],
          "env":[{"name":"NODE_NAME","valueFrom":{"fieldRef":{"fieldPath":"spec.nodeName"}}},
                 {"name":"COLLECT_FROM","valueFrom":{"configMapKeyRef":{"name":"log-collection-start","key":"epoch"}}}],
          "readinessProbe":{"httpGet":{"path":"/api/v1/uptime","port":2020},"periodSeconds":8},
          "ports":[{"containerPort":2020}],"securityContext":GUARD,
          "resources":{"requests":{"cpu":"40m","memory":"56Mi"},"limits":{"cpu":"650m","memory":"256Mi"}},
          "volumeMounts":[mount("config","/conf"),mount("pods","/var/log/pods"),mount("journal","/var/log/journal"),
                          mount("machine","/etc/machine-id"),mount("state","/state",False)]}
    def host(name,path,typ):
        return {"name":name,"hostPath":{"path":path,"type":typ}}
    spec={"nodeSelector":{"kubernetes.io/os":"linux"},"automountServiceAccountToken":False,
          "tolerations":[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}],
          "securityContext":{"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"supplementalGroups":[0,101],
                             "seccompProfile":{"type":"RuntimeDefault"}},
          "containers":[cont],"volumes":[config("config",cfg),host("pods","/var/log/pods","Directory"),
              host("journal","/var/log/journal","Directory"),host("machine","/etc/machine-id","File"),
              host("state","/var/lib/dke-logmanager/fluent-state","Directory")]}
    obj={"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"collector"},
         "spec":{"selector":{"matchLabels":label},"template":{"metadata":{"labels":label},"spec":spec}}}
    subprocess.run(K+["apply","-f","-"],input=json.dumps(obj).encode(),check=True)
    subprocess.run(K+["rollout","status","ds/collector","--timeout=4m"],check=True)

if __name__=="__main__":
    main()
