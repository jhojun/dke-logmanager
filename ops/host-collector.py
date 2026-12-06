"""Forward only projected audit fields from host logs to the private Kafka topic."""
from pathlib import Path
import json,subprocess
from deploy import K,GUARD,cm,config,mount,IMAGE as PYTHON_IMAGE
from collector import IMAGE
def main():
    cfg=cm("host-collector",[Path("pipeline/host/fluent.conf"),Path("pipeline/host/host.lua")])
    c={"name":"host-collector","image":IMAGE,"args":["-c","/conf/fluent.conf"],"securityContext":GUARD,
       "env":[{"name":"NODE_NAME","valueFrom":{"fieldRef":{"fieldPath":"spec.nodeName"}}}],
       "volumeMounts":[mount("config","/conf"),mount("logs","/hostlogs"),mount("state","/state",False),mount("machine","/etc/machine-id")],
       "resources":{"requests":{"cpu":"30m","memory":"50Mi"},"limits":{"cpu":"650m","memory":"192Mi"}},
       "readinessProbe":{"httpGet":{"path":"/api/v1/uptime","port":2020},"periodSeconds":8}}
    labels={"app":"dke-host-collector"}
    pod={"terminationGracePeriodSeconds":8,"automountServiceAccountToken":False,"nodeSelector":{"kubernetes.io/os":"linux"},
         "tolerations":[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}],
         "securityContext":{"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"supplementalGroups":[4,101],"seccompProfile":{"type":"RuntimeDefault"}},
         "containers":[c],"volumes":[config("config",cfg),{"name":"logs","hostPath":{"path":"/var/log","type":"Directory"}},
         {"name":"state","hostPath":{"path":"/var/lib/dke-logmanager/fluent-state","type":"Directory"}},
         {"name":"machine","hostPath":{"path":"/etc/machine-id","type":"File"}}]}
    obj={"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"host-collector"},"spec":{"updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":3}},"selector":{"matchLabels":labels},"template":{"metadata":{"labels":labels},"spec":pod}}}
    subprocess.run(K+["apply","-f","-"],input=json.dumps(obj).encode(),check=True)
    socketcode=cm("socket-watch",[Path("dke_logmanager/socket_watch.py")])
    watch={"name":"socket-watch","image":PYTHON_IMAGE,"command":["python","-B","/code/socket_watch.py"],
           "securityContext":GUARD,"resources":{"requests":{"cpu":"10m","memory":"24Mi"},"limits":{"cpu":"350m","memory":"96Mi"}},
           "volumeMounts":[mount("code","/code"),mount("state","/state",False),mount("tmp","/tmp",False)],
           "readinessProbe":{"exec":{"command":["test","-f","/tmp/socket-ready"]},"periodSeconds":8}}
    labels={"app":"dke-socket-watch"}
    spec={"hostNetwork":True,"automountServiceAccountToken":False,"nodeSelector":pod["nodeSelector"],"tolerations":pod["tolerations"],
          "terminationGracePeriodSeconds":3,"securityContext":{"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"seccompProfile":{"type":"RuntimeDefault"}},
          "containers":[watch],"volumes":[config("code",socketcode),{"name":"state","hostPath":{"path":"/var/lib/dke-logmanager/fluent-state","type":"Directory"}},{"name":"tmp","emptyDir":{}}]}
    obj={"apiVersion":"apps/v1","kind":"DaemonSet","metadata":{"name":"socket-watch"},"spec":{"selector":{"matchLabels":labels},
         "updateStrategy":{"type":"RollingUpdate","rollingUpdate":{"maxUnavailable":3}},"template":{"metadata":{"labels":labels},"spec":spec}}}
    subprocess.run(K+["apply","-f","-"],input=json.dumps(obj).encode(),check=True)
    subprocess.run(K+["rollout","status","ds/socket-watch","--timeout=4m"],check=True)
    subprocess.run(K+["rollout","status","ds/host-collector","--timeout=4m"],check=True)
if __name__=="__main__": main()
