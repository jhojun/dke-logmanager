"""Three private KRaft voters with independent durable worker-local disks."""
import base64
import hashlib
import os
import subprocess
import uuid
from deploy import K, apply, deployment

IMAGE = "docker.io/apache/kafka:4.3.1@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837"
NODES = ["sn03","sn04","sn05"]
TOPICS = ["dke.logs.raw","dke.logs.events","dke.logs.groups","dke.logs.alerts","dke.host.audit"]
GUARD = {"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}
CTX = {"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"seccompProfile":{"type":"RuntimeDefault"}}

def main():
    # Persist this deployment-specific UUID across broker restarts and redeployments.
    configured = os.environ.get("DKE_KAFKA_CLUSTER_UUID")
    if not configured:
        raise SystemExit("Set DKE_KAFKA_CLUSTER_UUID to the cluster's persistent UUID.")
    cluster_id = base64.urlsafe_b64encode(uuid.UUID(configured).bytes).decode().rstrip("=")
    voters=",".join(f"{i}@broker-{i}:9093" for i in range(3))
    for i,node in enumerate(NODES):
        name=f"broker-{i}"
        label={"app":"dke-"+name}
        apply("Service",name,spec={"publishNotReadyAddresses":True,"selector":label,
              "ports":[{"name":"client","port":9092},{"name":"controller","port":9093}]})
        props=f"""process.roles=broker,controller
node.id={i}
controller.quorum.voters={voters}
controller.listener.names=CONTROLLER
listeners=INTERNAL://:9092,CONTROLLER://:9093
advertised.listeners=INTERNAL://{name}:9092
listener.security.protocol.map=INTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT
inter.broker.listener.name=INTERNAL
log.dirs=/data/log
num.partitions=3
default.replication.factor=3
min.insync.replicas=2
offsets.topic.replication.factor=3
transaction.state.log.replication.factor=3
transaction.state.log.min.isr=2
group.initial.rebalance.delay.ms=500
auto.create.topics.enable=false
log.retention.hours=72
log.retention.bytes=1073741824
log.segment.bytes=67108864
num.network.threads=2
num.io.threads=4
"""
        cfg=name+"-"+hashlib.sha256(props.encode()).hexdigest()[:10]
        apply("ConfigMap",cfg,immutable=True,data={"server.properties":props})
        cmd=f"""/opt/kafka/bin/kafka-storage.sh format --ignore-formatted -t {cluster_id} -c /conf/server.properties
exec /opt/kafka/bin/kafka-server-start.sh /conf/server.properties"""
        container={"name":"broker","image":IMAGE,"command":["/bin/bash","-ec",cmd],
                   "env":[{"name":"KAFKA_HEAP_OPTS","value":"-Xms256m -Xmx512m"},{"name":"LOG_DIR","value":"/tmp"}],
                   "ports":[{"containerPort":9092},{"containerPort":9093}],
                   "readinessProbe":{"tcpSocket":{"port":9092},"periodSeconds":5},
                   "resources":{"requests":{"cpu":"250m","memory":"640Mi"},"limits":{"cpu":"2","memory":"1500Mi"}},
                   "securityContext":GUARD,"volumeMounts":[{"name":"data","mountPath":"/data"},{"name":"config","mountPath":"/conf","readOnly":True}]}
        deployment(name,{"nodeSelector":{"kubernetes.io/hostname":node},"automountServiceAccountToken":False,
                         "securityContext":CTX,"terminationGracePeriodSeconds":45,"containers":[container],
                         "volumes":[{"name":"data","hostPath":{"path":"/var/lib/dke-logmanager/kafka-data","type":"Directory"}},
                                    {"name":"config","configMap":{"name":cfg}}]})
    for i in range(3):
        subprocess.run(K+["rollout","status",f"deployment/broker-{i}","--timeout=5m"],check=True)
    # One CLI session per topic; safe to repeat when brokers are already running.
    script='set -eu\n'
    for topic in TOPICS:
        script+=f'/opt/kafka/bin/kafka-topics.sh --bootstrap-server broker-0:9092 --create --if-not-exists --topic {topic} --partitions 3 --replication-factor 3 --config min.insync.replicas=2\n'
    subprocess.run(K+["exec","deploy/broker-0","--","bash","-ec",script],check=True)

if __name__=="__main__":
    main()
