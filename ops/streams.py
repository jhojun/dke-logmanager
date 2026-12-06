import hashlib
from pathlib import Path
import subprocess
from deploy import K, GUARD, deployment, mount
IMAGE = "docker.io/library/eclipse-temurin:17-jre-jammy@sha256:fd8fcfc0a08450cb9989b780d5c2d4e62d10d94bb7a0624e41d5431dc09fbaf9"

def main():
    revision=hashlib.sha256(Path("pipeline/streams/pom.xml").read_bytes()+
             Path("pipeline/streams/src/main/java/dke/logs/LogStreams.java").read_bytes()).hexdigest()[:16]
    app={"name":"streams","image":IMAGE,"command":["java","-Xms128m","-Xmx512m","-XX:ActiveProcessorCount=2",
         "-XX:MaxDirectMemorySize=256m","-Dorg.slf4j.simpleLogger.defaultLogLevel=warn",
         "-cp",f"/assets/streams/{revision}/*","dke.logs.LogStreams"],
         "readinessProbe":{"exec":{"command":["test","-f","/tmp/streams-ready"]},"periodSeconds":8},
         "resources":{"requests":{"cpu":"350m","memory":"640Mi"},"limits":{"cpu":"2","memory":"2200Mi"}},
         "securityContext":GUARD,"volumeMounts":[mount("assets","/assets"),mount("tmp","/tmp",False)]}
    deployment("streams",{"nodeSelector":{"kubernetes.io/hostname":"sn01"},"automountServiceAccountToken":False,
               "securityContext":{"runAsNonRoot":True,"runAsUser":1000,"runAsGroup":1000,"seccompProfile":{"type":"RuntimeDefault"}},
               "containers":[app],"volumes":[{"name":"assets","persistentVolumeClaim":{"claimName":"assets","readOnly":True}},
                                            {"name":"tmp","emptyDir":{}}]})
    subprocess.run(K+["rollout","status","deploy/streams","--timeout=5m"],check=True)

if __name__=="__main__":
    main()
