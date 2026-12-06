from pathlib import Path
from deploy import cm,config,container,deployment,mount,context

def main():
    code=cm("discord-code",[Path("dke_logmanager")/x for x in ("__init__.py","discord_bot.py","discord_alerts.py","discord_digest.py")])
    for service,module,lock,folder,keys in (("discord-bot","discord_bot",Path("ops/discord.lock"),"discord-wheels",["token","guild","channel"]),
                                    ("discord-alerts","discord_alerts",Path("requirements.lock"),"wheelhouse",["webhook"])):
        req=cm(service+"-lock",[lock])
        vols=[config("code",code),config("lock",req),{"name":"tmp","emptyDir":{}},{"name":"deps","emptyDir":{}},
              {"name":"assets","persistentVolumeClaim":{"claimName":"assets","readOnly":True}},
              {"name":"credentials","secret":{"secretName":"discord-service","optional":True,"defaultMode":288,"items":[{"key":k,"path":k} for k in keys]}}]
        installer=container("packages",["python","-m","pip","--disable-pip-version-check","install","--no-cache-dir","--no-index",
                      "--require-hashes","--find-links=/assets/"+folder,"--target=/deps","-r","/lock/"+lock.name],[],
                      [mount("tmp","/tmp",False),mount("deps","/deps",False),mount("assets","/assets"),mount("lock","/lock")])
        c=container(service,["python","-B","-m","dke_logmanager."+module],[{"name":"PYTHONPATH","value":"/app:/deps"}],
                    [mount("code","/app/dke_logmanager"),mount("deps","/deps"),mount("credentials","/run/discord"),mount("tmp","/tmp",False)],"280Mi","500m")
        c["readinessProbe"]={"exec":{"command":["test","-f","/tmp/discord-ready"]},"periodSeconds":10}
        deployment(service,{"nodeSelector":{"kubernetes.io/hostname":"sn01"},"securityContext":{**context,"fsGroup":10001},
                            "automountServiceAccountToken":False,"volumes":vols,"initContainers":[installer],"containers":[c]})
if __name__=="__main__": main()
