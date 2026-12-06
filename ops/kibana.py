"""Deploy Kibana and install project data views, charts and a read-only user."""
import base64
from contextlib import contextmanager
import json
from pathlib import Path
import re
import secrets
import subprocess
from urllib.parse import quote
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from deploy import K,GUARD,apply,deployment

IMAGE="docker.elastic.co/kibana/kibana:9.5.7@sha256:e34ecf8da9b5d858cbdff21a9049b4f21ee99e1039933b20c4fbdf8b500eabf5"
SECRET="kibana-service-keys"
def keys(name):
    record=json.loads(subprocess.check_output(K+["get","secret",name,"-o","json"]))
    return {k:base64.b64decode(v).decode() for k,v in record["data"].items()}
def init():
    if subprocess.check_output(K+["get","secret",SECRET,"-o","name","--ignore-not-found"]).strip(): return
    values={k:secrets.token_urlsafe(36) for k in ("system","session","objects","report","viewer")}
    doc={"apiVersion":"v1","kind":"Secret","metadata":{"name":SECRET},"stringData":values}
    subprocess.run(K+["create","-f","-"],input=json.dumps(doc).encode(),check=True)
@contextmanager
def tunnel(service,port):
    p=subprocess.Popen(K+["port-forward","--address","127.0.0.1","svc/"+service,":"+str(port)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        line=p.stdout.readline()
        m=re.search(r"Forwarding from 127\.0\.0\.1:(\d+)",line)
        if not m: raise RuntimeError("port-forward failed for "+service)
        from threading import Thread
        Thread(target=lambda:list_forget(p.stdout),daemon=True).start()
        yield "http://127.0.0.1:"+m[1]
    finally:
        p.terminate()
        try: p.wait(timeout=3)
        except subprocess.TimeoutExpired: p.kill(); p.wait()
def list_forget(out):
    for _ in out: pass
def api(base,auth,path,method="GET",body=None,content=None,ctype="application/json"):
    headers={"Authorization":"Basic "+base64.b64encode(auth.encode()).decode(),"kbn-xsrf":"dke","Content-Type":ctype}
    data=content if content is not None else json.dumps(body).encode() if body is not None else None
    try:
        with urlopen(Request(base+path,headers=headers,data=data,method=method),timeout=60) as r:
            payload=r.read()
            return json.loads(payload) if payload.strip() else {}
    except HTTPError as e:
        reason=e.read(900).decode(errors="replace")
        raise RuntimeError(f"{method} {path}: HTTP {e.code} {reason}") from None
def install_dash(base,admin):
    from kibana_views import views,objects
    for id_,(index,clock) in views.items():
        api(base,admin,"/api/data_views/data_view","POST",{"data_view":{"id":id_,"title":index,"timeFieldName":clock},"override":True})
    data=("\n".join(json.dumps(o,ensure_ascii=False) for o in objects())+"\n").encode()
    boundary="DKE"+secrets.token_hex(16)
    part=("--"+boundary+'\r\nContent-Disposition: form-data; name="file"; filename="dke.ndjson"\r\nContent-Type: application/ndjson\r\n\r\n').encode()+data+("\r\n--"+boundary+"--\r\n").encode()
    reply=api(base,admin,"/api/saved_objects/_import?overwrite=true","POST",content=part,ctype="multipart/form-data; boundary="+boundary)
    if not reply.get("success"): raise RuntimeError("Dashboard import: "+str(reply.get("errors"))[:500])
def main():
    init()
    s=keys(SECRET)
    admin="elastic:"+keys("es-admin")["password"]
    with tunnel("es",9200) as es:
        api(es,admin,"/_security/user/kibana_system/_password","POST",{"password":s["system"]})
    env=[{"name":"ELASTICSEARCH_HOSTS","value":'["http://es:9200"]'},{"name":"ELASTICSEARCH_USERNAME","value":"kibana_system"},
         {"name":"SERVER_HOST","value":"0.0.0.0"},{"name":"TELEMETRY_ENABLED","value":"false"},{"name":"NODE_OPTIONS","value":"--max-old-space-size=1200"}]
    for var,key in [("ELASTICSEARCH_PASSWORD","system"),("XPACK_SECURITY_ENCRYPTIONKEY","session"),("XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY","objects"),("XPACK_REPORTING_ENCRYPTIONKEY","report")]:
        env.append({"name":var,"valueFrom":{"secretKeyRef":{"name":SECRET,"key":key}}})
    c={"name":"kibana","image":IMAGE,"env":env,"ports":[{"containerPort":5601}],
       "resources":{"requests":{"cpu":"250m","memory":"768Mi"},"limits":{"cpu":"3","memory":"2300Mi"}},
       "readinessProbe":{"httpGet":{"path":"/api/status","port":5601},"periodSeconds":10,"timeoutSeconds":5},
       "securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}}
    deployment("kibana",{"nodeSelector":{"kubernetes.io/hostname":"sn02"},"automountServiceAccountToken":False,
               "securityContext":{"runAsNonRoot":True,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[c]})
    apply("Service","kibana",spec={"selector":{"app":"dke-kibana"},"ports":[{"name":"http","port":5601}]})
    subprocess.run(K+["rollout","status","deploy/kibana","--timeout=9m"],check=True)
    with tunnel("kibana",5601) as kb, tunnel("es",9200) as es:
        api(kb,admin,"/api/security/role/dke_dashboard_reader","PUT",{"elasticsearch":{"indices":[{"names":["dke-logs-*-v1-*","dke-host-*-v1-*","dke-auth-minutes-v1"],"privileges":["read","view_index_metadata"]}]},"kibana":[{"base":["read"],"spaces":["default"]}]})
        api(es,admin,"/_security/user/dke_dashboard","PUT",{"password":s["viewer"],"roles":["dke_dashboard_reader"]})
        install_dash(kb,admin)
        user="dke_dashboard:"+s["viewer"]
        result=api(kb,user,"/api/saved_objects/dashboard/dke-operations")
        print("Verified dashboard:",result["id"])
if __name__=="__main__": main()
