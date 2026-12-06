"""Read live Kubernetes facts; measurements carry timestamps and missing-node coverage."""
import operator
import re
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

import httpx
from .search import BUCKETS, reader

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
KUBE = "https://kubernetes.default.svc"
NS = "dke-logmanager"
NODE = re.compile(r"(?<![a-z0-9])(sn\s*0*\d{1,3}|mn)(?![a-z0-9])", re.I)
METRIC = re.compile(r"cpu|메모리|memory|램|시피유|프로세서|리소스|자원\s*사용",re.I)
AUTH = re.compile(r"ssh|로그인|sudo|권한 상승",re.I)
WINDOW = re.compile(r"(\d+)\s*(분|시간|minute[s]?|hour[s]?)",re.I)
HIST = re.compile(r"오늘|어제|그제|지난주|과거|이력|추이|최근|지난|직전|\d+\s*(?:분|시간)|yesterday|last\s+\d",re.I)
PROBLEM = re.compile(r"not\s*ready|unready|아닌|아니[냐야]?|안\s*(?:된|되|돼|되나)|비정상|죽은|장애|문제|꺼진|이상|다운|불량|불안정|정상.{0,5}않",re.I)
PAST_CASE = re.compile(r"사례|원인|해결|조치|복구|문서|방법|예전|했[었나]|인증서|만료|타임아웃|timeout|lock.frontend|왜|x509",re.I)
UNSUPPORTED = re.compile(r"gpu|온도|디스크\s*(?:사용|용량)|네트워크\s*(?:속도|트래픽)|평균\s*부하",re.I)
POD = re.compile(r"pods?|파드|포드",re.I)

def now():
    return datetime.now(timezone.utc)

def iso(t):
    return t.isoformat(timespec="seconds")

def node_scope(q):
    result = []
    for m in NODE.finditer(q):
        v = m.group(1).lower().replace(" ","")
        name = "mn" if v=="mn" else f"sn{int(v[2:]):02d}"
        if name not in result:
            result.append(name)
    return result

def intent(q):
    if AUTH.search(q) and (WINDOW.search(q) or re.search(r"몇\s*(?:번|건)|횟수|건수|집계|로그인.*얼마|몇\s*회",q)):
        return "auth"
    if re.search(r"지금|현재",q) and re.search(r"노드|서버|클러스터|워커|ready",q,re.I) and not re.search(r"사례|문서|과거|당시",q):
        if not (POD.search(q) or METRIC.search(q) or UNSUPPORTED.search(q) or AUTH.search(q)):
            return "nodes"
    if PAST_CASE.search(q) and not (re.search(r"지금|현재",q) and (METRIC.search(q) or POD.search(q))):
        return "incident"
    if UNSUPPORTED.search(q):
        return "unsupported"
    if METRIC.search(q):
        return "resources"
    if POD.search(q):
        return "pods"
    if NODE.search(q) or re.search(r"노드|서버|클러스터|워커|마스터|ready|준비 상태|k8s.{0,8}상태|쿠버네티스.{0,8}상태",q,re.I):
        return "nodes"
    return "incident"

@lru_cache(maxsize=1)
def kube_client():
    return httpx.Client(base_url=KUBE,verify=ssl.create_default_context(cafile=str(SA/"ca.crt")),
                        timeout=6,trust_env=False)

def kube_list(path, params=None):
    params = dict(params or {},limit=500)
    result = []
    while True:
        res = kube_client().get(path,params=params,headers={"Authorization":"Bearer "+(SA/"token").read_text().strip()})
        res.raise_for_status()
        body = res.json()
        result.extend(body["items"])
        token = body["metadata"].get("continue")
        if not token:
            return result
        params["continue"] = token

def node_row(n):
    cond = {x["type"]:x for x in n["status"].get("conditions",[])}
    ready = cond.get("Ready",{})
    ctrl = "node-role.kubernetes.io/control-plane" in n["metadata"].get("labels",{})
    return {"node":n["metadata"]["name"],"role":"control-plane" if ctrl else "worker",
            "ready":{"True":"Ready","False":"NotReady"}.get(ready.get("status"),"Unknown"),
            "pressure":[k for k in ("DiskPressure","MemoryPressure","PIDPressure") if cond.get(k,{}).get("status")=="True"],
            "last_transition":ready.get("lastTransitionTime"),"version":n["status"]["nodeInfo"]["kubeletVersion"]}

def get_sample(pod):
    try:
        host = str(ip_address(pod["status"]["podIP"]))
        address = f"[{host}]" if ":" in host else host
        with httpx.Client(timeout=2.5,trust_env=False) as client:
            response = client.get(f"http://{address}:9108/snapshot")
        response.raise_for_status()
        data = response.json()
        age = (now()-datetime.fromisoformat(data["observed_at"])).total_seconds()
        return data if -5 <= age <= 30 else None
    except (httpx.HTTPError,ValueError,KeyError,TypeError):
        return None

def response(topic,answer,source,**fields):
    return {"intent":topic,"answer":answer,"source":source,"observed_at":iso(now()),**fields}

def unavailable(text):
    return response("unsupported",text,"서비스의 조회 범위",status="unsupported")

def auth_counts(q, scope):
    if re.search(r"오늘|어제|그제|지난주|지난달|부터|까지|일간|[0-9]\s*(?:일|주|개월)",q):
        return unavailable("인증 집계는 최근 1분부터 24시간까지의 구간을 지원합니다.")
    if re.search(r"sudo",q,re.I):
        field = "sudo_count"
    elif re.search(r"실패|거절|실패한|failed",q,re.I):
        field = "ssh_failed"
    elif re.search(r"성공|승인|accepted",q,re.I):
        field = "ssh_login"
    else:
        return unavailable("SSH 로그인 성공, SSH 인증 실패, sudo 명령 중에서 집계할 항목을 지정해 주세요.")
    match=WINDOW.search(q)
    minutes = int(match[1])*(60 if match[2].lower().startswith(("시","hour")) else 1) if match else 30
    if not 1 <= minutes <= 1440:
        return unavailable("인증 집계는 최근 1분부터 24시간까지 지원합니다.")
    end = int(now().timestamp())//60*60
    start = end-minutes*60
    dates = [iso(datetime.fromtimestamp(t,timezone.utc)) for t in (start,end)]
    filters = [{"range":{"minute":{"gte":dates[0],"lt":dates[1]}}}]
    if scope:
        filters.append({"terms":{"host":scope}})
    query = {"size":0,"query":{"bool":{"filter":filters}},"aggs":{"hosts":{"terms":{"field":"host","size":128},
             "aggs":{"total":{"sum":{"field":field}}}}}}
    res = reader().post(f"/{BUCKETS}/_search",json=query)
    res.raise_for_status()
    bins = {b["key"]:b for b in res.json()["aggregations"]["hosts"]["buckets"]}
    hosts = scope or ["mn"]+[f"sn{i:02d}" for i in range(1,9)]
    rows = [{"node":h,"sampled_minutes":bins.get(h,{}).get("doc_count",0),
             "observed_count":int(bins[h]["total"]["value"]) if h in bins else None} for h in hosts]
    labels = {"ssh_failed":"SSH 인증 실패","ssh_login":"SSH 로그인 성공","sudo_count":"sudo 명령"}
    parts = [f"{r['node'].upper()} {r['observed_count']}건 ({r['sampled_minutes']}/{minutes}분 수집)"
             if r["sampled_minutes"] else f"{r['node'].upper()} 수집 자료 없음" for r in rows]
    return response("auth",f"최근 완료된 {minutes}분의 {labels[field]} 집계입니다. "+", ".join(parts)+".",
                    "노드별 /var/log/auth.log → Elasticsearch 분 단위 집계",window_utc=dates,field=field,rows=rows,
                    collection_nodes=["mn"]+[f"sn{i:02d}" for i in range(1,9)],complete=all(r["sampled_minutes"]==minutes for r in rows))

def live(q, topic=None):
    topic = topic or intent(q)
    scope = node_scope(q)
    if topic == "auth":
        return auth_counts(q,scope)
    if topic not in ("nodes","resources","pods") or (HIST.search(q) and topic!="auth"):
        return unavailable("현재 노드 Ready, CPU·메모리 사용률, Pod 상태 또는 최근 SSH·sudo 건수를 물어볼 수 있습니다. 과거 자원 이력은 날짜나 시간 범위를 포함해 조회할 수 있습니다.")
    nodes = [node_row(n) for n in kube_list("/api/v1/nodes")]
    by_name = {n["node"]:n for n in nodes}
    absent = sorted(set(scope)-set(by_name))
    if absent:
        return response(topic,"등록된 노드를 찾지 못했습니다. "+", ".join(absent),"/api/v1/nodes",status="not_found")
    rows = sorted((by_name[h] for h in scope) if scope else nodes,key=lambda r:r["node"])
    if re.search(r"워커|worker",q,re.I):
        rows = [r for r in rows if r["role"]=="worker"]
    if re.search(r"마스터|컨트롤\s*플레인|control.plane",q,re.I):
        rows = [r for r in rows if r["role"]=="control-plane"]
    selected = {n["node"] for n in rows}
    if topic=="nodes":
        bad = [n for n in rows if n["ready"]!="Ready"]
        good = len(rows)-len(bad)
        text = (f"{rows[0]['node'].upper()}의 Kubernetes 상태는 {rows[0]['ready']}입니다." if len(rows)==1 else
                f"조회한 노드 {len(rows)}대 중 {good}대가 Ready이고 {len(bad)}대가 NotReady 또는 Unknown입니다.")
        if PROBLEM.search(q) and bad:
            text += " 해당 노드는 "+", ".join(n["node"].upper() for n in bad)+"입니다."
        if re.search(r"버전|version",q,re.I):
            text += " kubelet 버전 "+", ".join(sorted({n["version"] for n in rows}))+"."
        return response(topic,text,"Kubernetes /api/v1/nodes · Ready condition",
                        ready=good,total=len(rows),rows=bad if PROBLEM.search(q) else rows)
    if topic=="pods":
        nsm = (re.search(r"(?:namespace|네임스페이스)\s*[=: ]\s*([a-z0-9][a-z0-9-]*)",q,re.I)
               or re.search(r"(?<![a-z0-9-])([a-z0-9][a-z0-9-]*)\s+(?:네임스페이스|namespace)",q,re.I)
               or re.search(r"(?<![a-z0-9-])(kube-system|dke-logmanager|default)(?![a-z0-9-])",q,re.I))
        path = f"/api/v1/namespaces/{nsm[1].lower()}/pods" if nsm else "/api/v1/pods"
        pods = kube_list(path)
        result = []
        for p in pods:
            spec, st = p["spec"],p.get("status",{})
            if (scope or len(rows)!=len(nodes)) and spec.get("nodeName") not in selected:
                continue
            statuses = st.get("containerStatuses",[])
            ready = any(c["type"]=="Ready" and c["status"]=="True" for c in st.get("conditions",[]))
            result.append({"namespace":p["metadata"]["namespace"],"pod":p["metadata"]["name"],"node":spec.get("nodeName"),
                           "phase":st.get("phase","Unknown"),"ready":ready,
                           "restarts":sum(c.get("restartCount",0) for c in [*statuses,*st.get("initContainerStatuses",[])])})
        total=len(result)
        if re.search(r"재시작|restart",q,re.I):
            result=sorted((r for r in result if r["restarts"]),key=lambda r:-r["restarts"])
            text=f"현재 Pod {total}개 중 재시작 기록이 있는 Pod은 {len(result)}개입니다. 현재 Pod 수명 동안의 누적값입니다."
        elif PROBLEM.search(q) or re.search(r"실패|오류|pending|failed",q,re.I):
            result=[r for r in result if not r["ready"] and r["phase"]!="Succeeded"]
            text=f"현재 Pod {total}개 중 완료된 작업을 제외하고 준비되지 않은 Pod은 {len(result)}개입니다."
        else:
            text=f"조회 범위에 Pod {total}개가 있으며 {sum(r['ready'] for r in result)}개가 Ready입니다."
        return response(topic,text,"Kubernetes "+path,matched=len(result),rows=result[:30],total=total)
    pods = kube_list(f"/api/v1/namespaces/{NS}/pods",{"labelSelector":"app=dke-sensor"})
    pods = [p for p in pods if p["spec"].get("nodeName") in selected and p.get("status",{}).get("podIP")
            and not p["metadata"].get("deletionTimestamp")]
    with ThreadPoolExecutor(max_workers=10) as pool:
        samples = {p["spec"]["nodeName"]:s for p,s in zip(pods,pool.map(get_sample,pods)) if s}
    metrics = [{"node":n,**samples[n]} for n in sorted(samples)]
    missing = sorted(selected-set(samples))
    mem = bool(re.search(r"메모리|memory|램",q,re.I))
    cpu = bool(re.search(r"CPU|프로세서|시피유",q,re.I))
    if not cpu and not mem:
        cpu = mem = True
    fields = ([("cpu_percent","CPU")] if cpu else []) + ([("memory_percent","메모리")] if mem else [])
    if not metrics:
        return response(topic,"선택한 노드의 최신 측정값이 없습니다.","노드 /proc",rows=[],missing_nodes=missing)
    threshold = re.search(r"(\d+(?:\.\d+)?)\s*(?:%|퍼센트)\s*(이상|이하|미만|초과|넘|보다\s*높|보다\s*낮)",q)
    if threshold:
        if len(fields)!=1:
            return unavailable("임계값을 적용할 지표를 CPU 또는 메모리 중 하나로 지정해 주세요.")
        value, op = float(threshold[1]),threshold[2]
        key,label = fields[0]
        cmp = {"이상":operator.ge,"이하":operator.le,"미만":operator.lt,"초과":operator.gt,"넘":operator.gt}.get(op)
        if cmp is None:
            cmp = operator.lt if "낮" in op else operator.gt
        selected_rows = [r for r in metrics if cmp(r[key],value)]
        names = ", ".join(r["node"].upper() for r in selected_rows)
        return response(topic,f"측정된 {len(metrics)}대 중 {label} 사용률 {value:g}% {op} 조건에 해당하는 노드는 {len(selected_rows)}대입니다. "+names,
                        "노드 센서 /proc/stat, /proc/meminfo",rows=selected_rows,missing_nodes=missing)
    text = []
    for key,label in fields:
        if len(metrics)==1:
            r=metrics[0]; text.append(f"{r['node'].upper()} {label} 사용률 {r[key]:.2f}%")
        else:
            low=bool(re.search(r"낮|낮은|최저|적은",q))
            r=(min if low else max)(metrics,key=lambda m:m[key])
            text.append(f"측정된 {len(metrics)}대 중 {label} 사용률이 가장 {'낮은' if low else '높은'} 노드는 {r['node'].upper()} ({r[key]:.2f}%)")
    return response(topic,". ".join(text)+"."+(" 미수집: "+", ".join(missing) if missing else ""),
                    "노드 센서 /proc/stat(2초), /proc/meminfo(MemAvailable)",rows=metrics,missing_nodes=missing)
