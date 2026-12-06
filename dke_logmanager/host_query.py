"""Query time-bounded structured host evidence and measured resource history."""
from datetime import datetime,timedelta,timezone
import re
from . import log_rag,openai_api
from .host_schema import AUDIT,METRICS
from .host_indexer import linked
from .log_store import ID
from .search import reader
from .status import HIST,METRIC,node_scope,now

CATEGORIES=("auth","sudo","file","package","process","socket","user","host","ssh")
def route(q):
    if re.search(r"ssh|에스에스에이치",q,re.I) and re.search(r"가용|연결 상태|살아|접속 가능|포트 상태|응답|복구|연결.*(?:돼|되|중단)|점검",q): return "ssh"
    if METRIC.search(q) and (HIST.search(q) or re.search(r"이력|평균|최댓값|최솟값|추세|20\d\d-",q)): return "metrics"
    if re.search(r"sudo|스도|권한 상승",q,re.I) and (not re.search(r"몇\s*(번|건|회)|횟수|건수|집계",q) or re.search(r"어제|그제|오늘|누가|어떤|명령.*내용",q)): return "sudo"
    for cat,pattern in (("file",r"무결성|파일\s*(?:변경|생성|삭제)|/etc/|/usr/(s?bin|local)/"),("package",r"패키지|패키징"),
                        ("socket",r"소켓|수신 포트|열린 포트"),("process",r"프로세스"),("auth",r"로그아웃|접속자|누가.*접속|접속.*(?:누가|기록)|로그인|ssh.*(?:이력|기록|접속 IP)"),
                        ("user",r"계정\s*(?:변경|추가|삭제)"),("host",r"호스트 감사")):
        if re.search(pattern,q,re.I):
            if cat=="auth" and re.search(r"몇\s*(건|번|회)|횟수|건수|집계",q) and not re.search(r"어제|그제|오늘",q): return None
            return cat
    return None
def bounds(q,opts):
    begin,end=log_rag.time_range(q,now())
    begin=opts.get("start") or begin; end=opts.get("end") or end
    if begin.tzinfo is None or end.tzinfo is None or begin>=end or end-begin>timedelta(days=8): raise ValueError("시간대를 포함한 최대 8일 구간을 지정해 주세요.")
    return begin,end
def query_es(prefix,body):
    r=reader().post("/"+prefix+"*/_search",json=body); r.raise_for_status(); return r.json()
def evidence(id_):
    if not ID.fullmatch(id_): return None
    r=reader().get("/"+AUDIT+id_[:8]+"/_doc/"+id_)
    if r.status_code==404:return None
    r.raise_for_status(); doc=r.json()["_source"]
    return linked(reader(),doc) if doc.get("action")=="sudo_command" else doc
def search(q,category,opts=None):
    opts=opts or {}; begin,end=bounds(q,opts); nodes=[n.lower() for n in (opts.get("nodes") or node_scope(q))]
    if any(n not in log_rag.EXPECTED for n in nodes): raise ValueError("MN 또는 SN01~SN08을 지정해 주세요.")
    filters=[{"range":{"@timestamp":{"gte":begin.isoformat(),"lt":end.isoformat()}}}]
    if nodes: filters.append({"terms":{"node":nodes}})
    scope={"from":begin.isoformat(),"to_exclusive":end.isoformat(),"nodes":nodes}
    if category=="metrics":
        interval="1m" if end-begin<=timedelta(hours=2) else "15m" if end-begin<=timedelta(days=2) else "1h"
        stats={k:{"stats":{"field":k}} for k in ("cpu_percent","memory_percent")}
        buckets=query_es(METRICS,{"size":0,"query":{"bool":{"filter":filters}},
            "aggs":{"nodes":{"terms":{"field":"node","size":9},"aggs":{**stats,"series":{"date_histogram":{"field":"@timestamp","fixed_interval":interval,"min_doc_count":1},"aggs":{k:{"avg":{"field":k}} for k in stats}}}}}})["aggregations"]["nodes"]["buckets"]
        return {"scope":scope,"category":"metrics","interval":interval,"nodes":[{"node":b["key"],"samples":b["doc_count"],
            **{k:{m:round(b[k][m],2) for m in ("min","max","avg")} for k in stats},"series":[{"at":h["key_as_string"],**{k:round(h[k]["value"],2) for k in stats}} for h in b["series"]["buckets"]]} for b in buckets]}
    if category and category not in CATEGORIES: raise ValueError("지원하지 않는 감사 유형입니다.")
    if category: filters.append({"term":{"category":category}})
    action=opts.get("action")
    if category=="auth" and not action:
        # Use one canonical series per SSH outcome. Auditbeat supplies additional forensic context.
        if re.search(r"실패|거절",q): action="ssh_failed"
        elif re.search(r"로그아웃|접속 종료",q): action="ssh_logout"
        elif re.search(r"로그인|접속자|누가",q): action="ssh_login"
    if not action and category in ("file","package","process","user") and re.search(r"변경|생성|삭제|설치|제거|시작|종료|업데이트|바뀌|바뀐",q):
        baseline=["initial_scan","existing_package","existing_process","existing_user","observed","process_error"]
        filters.append({"bool":{"must_not":[{"terms":{"action":baseline}}]}})
        if category=="process" and re.search("종료",q) and not re.search("시작",q): action="process_stopped"
        elif category=="process" and re.search("시작",q) and not re.search("종료",q): action="process_started"
        elif category=="file" and "삭제" in q and not re.search("생성|변경",q): action="deleted"
        elif category=="file" and "생성" in q and not re.search("삭제|변경",q): action="created"
    if not action and category=="socket":
        if re.search("닫|종료",q): action="socket_destroy"
        elif re.search("열렸|열림|새로 열린",q): action="socket_open"
    if action: filters.append({"term":{"action":action}})
    for key in ("user","source_ip","path","command","package","process"):
        value=opts.get(key)
        if key=="path" and not value:
            m=re.search(r"(/(?:etc|usr|bin|sbin)/[A-Za-z0-9_./+-]+)",q); value=m[1].rstrip(".,") if m else None
        if value: filters.append({"term":{key:value}})
    body={"size":opts.get("limit",10),"track_total_hits":True,"query":{"bool":{"filter":filters}},"sort":[{"@timestamp":"desc"},{"event_id":"desc"}]}
    hits=query_es(AUDIT,body)["hits"]
    docs=[linked(reader(),h["_source"]) if category=="sudo" else h["_source"] for h in hits["hits"]]
    return {"scope":scope,"category":category,"total":hits["total"]["value"],"events":docs}
def answer(q,category,use_llm):
    if category=="ssh": return ssh_answer(q)
    data=search(q,category); src=[]; facts=[]; details=[]
    if category=="metrics":
        for row in data["nodes"]:
            n=row["node"]; fields=["cpu_percent"] if "cpu" in q.lower() and not re.search("메모리|memory|램",q,re.I) else ["memory_percent"] if re.search("메모리|memory|램",q,re.I) and "cpu" not in q.lower() else ["cpu_percent","memory_percent"]
            summary=" · ".join(("CPU" if f=="cpu_percent" else "메모리")+f" 평균 {row[f]['avg']:.2f}%, 최소 {row[f]['min']:.2f}%, 최대 {row[f]['max']:.2f}%" for f in fields)
            details.append(f"{n.upper()} {row['samples']}회 · {summary}")
            src.append({"id":n,"title":n.upper()+" 자원 이력","href":"/host/metrics?node="+n+"&start="+quote_time(data["scope"]["from"])+"&end="+quote_time(data["scope"]["to_exclusive"])})
            facts.append({"id":n,"노드":n,"표본수":row["samples"],"실측":summary})
        if data["nodes"] and re.search("가장|최고|최대|최저|최소",q):
            lowest=bool(re.search("최소|최저|낮",q)); key="avg" if "평균" in q else "min" if lowest else "max"
            best=[]
            for f in fields:
                winner=(min if lowest else max)(data["nodes"],key=lambda r:r[f][key])
                name="CPU" if f=="cpu_percent" else "메모리"
                best.append(f"{name} {'평균' if key=='avg' else '표본'} {'최저' if lowest else '최고'} {winner['node'].upper()} {winner[f][key]:.2f}%")
            details.insert(0," · ".join(best))
    else:
        for d in data["events"][:3]:
            id_=d["event_id"]
            src.append({"id":id_,"title":f"{d['node'].upper()} {d['action']}","href":"/host/evidence/"+id_})
            fields=" · ".join(str(d[k]) for k in ("user","source_ip","command","path","package","process") if d.get(k))
            if d["action"]=="sudo_command" and not d.get("source_ip"): fields+=" · 접속 IP 연결 근거 없음"
            details.append(f"{d['@timestamp']} {d['node'].upper()} {d['action']} · {fields}".strip(" ·"))
            facts.append({"id":id_,"노드":d["node"],"분류":category,"시각":d["@timestamp"]})
    out={"intent":"host_"+category,"corpus":"host_measurements","scope":data["scope"],"sources":src,
         "cited_ids":[s["id"] for s in src],"observed_at":now().isoformat()}
    if not src: return {**out,"answer":"지정한 노드와 시간 구간에 조건을 뒷받침하는 수집 자료가 없습니다.","llm":{"status":"insufficient_evidence"}}
    prefix=f"조건에 맞는 감사 이벤트 {data['total']}건. " if category!="metrics" else "수집 표본 기준 자원 이력. "
    out.update(answer=prefix+"\n"+"\n".join(details),llm={"status":"disabled_for_request"})
    if use_llm:
        gen,meta=openai_api.generate("조회한 노드와 근거 종류를 간단히 소개한다. 표본을 전체로 일반화하지 않고 새로운 원인이나 수치를 추정하지 않는다.",facts[:9],[])
        if gen:
            nums=lambda s:set(re.findall(r"\d+(?:\.\d+)?",str(s)))
            if not nums(gen["answer"]).issubset(nums(facts)):
                gen=None; meta={**meta,"status":"invalid_measurement"}
        out["llm"]=meta
        if gen: out["answer"]=gen["answer"]+"\n"+out["answer"]
    return out
def quote_time(s):
    from urllib.parse import quote
    return quote(s,safe="")
def ssh_answer(q):
    rows=search(q,"ssh",{"limit":180})
    latest={}
    for d in rows["events"]: latest.setdefault(d["node"],d)
    current="현재" in q or "지금" in q or not HIST.search(q)
    if current:
        latest={n:v for n,v in latest.items() if (now()-datetime.fromisoformat(v["@timestamp"])).total_seconds()<480}
    requested=node_scope(q) or log_rag.EXPECTED
    src=[{"id":d["event_id"],"href":"/host/evidence/"+d["event_id"],"title":n.upper()+" SSH 점검"} for n,d in latest.items()]
    return {"intent":"ssh","observed_at":now().isoformat(),"scope":rows["scope"],"sources":src,"cited_ids":[s["id"] for s in src],
            "llm":{"status":"verified_measurement" if src else "insufficient_evidence"},
            "answer":"MN에서 본 SSH 점검 · "+", ".join(n.upper()+" "+(latest[n].get("quality","확인") if n in latest else "해당 시각 자료 없음") for n in requested)}
