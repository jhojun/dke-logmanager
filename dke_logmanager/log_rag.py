"""Evidence retrieval over collected logs. No access to the curated evaluation corpus."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

from . import openai_api
from .log_store import EVENTS, GROUPS, ID, PATTERNS, index_for, iso_ms
from .log_patterns import checked_search
from .search import embed, reader
from .status import node_scope

KST = timezone(timedelta(hours=9))
EXPECTED = ["mn"]+[f"sn{i:02d}" for i in range(1,9)]
LEVELS = ("INFO","WARN","ERROR","DEBUG","UNKNOWN")
CODES = {
    "인증서": ("certificate","x509","TLS"), "시각": ("clock","NTP"),
    "메모리 부족": ("OOMKilled","OutOfMemory"), "재시작": ("restart","BackOff","CrashLoopBackOff"),
    "이미지": ("image","ImagePullBackOff","ErrImagePull"), "시간 초과": ("timeout","deadline"),
    "연결 거부": ("refused",), "디스크": ("disk","DiskPressure"), "프로브": ("probe",),
    "인증": ("authentication","unauthorized"), "복제": ("replication",), "마운트": ("mount","volume"),
}
CLOUD_SIGNALS = ("CrashLoopBackOff","BackOff","ImagePullBackOff","ErrImagePull","OOMKilled","out of memory",
                 "readiness probe","liveness probe","DiskPressure","failed","failure","timeout","deadline exceeded",
                 "connection refused","certificate","x509","TLS","mount","volume","read-only","not found",
                 "permission denied","unauthorized","not ready","retry","replication","sync","started","stopped",
                 "container exited","pod sandbox","PLEG","backoff","evicted")
LOG_WORD = re.compile(r"로그|(?:^|\W)logs?(?:$|\W)|kubelet|dkecheck[a-z]+|사례|에러|오류|경고|원인|반복|error|warn(?:ing)?|unknown authority",re.I)
HISTORIC = re.compile(r"어제|그제|오늘|최근|지난|yesterday|today|20\d\d-\d\d-\d\d",re.I)
STOP = re.compile(r"(?:어떤|어제|오늘|그제|최근|지난|동안|노드|에서|서버|기록|로그|오류|에러|경고|장애|실패|문제|반복|가장|자주|보여|알려|찾아|발생|조회|상태|관측|확인|있[어는었]|무슨|해결|원인|대한|직전|직후|앞뒤|언제|최신|정리|있나|이유|해당|검색|실제|지난|검증|테스트|파드|컨테이너|몇\s*건|많았|많은|무엇|했어|요약|정보|무슨|부터|까지|대해|관련|있었|시간대|전후|조치|했는|사례|설명|해줘|해\s*줘|됐|인지|났|줄래|주세요)")
TOKEN = re.compile(r"[A-Za-z][\w.:-]*|[가-힣]{2,}")
NOISE = {"log","logs","error","errors","warn","warning","warnings","info","debug","unknown","node","nodes",
         "pod","pods","kubelet","today","yesterday","recent","last","the","show","any","from","in","hours","minutes","and"}
RELATIVE = re.compile(r"(?:최근|지난|직전|last)?\s*(\d+)\s*(분|시간|일|minutes?|hours?|days?)\s*(?:동안|간|이내)?",re.I)
PROOF = re.compile(r"dkecheck[a-z]+|logproof-[a-z0-9-]+|검증\s*(?:용|로그|이벤트)|verification",re.I)
PROOF_MARKER = re.compile(r"\bdkecheck[a-z]+\b",re.I)

def wants_logs(q,topic):
    if topic=="auth":
        return False
    if LOG_WORD.search(q):
        return True
    if topic=="incident":
        return True
    return bool(topic in ("nodes","pods") and HISTORIC.search(q))

def time_range(q,clock):
    local=clock.astimezone(KST)
    midnight=local.replace(hour=0,minute=0,second=0,microsecond=0)
    date=re.search(r"(?<!\d)(20\d\d-\d\d-\d\d)(?!\d)",q)
    if date:
        start=datetime.fromisoformat(date[1]).replace(tzinfo=KST)
        return start,min(start+timedelta(days=1),local)
    if "어제" in q or "yesterday" in q.lower() or "그제" in q:
        start=midnight-timedelta(days=2 if "그제" in q else 1)
        return start,local if "부터" in q else start+timedelta(days=1)
    if "오늘" in q or "today" in q.lower():
        return midnight,local
    match=RELATIVE.search(q)
    if match:
        unit=match[2].lower()
        scale=1 if unit.startswith(("분","min")) else 60 if unit.startswith(("시","hour")) else 1440
        minutes=int(match[1])*scale
        if not 1<=minutes<=8*1440:
            raise ValueError("조회 기간은 1분에서 8일까지 지정해 주세요.")
        return local-timedelta(minutes=minutes),local
    if re.search(r"지난달|지난주|개월|\d+\s*주|그저께",q):
        raise ValueError("날짜(YYYY-MM-DD) 또는 최근 N분·시간·일로 조회 기간을 지정해 주세요.")
    return local-timedelta(days=1),local

def match_field(q,label):
    name=r"([a-z0-9](?:[-.a-z0-9]*[a-z0-9])?)"
    match=re.search(r"(?i)(?<![a-z0-9-])(?:"+label+r")\s*[=:]\s*"+name,q)
    if not match:
        match=re.search(r"(?i)(?<![a-z0-9-])"+name+r"\s+(?:"+label+r")(?![a-z])",q)
    return match[1].lower() if match else None

@dataclass
class Scope:
    start: int
    end: int
    nodes: list
    levels: list
    source: str|None
    namespace: str|None
    pod: str|None
    proof: bool
    failure_text: bool = False
    proof_marker: str | None = None

    def filters(self,events=False,with_levels=True):
        filters=([{"range":{"at":{"gte":self.start,"lt":self.end}}}] if events else
                 [{"range":{"first_seen":{"lt":self.end}}},{"range":{"last_seen":{"gte":self.start}}}])
        for k,values in (("node",self.nodes),("level",self.levels if with_levels else [])):
            if values:
                filters.append({"terms":{k:values}})
        for k,v in (("source",self.source),("namespace",self.namespace),("pod",self.pod)):
            if v:
                filters.append({"term":{k:v}})
        if with_levels and self.failure_text:
            signals="failed failure exception error timeout denied refused crashloopbackoff oomkilled backoff 실패 오류 에러"
            filters.append({"bool":{"should":[{"term":{"level":"ERROR"}},{"match":{"pattern":signals}}],
                                     "minimum_should_match":1}})
        filters.append({"term":{"verification":self.proof}})
        if self.proof_marker:
            filters.append({"match_phrase":{"pattern":self.proof_marker}})
        return filters

    def describe(self):
        return {"from":iso_ms(self.start),"to_exclusive":iso_ms(self.end),"nodes":self.nodes,"levels":self.levels,
                "source":self.source,"namespace":self.namespace,"pod":self.pod,"verification":self.proof,"failure_text":self.failure_text}

def scope_for(q,options=None,clock=None):
    opts=options or {}
    start,end=time_range(q,clock or datetime.now(timezone.utc))
    start=opts.get("start") or start
    end=opts.get("end") or end
    if start.tzinfo is None or end.tzinfo is None or start>=end or end-start>timedelta(days=8):
        raise ValueError("시각에는 시간대가 필요하며 조회 구간은 8일 이내여야 합니다.")
    nodes=[n.lower() for n in (opts.get("nodes") or node_scope(q))]
    if any(n not in EXPECTED for n in nodes):
        raise ValueError("등록된 노드 MN 또는 SN01~SN08을 지정해 주세요.")
    levels=re.findall(r"(?i)(?<![a-z])(INFO|WARN(?:ING)?|ERROR|UNKNOWN|DEBUG)(?![a-z])",q)
    levels=[v.upper().replace("WARNING","WARN") for v in levels]
    if not levels:
        if re.search(r"(?:오류|에러)\s*(?:등급|레벨|수준)|(?:등급|레벨)\s*(?:오류|에러)",q): levels.append("ERROR")
        if "경고" in q: levels.append("WARN")
    if opts.get("level"): levels=[opts["level"]]
    failure_text=not levels and bool(re.search(r"오류|에러|유실|장애|실패|문제",q))
    src=opts.get("source") or ("kubelet" if re.search(r"kubelet|큐블릿",q,re.I) else None)
    namespace=opts.get("namespace") or match_field(q,"namespace|네임스페이스")
    pod=opts.get("pod") or match_field(q,"pod|파드")
    if src is None and (pod or re.search(r"파드\s*로그|pod\s+logs?",q,re.I)):
        src="pods"
    marker=PROOF_MARKER.search(q)
    return Scope(int(start.timestamp()*1000),int(end.timestamp()*1000),nodes,sorted(set(levels)),src,namespace,pod,
                 bool(PROOF.search(q) or opts.get("verification",False)),failure_text,
                 marker.group(0).lower() if marker else None)

def terms_for(q,scope):
    if scope.proof_marker: return [scope.proof_marker]
    cleaned=RELATIVE.sub(" ",q)
    cleaned=re.sub(r"(?i)\b(?:sn\d+|mn)\b|sn\s*0*\d+|20\d\d-\d\d-\d\d"," ",cleaned,flags=re.I)
    for field in [scope.namespace,scope.pod]:
        if field: cleaned=cleaned.replace(field," ")
    words=[w.lower() for w in TOKEN.findall(STOP.sub(" ",cleaned)) if w.lower() not in NOISE]
    words=[w for w in words if w not in ("워커","서","들이","높은","걸까","대상","모든","해서","했던","였어","했는지","이야","인해","어땠어")]
    for phrase,expansion in CODES.items():
        if phrase in q: words.extend(expansion)
    return list(dict.fromkeys(words))[:24]

def es_query(prefix,body):
    res=reader().post("/"+prefix+"*/_search",json=body)
    res.raise_for_status()
    return res.json()

def evidence(prefix,identifier):
    if prefix == EVENTS and re.fullmatch(r"[0-9]{8}-[0-9a-f]{12,63}", identifier):
        # The alert carries the UTC index date and a prefix of the event's SHA-256.
        r = reader().post(f"/{EVENTS}{identifier[:8]}/_search", json={
            "size": 2, "track_total_hits": False, "query": {"prefix": {"event_id": identifier}}})
        if r.status_code == 404: return None
        r.raise_for_status()
        hits = r.json()["hits"]["hits"]
        if not hits: return None
        if len(hits) > 1: raise ValueError("여러 이벤트가 일치합니다. 더 긴 근거 코드를 입력해 주세요.")
        row = hits[0]["_source"]
    else:
        if not ID.fullmatch(identifier): return None
        r=reader().get(f"/{index_for(prefix,identifier)}/_doc/{identifier}",params={"_source_excludes":"vector"})
        if r.status_code==404: return None
        r.raise_for_status()
        row=r.json()["_source"]
    for k in ("at","first_seen","last_seen","window_start"):
        if k in row: row[k]=iso_ms(row[k])
    if prefix==GROUPS:
        row["events"]=[f"/logs/events/{i}" for i in row["sample_ids"]]
    return row

def event_page(group,offset=0,limit=50,after=None):
    if not ID.fullmatch(group): return None
    page={"size":limit,"track_total_hits":True,"query":{"term":{"group_id":group}},
          "sort":[{"at":"asc"},{"event_id":"asc"}],"_source":False}
    if after:
        match=re.fullmatch(r"(\d+):([0-9]{8}-[0-9a-f]{64})",after)
        if not match or offset: raise ValueError("유효한 이벤트 페이지 커서가 필요합니다.")
        page["search_after"]=[int(match[1]),match[2]]
    else:
        page["from"]=offset
    result=es_query(EVENTS,page)["hits"]
    hits=result["hits"]
    next_cursor=":".join(map(str,hits[-1]["sort"])) if len(hits)==limit else None
    return {"total":result["total"]["value"],"offset":offset,"next_cursor":next_cursor,
            "events":["/logs/events/"+h["_id"] for h in hits]}

def slice_events(ids,scope):
    if not ids: return {}
    result=es_query(EVENTS,{"size":0,"query":{"bool":{"filter":[{"terms":{"group_id":ids}},
         {"range":{"at":{"gte":scope.start,"lt":scope.end}}}]}},
         "aggs":{"groups":{"terms":{"field":"group_id","size":len(ids)},"aggs":{
           "first":{"min":{"field":"at"}},"last":{"max":{"field":"at"}},
           "examples":{"top_hits":{"size":3,"sort":[{"at":"asc"},{"event_id":"asc"}],
                                  "_source":["event_id","at","message"]}}}}}})
    return {b["key"]:b for b in result["aggregations"]["groups"]["buckets"]}


def dense_occurrences(scope, vector, depth):
    filters = scope.filters()
    groups = f"/{GROUPS}*/_search"
    selection = {"size": depth, "track_total_hits": False, "_source": {"excludes": ["vector", "sample_ids"]}}
    es = reader()
    page_size = 2048

    def pattern_page(after=None):
        composite = {"size": page_size, "sources": [{"id": {"terms": {"field": "pattern_id"}}}]}
        aggs = {"ids": {"composite": composite}}
        if after:
            composite["after"] = after
        else:
            # Only pre-migration daily indices can contain embedded occurrence documents.
            aggs["legacy"] = {"filter": {"exists": {"field": "vector"}},
                              "aggs": {"indices": {"terms": {"field": "_index", "size": 16}}}}
        return checked_search(es, groups, {"size": 0, "track_total_hits": False,
                              "query": {"bool": {"filter": filters}}, "aggs": aggs})["aggregations"]

    def nearest(pattern_filter, k):
        knn = {"field": "vector", "query_vector": vector, "k": k, "num_candidates": max(96, k * 2)}
        if pattern_filter:
            knn["filter"] = pattern_filter
        return checked_search(es, f"/{PATTERNS}/_search", {
            "size": k, "track_total_hits": False, "_source": False, "knn": knn})["hits"]["hits"]

    def occurrences(patterns):
        if not patterns:
            return []
        scored = [{"constant_score": {"filter": {"term": {"pattern_id": h["_id"]}}, "boost": h["_score"]}}
                  for h in patterns]
        return checked_search(es, groups, {**selection, "query": {"bool": {
            "filter": filters, "should": scored, "minimum_should_match": 1}},
            "sort": [{"_score": "desc"}, {"last_seen": "desc"}, {"group_id": "asc"}]})["hits"]["hits"]

    first = pattern_page()
    page = first["ids"]
    new_hits = []
    if len(page["buckets"]) == page_size:
        # Broad scope: common queries can be answered without walking every eligible pattern ID.
        coarse = []
        if scope.levels:
            coarse.append({"terms": {"level": scope.levels}})
        if scope.source:
            coarse.append({"term": {"source": scope.source}})
        candidates = nearest({"bool": {"filter": coarse}} if coarse else None, depth * 2)
        new_hits = occurrences(candidates)
    if len(new_hits) < depth:
        # A rare node, namespace, Pod or time interval can be absent from the global top-k.
        # Search *all* eligible IDs in disjoint pages. Cosine scores are comparable across pages.
        best = []
        while page["buckets"]:
            keys = [b["key"]["id"] for b in page["buckets"]]
            best.extend(nearest({"ids": {"values": keys}}, min(depth, len(keys))))
            best = sorted(best, key=lambda h: (-h["_score"], h["_id"]))[:depth]
            if len(keys) < page_size or not page.get("after_key"):
                break
            page = pattern_page(page["after_key"])["ids"]
        new_hits = occurrences(best)
    legacy = [b["key"] for b in first["legacy"]["indices"]["buckets"]]
    if legacy:
        knn = {"field": "vector", "query_vector": vector, "k": depth, "num_candidates": max(96, depth),
               "filter": {"bool": {"filter": filters, "must_not": [{"exists": {"field": "pattern_id"}}]}}}
        old = checked_search(es, "/" + ",".join(legacy) + "/_search", {**selection, "knn": knn})
        by_id = {h["_id"]: h for h in [*old["hits"]["hits"], *new_hits]}
        return sorted(by_id.values(), key=lambda h: (-h["_score"], -h["_source"]["last_seen"], h["_id"]))[:depth]
    return new_hits

def retrieve(q,mode="hybrid",limit=5,options=None):
    scope=scope_for(q,options)
    terms=terms_for(q,scope)
    f=scope.filters()
    depth=min(64,max(20,limit*3))
    select={"size":depth,"_source":{"excludes":["vector","sample_ids"]}}
    def run(body):
        return es_query(GROUPS,{**select,**body})["hits"]["hits"]
    ranks=[]
    lexical_ids=set()
    repeated=bool(re.search(r"반복|repeated",q,re.I))
    if not terms:
        # Rank by actual events inside the requested interval, including partial five-minute windows.
        freq=repeated or bool(re.search(r"자주|빈도|많",q))
        aggs={"terms":{"field":"group_id","size":depth,"min_doc_count":2 if repeated else 1,
                       "order":{"_count" if freq else "latest":"desc"}},"aggs":{"latest":{"max":{"field":"at"}}}}
        buckets=es_query(EVENTS,{"size":0,"query":{"bool":{"filter":scope.filters(events=True)}},
                                 "aggs":{"selection":aggs}})["aggregations"]["selection"]["buckets"]
        if buckets:
            docs=[{"_index":index_for(GROUPS,b["key"]),"_id":b["key"]} for b in buckets]
            response=reader().post("/_mget",params={"_source_excludes":"vector,sample_ids"},json={"docs":docs})
            response.raise_for_status()
            ranks.append([d for d in response.json()["docs"] if d.get("found")])
    else:
        match={"multi_match":{"query":" ".join(terms),"fields":["pattern^3","pod","container","namespace"]}}
        if mode in ("bm25","hybrid"):
            lex=run({"query":{"bool":{"filter":f,"must":[match]}}})
            lexical_ids={h["_id"] for h in lex}
            ranks.append(lex)
        if mode in ("dense","hybrid"):
            terms_text=q+" "+" ".join(terms)
            ranks.append(dense_occurrences(scope,embed("query: "+terms_text),depth))
    docs,scores={},{}
    for ranklist in ranks:
        for rank,h in enumerate(ranklist,1):
            key=h["_id"]
            docs[key]=h["_source"]
            scores[key]=scores.get(key,0)+(1/(60+rank) if len(ranks)>1 else (h.get("_score") or 1/rank))
    ids=sorted(scores,key=lambda k:-scores[k])[:limit*2]
    bins=slice_events(ids,scope)
    hits=[]
    for identifier in ids:
        if identifier not in bins or (repeated and bins[identifier]["doc_count"]<2): continue
        g=docs[identifier]; b=bins[identifier]
        samples=[hit["_source"] for hit in b["examples"]["hits"]["hits"]]
        row={k:v for k,v in g.items() if k not in ("window_start","first_seen","last_seen","count")}
        row.update({"id":identifier,"title":g["pattern"],"kind":"collected","score":round(scores[identifier],6),
             "matched_text":identifier in lexical_ids,"count":b["doc_count"],"first_seen":iso_ms(b["first"]["value"]),
             "last_seen":iso_ms(b["last"]["value"]),"evidence":"/logs/groups/"+identifier,
             "event_evidence":["/logs/events/"+x["event_id"] for x in samples]})
        hits.append(row)
        if len(hits)>=limit: break
    return {"corpus":"collected_logs","mode":mode if terms else "filtered","scope":scope.describe(),"hits":hits,
            "terms":terms}

def coverage(hours=24):
    r=es_query(EVENTS,{"size":0,"query":{"bool":{"filter":[{"range":{"at":{"gte":f"now-{hours}h","lt":"now"}}},
                         {"term":{"verification":False}}]}},"aggs":{"nodes":{"terms":{"field":"node","size":16},
          "aggs":{"sources":{"terms":{"field":"source","size":4}},"last":{"max":{"field":"at"}}}}}})
    nodes={b["key"]:{"events":b["doc_count"],"latest":iso_ms(b["last"]["value"]),
                     "sources":{s["key"]:s["doc_count"] for s in b["sources"]["buckets"]}}
           for b in r["aggregations"]["nodes"]["buckets"]}
    return {"hours":hours,"nodes":nodes,"missing":sorted(set(EXPECTED)-set(nodes))}

CONTEXT = re.compile(r"직전|직후|전후|앞뒤|회복|복구|before|after",re.I)

def neighbors(group,first,last,minutes=5,scope_start=None,scope_end=None):
    # Keep before/after observations on the same log source; temporal proximity does not imply causation.
    identity=[{"term":{k:group[k]}} for k in ("node","source","verification","pod_uid","container") if k in group]
    first_ms=int(datetime.fromisoformat(first).timestamp()*1000)
    last_ms=int(datetime.fromisoformat(last).timestamp()*1000)
    span=minutes*60000
    intervals=[("before",max(scope_start or 0,first_ms-span),first_ms,"desc"),
               ("after",last_ms+1,min(scope_end or (last_ms+span+1),last_ms+span+1),"asc")]
    out=[]
    for direction,start,end,order in intervals:
        if start>=end: continue
        result=es_query(EVENTS,{"size":2,"query":{"bool":{"filter":[*identity,{"range":{"at":{"gte":start,"lt":end}}}],
                    "must_not":[{"term":{"group_id":group["group_id"]}}]}},"sort":[{"at":order},{"event_id":order}],
                    "_source":["node","source","level","at","event_id","message"]})
        for hit in result["hits"]["hits"]:
            doc=hit["_source"]
            out.append({"id":doc["event_id"],"href":"/logs/events/"+doc["event_id"],"kind":"collected",
                        "direction":direction,"at":iso_ms(doc["at"]),"node":doc["node"],"source":doc["source"],
                        "level":doc["level"],"title":f"{direction} · {doc['node'].upper()} {doc['level']}",
                        "excerpt":clean_excerpt(doc["message"],250)})
    return out

def group_context(identifier,minutes):
    g=evidence(GROUPS,identifier)
    if g is None: return None
    return {"group_id":identifier,"minutes_each_side":minutes,
            "events":neighbors(g,g["first_seen"],g["last_seen"],minutes)}

def clean_excerpt(text,limit):
    return re.sub(r"[\x00-\x1f\x7f-\x9f]"," ",text)[:limit]

def answer(q,use_llm):
    result=retrieve(q,"hybrid",8)
    candidates=result["hits"]
    if result["terms"]:
        # Broad-vector neighbors can be explored in /search. Operational assertions require text evidence.
        candidates=[g for g in candidates if g["matched_text"]]
    rows=candidates[:3]
    out={"intent":"log_search","corpus":"collected_logs","scope":result["scope"],
         "sources":[],"cited_ids":[],"llm":{"status":"insufficient_evidence"}}
    if not rows:
        scope=scope_for(q)
        available=es_query(EVENTS,{"size":0,"track_total_hits":True,"query":{"bool":{"filter":scope.filters(events=True,with_levels=False)}}})
        n=available["hits"]["total"]["value"]
        out["scope_event_count"]=n
        out["answer"]=(f"지정한 범위에서 로그 {n}건을 확인했지만 질문 조건을 뒷받침하는 근거는 찾지 못했습니다."
                       if n else "지정한 노드·시간 범위의 수집 로그가 없어 발생 여부를 확인할 수 없습니다.")
        return out
    facts=[]
    for g in rows:
        sig=[c for c in CLOUD_SIGNALS if c.lower() in g["pattern"].lower()]
        # Arbitrary application log strings, pod names and user questions never enter the provider prompt.
        facts.append({"id":g["id"],"노드":g["node"],"출처":g["source"],"레벨":g["level"],"횟수":g["count"],
                      "최초_UTC":g["first_seen"],"마지막_UTC":g["last_seen"],"기록된_기술용어":sig})
        out["sources"].append({"id":g["id"],"kind":"collected","title":f"{g['node'].upper()} {g['level']} · {g['count']}건",
                               "href":g["evidence"],"events":g["event_evidence"],"excerpt":clean_excerpt(g["pattern"],350),
                               "first_seen":g["first_seen"],"last_seen":g["last_seen"]})
    first=rows[0]
    out["answer"]=f"{first['node'].upper()}에서 {first['level']} 로그 {first['count']}건을 확인했습니다. {first['first_seen']} ~ {first['last_seen']} · {clean_excerpt(first['pattern'],250)}"
    out["cited_ids"]=[first["id"]]
    if CONTEXT.search(q):
        lo=int(datetime.fromisoformat(result["scope"]["from"]).timestamp()*1000)
        hi=int(datetime.fromisoformat(result["scope"]["to_exclusive"]).timestamp()*1000)
        surrounding=neighbors(first,first["first_seen"],first["last_seen"],scope_start=lo,scope_end=hi)
        out["context"]=surrounding
        out["sources"].extend(surrounding)
        for ev in surrounding:
            sig=[c for c in CLOUD_SIGNALS if c.lower() in ev["excerpt"].lower()]
            facts.append({"id":ev["id"],"관측_순서":ev["direction"],"시각_UTC":ev["at"],"레벨":ev["level"],
                          "노드":ev["node"],"출처":ev["source"],"기록된_기술용어":sig})
        out["answer"]+=f" 같은 출처에서 앞뒤 5분 안의 인접 이벤트 {len(surrounding)}건을 함께 조회했습니다."
        out["cited_ids"].extend(e["id"] for e in surrounding)
    if not use_llm:
        out["llm"]={"status":"disabled_for_request"}
        return out
    generated,meta=openai_api.generate("실제로 수집한 로그를 한국어로 요약한다. 원래 레벨을 표시한다. 실패 표현만으로 실제 서비스 중단이나 복구를 단정하지 않는다. 횟수는 인용한 묶음의 수치를 그대로 쓰고 표본을 전체 합계로 일반화하지 않는다.",facts,[])
    if generated:
        cited_counts={f["횟수"] for f in facts if f["id"] in generated["sources"] and "횟수" in f}
        counts={int(x.replace(",","")) for x in re.findall(r"(\d[\d,]*)\s*(?:회|번|건)",generated["answer"])}
        if counts-cited_counts or ("각각" in generated["answer"] and len(counts)==1 and len(cited_counts)>1):
            generated=None
            meta={**meta,"status":"invalid_measurement"}
    out["llm"]=meta
    if generated:
        out["verified_answer"]=out["answer"]
        out["answer"]=generated["answer"]
        out["cited_ids"]=generated["sources"]
    return out
