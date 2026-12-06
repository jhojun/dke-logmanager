import re
from datetime import datetime
from contextlib import asynccontextmanager
from decimal import Decimal
from typing import Literal
from urllib.parse import quote

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import openai_api, log_rag, host_query
from .log_store import EVENTS, GROUPS, PATTERNS
from .log_patterns import RetryBulk
from .search import DOCS, encoder, reader, search
from .status import intent, live

class Question(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1,max_length=600)

    @field_validator("query")
    @classmethod
    def clean(cls,v):
        if not v.strip():
            raise ValueError("빈 질문")
        return v.strip()

class EvaluationSearch(Question):
    mode: Literal["bm25","dense","hybrid"] = "hybrid"
    kind: Literal["all","observed","synthetic"] = "all"
    limit: int = Field(default=5,ge=1,le=16)

class Search(Question):
    mode: Literal["bm25","dense","hybrid"] = "hybrid"
    limit: int = Field(default=5,ge=1,le=20)
    nodes: list[str] = Field(default_factory=list,max_length=9)
    level: Literal["INFO","WARN","ERROR","DEBUG","UNKNOWN"] | None = None
    source: Literal["pods","kubelet"] | None = None
    namespace: str | None = Field(default=None,max_length=63)
    pod: str | None = Field(default=None,max_length=253)
    start: datetime | None = None
    end: datetime | None = None
    verification: bool = False

class Ask(Question):
    use_llm: bool = True

@asynccontextmanager
async def lifespan(_):
    encoder()
    yield

app = FastAPI(title="DKE LogManager",version="1.0",lifespan=lifespan)

@app.get("/")
def info():
    return {"docs":"/docs","endpoints":["/search","/status","/ask","/logs/coverage","/logs/groups/{id}","/logs/events/{id}","/evaluation/search"],"corpus":"collected_logs","model":openai_api.MODEL,
            "openai_configured":bool(openai_api.key())}

@app.get("/healthz")
def health():
    return {"status":"up"}

@app.get("/readyz")
def ready():
    try:
        reader().head("/"+PATTERNS).raise_for_status()
        r = reader().get("/"+GROUPS+"*/_count")
        r.raise_for_status()
        return {"status":"ready","corpus":"collected_logs","groups":r.json()["count"]}
    except httpx.HTTPError:
        pass
    raise HTTPException(503,"검색 인덱스를 준비하고 있습니다.")

@app.get("/evidence/{doc_id}",include_in_schema=False)
def legacy_evidence(doc_id: str):
    if doc_id not in DOCS:
        raise HTTPException(404,"근거를 찾을 수 없습니다.")
    return RedirectResponse("/evaluation/evidence/"+doc_id,status_code=308)

@app.get("/evaluation/evidence/{doc_id}")
def evidence(doc_id: str):
    if doc_id not in DOCS:
        raise HTTPException(404,"근거를 찾을 수 없습니다.")
    return DOCS[doc_id]

@app.post("/evaluation/search")
def evaluation_search(body: EvaluationSearch):
    try:
        hits=search(body.query,body.mode,body.kind,body.limit)
        for hit in hits:
            hit["evidence"]="/evaluation/evidence/"+hit["id"]
        return {"corpus":"evaluation_cases","mode":body.mode,"hits":hits}
    except httpx.HTTPError:
        raise HTTPException(503,"검색 엔진에 연결할 수 없습니다.")

def log_call(fn,*args):
    try:
        return fn(*args)
    except ValueError as exc:
        raise HTTPException(422,str(exc))
    except (httpx.HTTPError, RetryBulk):
        raise HTTPException(503,"수집 로그 인덱스를 조회할 수 없습니다.")

@app.post("/search")
def run_search(body: Search):
    return log_call(log_rag.retrieve,body.query,body.mode,body.limit,body.model_dump(exclude={"query","mode","limit"}))

@app.get("/logs/coverage")
def coverage(hours:int=Query(24,ge=1,le=192)):
    return log_call(log_rag.coverage,hours)

@app.get("/logs/groups/{identifier}")
def group_evidence(identifier:str):
    return log_call(log_rag.evidence,GROUPS,identifier) or missing()

@app.get("/logs/groups/{identifier}/events")
def group_events(identifier:str,offset:int=Query(0,ge=0,le=9900),limit:int=Query(50,ge=1,le=100),after:str|None=Query(None,max_length=100)):
    return log_call(log_rag.event_page,identifier,offset,limit,after) or missing()

@app.get("/logs/groups/{identifier}/context")
def group_context(identifier:str,minutes:int=Query(5,ge=1,le=30)):
    return log_call(log_rag.group_context,identifier,minutes) or missing()

@app.get("/logs/events/{identifier}")
def event_evidence(identifier:str):
    return log_call(log_rag.evidence,EVENTS,identifier) or missing()

def missing():
    raise HTTPException(404,"수집 로그 근거 ID를 찾을 수 없습니다.")

class HostSearch(Question):
    category: Literal["auth","sudo","file","package","process","socket","user","host","ssh"] | None = None
    nodes: list[str] = Field(default_factory=list,max_length=9)
    action: str | None = Field(default=None,max_length=80)
    user: str | None = Field(default=None,max_length=100)
    source_ip: str | None = Field(default=None,max_length=64)
    path: str | None = Field(default=None,max_length=512)
    command: str | None = Field(default=None,max_length=512)
    package: str | None = Field(default=None,max_length=160)
    process: str | None = Field(default=None,max_length=160)
    start: datetime | None = None
    end: datetime | None = None
    limit: int = Field(default=20,ge=1,le=100)

@app.post("/host/audit")
def host_search(body:HostSearch):
    return log_call(host_query.search,body.query,body.category,body.model_dump(exclude_none=True))

@app.get("/host/evidence/{id_}")
def host_evidence(id_:str):
    doc=log_call(host_query.evidence,id_)
    if doc is None: raise HTTPException(404,"호스트 감사 근거를 찾을 수 없습니다.")
    return doc

@app.get("/host/metrics")
def metric_history(node:str|None=None,start:datetime|None=None,end:datetime|None=None):
    return log_call(host_query.search,"","metrics",{"nodes":[node] if node else [],"start":start,"end":end})

def status_query(q):
    category=host_query.route(q)
    if category: return log_call(host_query.answer,q,category,False)
    try:
        return live(q)
    except (httpx.HTTPError,OSError):
        raise HTTPException(503,"현재 상태 근거를 조회할 수 없습니다.")

@app.post("/status")
def status_post(body: Question):
    return status_query(body.query)

@app.get("/status")
def status_get(query: str=Query(min_length=1,max_length=600)):
    return status_query(query)

def numbers(text):
    return {Decimal(n) for n in re.findall(r"\d+(?:\.\d+)?",text)}

@app.post("/ask")
def ask(body: Ask):
    q=body.query
    category=host_query.route(q)
    if category: return log_call(host_query.answer,q,category,body.use_llm)
    topic=intent(q)
    if log_rag.wants_logs(q,topic):
        return log_call(log_rag.answer,q,body.use_llm)
    result=status_query(q)
    if result.get("status") in ("unsupported","not_found"):
        return {**result,"sources":[],"llm":{"status":"insufficient_evidence"}}
    sources=[{"id":"live","kind":"live","title":result["source"],"href":"/status?query="+quote(q)}]
    facts=[{"id":"live","확인_결과":result["answer"]}]
    if topic=="nodes" and result["total"]:
        facts[0]["Ready 비율"]=f"{100*result['ready']/result['total']:.2f}%"
    purpose="현재 측정 또는 로그 집계 결과를 전달. 제공된 측정값과 단위를 그대로 쓰고 시각을 새로 추가하지 않는다."
    result.update({"sources":sources,"cited_ids":["live"]})
    if not body.use_llm:
        result["llm"]={"status":"disabled_for_request"}
        return result
    answer, meta=openai_api.generate(purpose,facts,[])
    if answer and topic!="incident" and not numbers(answer["answer"]).issubset(numbers(str(facts))):
        answer=None
        meta={**meta,"status":"invalid_measurement"}
    if answer:
        result["verified_answer"]=result["answer"]
        result.update({"answer":answer["answer"],"cited_ids":answer["sources"]})
    result["llm"]=meta
    return result
