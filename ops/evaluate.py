#!/usr/bin/env python3
"""Offline judgments, end-to-end search latency through the same deployed API."""
import json
import math
import os
from datetime import datetime,timezone
from pathlib import Path
from statistics import mean
from time import perf_counter
from urllib.request import Request,urlopen

ROOT=Path(__file__).resolve().parents[1]
BASE=os.getenv("DKE_URL","http://127.0.0.1:18080").rstrip("/")
MODES=("bm25","dense","hybrid")
def post(path,body):
    req=Request(BASE+path,data=json.dumps(body,ensure_ascii=False).encode(),headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=40) as r:
        return json.load(r)
def dcg(grades):
    return sum((2**v-1)/math.log2(i+2) for i,v in enumerate(grades))
def summary(rows):
    times=sorted(r["ms"] for r in rows)
    return {"n":len(rows),"hit3":sum(r["hit3"] for r in rows),"top1":sum(r["top1"] for r in rows),
            "ndcg5":round(mean(r["ndcg5"] for r in rows),4),"p95_ms":round(times[math.ceil(.95*len(times))-1],1)}
def main():
    queries=json.loads((ROOT/"data/queries.json").read_text())
    rows=[]
    for mode in MODES:
        post("/evaluation/search",{"query":"준비 상태 확인","mode":mode})
    for i,q in enumerate(queries):
        for j in range(3):
            mode=MODES[(i+j)%3]
            start=perf_counter()
            hits=post("/evaluation/search",{"query":q["query"],"mode":mode,"limit":5})["hits"]
            ms=(perf_counter()-start)*1000
            ids=[h["id"] for h in hits]
            grades=[q["relevance"].get(x,0) for x in ids]
            ideal=sorted(q["relevance"].values(),reverse=True)[:5]
            rows.append({"id":q["id"],"query":q["query"],"group":q["group"],"mode":mode,"ids":ids,
                         "expected":next(k for k,v in q["relevance"].items() if v==3),"hit3":3 in grades[:3],
                         "top1":bool(grades and grades[0]==3),"ndcg5":dcg(grades)/dcg(ideal),"ms":round(ms,2)})
    aggregate={m:summary([r for r in rows if r["mode"]==m]) for m in MODES}
    sub={g:{m:summary([r for r in rows if r["mode"]==m and r["group"]==g]) for m in MODES}
         for g in dict.fromkeys(q["group"] for q in queries)}
    out=ROOT/"results"
    out.mkdir(exist_ok=True)
    result={"measured_at":datetime.now(timezone.utc).isoformat(),"summary":aggregate,"by_group":sub,"details":rows}
    (out/"evaluation.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
    lines=["# 장애 검색 평가","",f"측정 시각 {result['measured_at']}. 실제 배포 API에 30개 질문을 각 방식으로 한 번씩 보냈다. 방식별 예열 요청 1회를 제외했다. P95는 MN에서 포트포워드를 거친 단일 클라이언트의 측정값이다.",
           "","| 방식 | 주요 정답 1위 | 주요 정답 상위 3개 | nDCG@5 | P95 |","|---|---:|---:|---:|---:|"]
    for m,s in aggregate.items():
        lines.append(f"| {m} | {s['top1']}/{s['n']} | {s['hit3']}/{s['n']} | {s['ndcg5']:.4f} | {s['p95_ms']} ms |")
    lines+=["","주요 문서의 관련도는 3, 참고할 만한 문서는 1이다. 각 질의의 nDCG는 5위까지의 이득을 이상적인 순서의 이득으로 나누었다. 하이브리드는 RRF로 결합하며 질의 전체가 등록된 오류 문자열과 일치하면 그 문서를 우선한다. 초기 실행에서 발견한 문자열 매칭 문제를 같은 표본으로 재평가했다. 직접 작성한 소규모 평가셋이므로 실제 사용자 질의에 대한 성능은 별도로 검증해야 한다.","","## 질의 유형별 nDCG@5","","| 유형 | BM25 | Dense | Hybrid |","|---|---:|---:|---:|"]
    for g in sub:
        lines.append("| "+g+" | "+" | ".join(f"{sub[g][m]['ndcg5']:.4f}" for m in MODES)+" |")
    lines+=["","## 정답을 첫 번째로 찾지 못한 사례",""]
    failures=[r for r in rows if not r["top1"]]
    for r in failures[:12]:
        lines.append(f"- {r['mode']} · {r['query']} → 첫 결과 {r['ids'][0] if r['ids'] else '없음'}, 주요 정답 {r['expected']}")
    if not failures:
        lines.append("이 표본에서는 주요 정답의 1위 누락이 없었다.")
    (out/"evaluation.md").write_text("\n".join(lines)+"\n")
    print(json.dumps(aggregate,ensure_ascii=False))
if __name__=="__main__":
    main()
