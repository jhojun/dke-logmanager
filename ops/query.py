#!/usr/bin/env python3
"""Ask from MN using an ephemeral, localhost-only forwarding socket."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import subprocess
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request,urlopen

@contextmanager
def connection():
    if os.getenv("DKE_URL"):
        yield os.environ["DKE_URL"].rstrip("/")
        return
    env=dict(os.environ)
    proc=subprocess.Popen(["kubectl","-n","dke-logmanager","port-forward","--address","127.0.0.1","svc/api",":8000"],
                          env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    try:
        if not select.select([proc.stdout],[],[],12)[0]:
            raise SystemExit("서비스 연결 제한시간을 넘겼습니다.")
        line=proc.stdout.readline()
        match=re.search(r"Forwarding from 127\.0\.0\.1:(\d+)",line)
        if not match:
            raise SystemExit("프로젝트 접근과 배포를 확인해 주세요. "+line.strip()[:350])
        # kubectl writes a line for each connection. Drain its pipe during long evaluations.
        def drain():
            for _ in proc.stdout:
                pass
        Thread(target=drain,daemon=True).start()
        yield "http://127.0.0.1:"+match[1]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

def request(base,path,body):
    req=Request(base+path,data=json.dumps(body,ensure_ascii=False).encode(),headers={"Content-Type":"application/json"})
    try:
        with urlopen(req,timeout=42) as r:
            return json.load(r)
    except HTTPError as exc:
        raise RuntimeError(f"API HTTP {exc.code}: "+exc.read(400).decode(errors="replace")) from None

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("query",nargs="?")
    p.add_argument("--no-llm",action="store_true",help="검색 근거와 집계 결과만 조회")
    p.add_argument("--coverage",action="store_true",help="최근 24시간 노드별 로그 수집 범위")
    p.add_argument("--evidence",action="store_true",help="Discord 요약의 근거 코드 또는 전체 근거 경로 열기")
    p.add_argument("--status",action="store_true",help="실측값만 조회")
    p.add_argument("--json",action="store_true")
    args=p.parse_args()
    with connection() as url:
        if args.coverage or args.evidence:
            path="/logs/coverage" if args.coverage else args.query
            if args.evidence:
                if re.fullmatch(r"[0-9]{8}-[0-9a-f]{12,64}",path or ""):
                    path="/logs/events/"+path
                if not re.fullmatch(r"/(?:logs/events/[0-9]{8}-[0-9a-f]{12,64}|logs/groups/[0-9]{8}-[0-9a-f]{64}(?:/(?:events|context))?|host/evidence/[0-9]{8}-[0-9a-f]{64})",path or ""):
                    p.error("알림의 근거 코드 또는 조회할 로그·호스트 감사 경로를 지정해 주세요.")
            with urlopen(url+path,timeout=15) as r:
                out=json.load(r)
        else:
            if not args.query: p.error("질문을 입력해 주세요.")
            payload={"query":args.query}
            if not args.status: payload["use_llm"]=not args.no_llm
            out=request(url,"/status" if args.status else "/ask",payload)
    if args.json or args.coverage or args.evidence:
        print(json.dumps(out,ensure_ascii=False,indent=2))
    else:
        print(out["answer"])
        if out.get("intent")!="incident" and out.get("verified_answer") and out["verified_answer"]!=out["answer"]:
            print("실측 ·",out["verified_answer"])
        if "llm" in out:
            print("OpenAI ·",out["llm"]["status"])
        if "source" in out:
            print(out["source"],"·",out.get("observed_at",""))
        for src in out.get("sources",[]):
            if src["id"] in out.get("cited_ids",[]):
                print(src["title"],src["href"])
                if src.get("events"): print("원본 이벤트 ·",src["events"][0])
