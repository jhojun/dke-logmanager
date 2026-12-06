"""Bounded, stateless calls to OpenAI Responses. Credentials are read from a rotated Secret volume."""
import json
import os
from pathlib import Path
from threading import BoundedSemaphore

import httpx

MODEL = os.getenv("OPENAI_MODEL","gpt-4.1-mini")
KEY_FILE = Path(os.getenv("OPENAI_KEY_FILE","/run/openai/key"))
SLOTS = BoundedSemaphore(2)
URL = "https://api.openai.com/v1/responses"

def key():
    try:
        return KEY_FILE.read_text().strip()
    except FileNotFoundError:
        return ""

def generate(purpose, facts, keywords, transport=None):
    api_key = key()
    if not api_key:
        return None, {"provider":"openai","status":"key_missing","model":MODEL}
    meta = {"provider":"openai","model":MODEL}
    ids = [v["id"] for v in facts]
    schema = {"type":"object","additionalProperties":False,"required":["answer","sources"],
              "properties":{"answer":{"type":"string"},"sources":{"type":"array","items":{"type":"string","enum":ids}}}}
    body = {"model":MODEL,"store":False,"max_output_tokens":320,
            "instructions":"한국어 운영 담당자에게 답한다. 주어진 근거만 사용한다. 현재 상태는 측정값과 범위를 보존하고, 과거 사례를 현재 사실로 표현하지 않는다. 합성 사례면 가상임을 명시한다. 장애 원인이나 조치 성공 여부를 새로 추정하지 않는다. 두 문장 이내로 답하고 사용한 근거 ID를 sources에 넣는다.",
            "input":json.dumps({"목적":purpose,"주제":keywords,"근거":facts},ensure_ascii=False),
            "text":{"format":{"type":"json_schema","name":"grounded_answer","strict":True,"schema":schema}}}
    if not SLOTS.acquire(blocking=False):
        return None, {**meta,"status":"busy"}
    try:
        with httpx.Client(timeout=httpx.Timeout(25,connect=5),trust_env=False,transport=transport) as c:
            r = c.post(URL,headers={"Authorization":"Bearer "+api_key},json=body)
        if not r.is_success:
            try:
                code = r.json()["error"]["code"]
            except (ValueError,KeyError,TypeError):
                code = None
            status = {401:"authentication_failed",403:"permission_denied",404:"model_unavailable",429:"rate_limited"}.get(r.status_code,"provider_error")
            if code in ("credit_balance_exhausted","insufficient_quota","billing_hard_limit_reached"):
                status="quota_exhausted"
            return None, {**meta,"status":status,"http_status":r.status_code}
        out = r.json()
        if out.get("status") != "completed":
            return None, {**meta,"status":"incomplete"}
        message = "".join(c["text"] for item in out.get("output",[]) if item.get("type")=="message"
                          for c in item.get("content",[]) if c.get("type")=="output_text")
        parsed=json.loads(message)
        cites = parsed["sources"]
        if not isinstance(cites,list) or not cites or any(c not in ids for c in cites) or not isinstance(parsed["answer"],str) or not parsed["answer"].strip():
            return None,{**meta,"status":"invalid_evidence"}
        return parsed,{**meta,"status":"ok","model":out.get("model",MODEL),
                       "tokens":out.get("usage",{}).get("total_tokens")}
    except httpx.HTTPError:
        return None,{**meta,"status":"network_unavailable"}
    except (ValueError,KeyError,TypeError):
        return None,{**meta,"status":"invalid_response"}
    finally:
        SLOTS.release()
