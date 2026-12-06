#!/usr/bin/env python3
"""Register a project API key from an interactive terminal, without logging it."""
import base64
import getpass
import json
import os
import subprocess
import sys

if not sys.stdin.isatty():
    sys.exit("MN의 대화형 터미널에서 실행해 주세요.")
env = dict(os.environ)
k = ["kubectl", "-n", "dke-logmanager"]
check = subprocess.run(k + ["auth","can-i","patch","secrets"], env=env, stdout=subprocess.DEVNULL)
if check.returncode:
    sys.exit("현재 kubectl 컨텍스트와 dke-logmanager 네임스페이스의 Secret 권한을 확인해 주세요.")
key = getpass.getpass("OpenAI 프로젝트 API 키 (입력 숨김): ").strip()
if not key.startswith("sk-") or len(key) < 30 or any(c.isspace() for c in key):
    sys.exit("API 키 형식을 확인해 주세요.")
secret = {"apiVersion":"v1","kind":"Secret","metadata":{"name":"openai-api"},
          "type":"Opaque","data":{"key":base64.b64encode(key.encode()).decode()}}
res = subprocess.run(k + ["apply","--server-side","--field-manager=dke-key-setup","-f","-"],
                     env=env, input=json.dumps(secret).encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if res.returncode:
    sys.exit("등록 실패. 프로젝트 자격증명과 Secret 권한을 확인해 주세요.")
print("프로젝트 API 키 등록 완료. 실행 중인 API에는 Secret 볼륨 갱신 후 반영됩니다.")
