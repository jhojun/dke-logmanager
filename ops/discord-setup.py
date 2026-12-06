#!/usr/bin/env python3
"""Register operator-supplied Discord credentials without printing them or putting them in argv."""
import base64
import getpass
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

state=Path.home()/".local/state/dke-logmanager"
api="https://discord.com/api/v10"
def snowflake(prompt):
    value=input(prompt).strip()
    if not re.fullmatch(r"[0-9]{16,21}",value):
        raise SystemExit("Discord 개발자 모드에서 서버 또는 채널 ID 복사를 사용해 주세요.")
    return value

def fetch(url,token=None):
    headers={"User-Agent":"DKE-LogManager/1.0"}
    if token: headers["Authorization"]="Bot "+token
    try:
        with urlopen(Request(url,headers=headers),timeout=12) as r:
            return json.load(r)
    except HTTPError as e:
        raise SystemExit("Discord 권한·주소 확인이 필요합니다. HTTP "+str(e.code)) from None

def main():
    os.umask(0o077)
    token=getpass.getpass("Discord Bot 토큰 (숨김): ").strip()
    guild=snowflake("질문·알림을 사용할 Discord 서버 ID: ")
    channel=snowflake("질문을 허용할 비공개 텍스트 채널 ID: ")
    webhook=getpass.getpass("같은 서버의 알림 채널 Webhook URL (숨김): ").strip()
    if not re.fullmatch(r"https://discord[.]com/api(?:/v[0-9]+)?/webhooks/[0-9]{16,21}/[A-Za-z0-9._-]+",webhook):
        raise SystemExit("Discord에서 복사한 Webhook URL을 확인해 주세요.")
    if not fetch(api+"/users/@me",token).get("bot"): raise SystemExit("봇 토큰을 확인해 주세요.")
    if fetch(api+"/channels/"+channel,token).get("guild_id")!=guild or fetch(webhook).get("guild_id")!=guild:
        raise SystemExit("봇 초대 또는 서버·채널 설정을 확인해 주세요.")
    values={"token":token,"guild":guild,"channel":channel,"webhook":webhook}
    obj={"apiVersion":"v1","kind":"Secret","metadata":{"name":"discord-service"},
         "data":{k:base64.b64encode(v.encode()).decode() for k,v in values.items()}}
    env=dict(os.environ)
    subprocess.run(["kubectl","-n","dke-logmanager","apply","--server-side","--field-manager=dke-discord","-f","-"],
                   env=env,input=json.dumps(obj).encode(),check=True)
    state.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=state,mode="w",delete=False) as tmp:
        tmp.write(webhook+"\n")
    os.replace(tmp.name,state/"discord-webhook")
    for deploy in ("discord-bot","discord-alerts"):
        cmd=["kubectl","-n","dke-logmanager"]
        if subprocess.check_output(cmd+["get","deployment",deploy,"--ignore-not-found","-o","name"],env=env).strip():
            subprocess.run(cmd+["rollout","restart","deployment/"+deploy],env=env,check=True)
    print("Discord 연결 정보 등록 완료")
if __name__=="__main__":
    main()
