"""Guild-scoped Discord interactions routed to the existing internal query API."""
import asyncio
import json
import os
from pathlib import Path
import re
import time
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from .discord_digest import signal_title

SECRETS=Path("/run/discord")
BACKEND="http://api:8000"
def local(path,body=None):
    req=Request(BACKEND+path,data=json.dumps(body).encode() if body is not None else None,headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=48) as r: return json.load(r)
def render(result):
    sources=[s for s in result.get("sources",[]) if s["id"] in result.get("cited_ids",[])]
    status=result.get("llm",{}).get("status")
    if result.get("intent")=="log_search" and sources and status!="ok":
        text=sources[0]["title"]
    else: text=result["answer"]
    refs=[]
    for s in sources[:3]:
        if s["href"].startswith(("/logs/groups/","/logs/events/","/host/evidence/")):
            refs.append(s["href"])
        elif s["href"].startswith(("/status?","/host/metrics?")):
            refs.append(s["title"])
    return (text[:1350]+("\n근거 · "+ "\n".join(refs) if refs else "")+
            ("\n조회 시각 · "+result["observed_at"] if result.get("observed_at") else ""))[:1950]
def evidence_text(path):
    path=path.strip().strip("`")
    if re.fullmatch(r"[0-9]{8}-[0-9a-f]{12,64}",path):
        path="/logs/events/"+path
    if not re.fullmatch(r"/(?:logs/events/[0-9]{8}-[0-9a-f]{12,64}|(?:logs/groups|host/evidence)/[0-9]{8}-[0-9a-f]{64})",path):
        return "10분 요약의 근거 코드 또는 답변에 표시된 근거 경로를 입력해 주세요."
    try:
        r=local(path)
    except HTTPError as exc:
        if exc.code == 404: return "현재 보관된 기록에서 해당 근거를 찾을 수 없어."
        if exc.code == 422: return "여러 기록이 일치해. 더 긴 근거 코드나 전체 이벤트 경로를 입력해 줘."
        raise
    fields=("node","source","category","action","level","count","first_seen","last_seen","at","@timestamp","user","source_ip","command","package","process","path")
    lines=[f"{k} · {str(r[k])[:160]}" for k in fields if k in r]
    if path.startswith("/logs/events/"):
        title=signal_title(r.get("message",""))
        if title != "기타 로그": lines.insert(0,"**"+title+"**")
        if r.get("event_id"): lines.append("원본 경로 · `/logs/events/"+r["event_id"]+"`")
    return "\n".join(lines)[:1900] or "근거 메타데이터가 없습니다."
def allowed(guild,channel,expected_guild,expected_channel):
    return str(guild)==str(expected_guild) and str(channel)==str(expected_channel)
def wait_secrets(names):
    while True:
        try:
            vals=[(SECRETS/name).read_text().strip() for name in names]
            if all(vals): return vals
        except FileNotFoundError: pass
        time.sleep(5)
def main():
    import discord
    from discord import app_commands
    token,guild,channel=wait_secrets(["token","guild","channel"])
    target=discord.Object(id=int(guild))
    class Bot(discord.Client):
        async def setup_hook(self):
            # Register only this service's commands. Preserve other commands owned by the application.
            for cmd in tree.get_commands(guild=target):
                payload=cmd.to_dict(tree)
                await self.http.upsert_guild_command(self.application_id,target.id,payload=payload)
        async def on_ready(self):
            Path("/tmp/discord-ready").touch()
        async def on_disconnect(self):
            Path("/tmp/discord-ready").unlink(missing_ok=True)
        async def on_resumed(self):
            Path("/tmp/discord-ready").touch()
    bot=Bot(intents=discord.Intents.none(),allowed_mentions=discord.AllowedMentions.none())
    tree=app_commands.CommandTree(bot)
    slots=asyncio.Semaphore(3)
    async def handle(interaction,fn,command):
        if not allowed(interaction.guild_id,interaction.channel_id,guild,channel):
            await interaction.response.send_message("지정된 질문 채널에서 사용해 주세요.",ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True,thinking=True)
        async def run_query():
            async with slots:
                return await asyncio.to_thread(fn)
        query_ok=True
        try:
            reply=await asyncio.wait_for(run_query(),timeout=55)
        except (OSError,ValueError,TimeoutError,asyncio.TimeoutError):
            query_ok=False
            reply="현재 조회를 완료하지 못했습니다. 잠시 뒤 다시 시도해 주세요."
        await interaction.edit_original_response(content=reply,allowed_mentions=discord.AllowedMentions.none())
        receipt={"command":command,"at":int(time.time()),"delivered":True,"query_ok":query_ok}
        Path("/tmp/discord-interaction.json").write_text(json.dumps(receipt))
    @tree.command(name="질문",description="DKE 서버 상태와 수집 로그에 질문합니다",guild=target)
    async def ask(interaction:discord.Interaction, 질문:app_commands.Range[str,1,600]):
        await handle(interaction,lambda:render(local("/ask",{"query":질문})),"질문")
    @tree.command(name="근거",description="알림의 근거 코드나 전체 경로로 로그 한 건을 확인합니다",guild=target)
    async def evidence(interaction:discord.Interaction, 경로:str):
        await handle(interaction,lambda:evidence_text(경로),"근거")
    bot.run(token,log_handler=None)
if __name__=="__main__": main()
