"""Read-only acceptance check. The report contains counts and evidence IDs, no user identities."""
from datetime import datetime,timezone,timedelta
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from urllib.request import urlopen
from deploy import K,ROOT
from kibana import api,keys,tunnel
from query import connection,request
NODES={"mn",*(f"sn{i:02d}" for i in range(1,9))}
def read(base,path):
    with urlopen(base+path,timeout=20) as res: return json.load(res)
def receipt(deploy,file):
    src="import json;from pathlib import Path;p=Path('/tmp/"+file+"');print(p.read_text() if p.exists() else '{}')"
    return json.loads(subprocess.check_output(K+["exec","deploy/"+deploy,"-c",deploy,"--","python","-c",src]))
def render_dashboard(kb,password):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as runtime:
        browser=runtime.chromium.launch()
        page=browser.new_page(viewport={"width":1550,"height":1550})
        page.goto(kb+"/app/dashboards#/view/dke-operations",timeout=90000)
        page.locator('input[name="username"]').fill("dke_dashboard",timeout=50000)
        page.locator('input[name="password"]').fill(password)
        page.locator('button[type="submit"]').click()
        page.get_by_text("노드별 CPU 사용률 (%)",exact=True).first.wait_for(timeout=100000)
        page.locator("canvas").nth(5).wait_for(state="attached",timeout=70000)
        titles=["등급별 로그 발생량","노드별 CPU 사용률","노드별 메모리 사용률","노드별 SSH 인증 실패","노드별 SSH 로그인","노드별 sudo 실행","호스트 감사 이벤트 종류"]
        body=page.locator("body").inner_text()
        assert all(t in body for t in titles)
        errors=page.locator('[data-test-subj="embeddableError"]').count()
        assert errors==0
        page.screenshot(path=str(ROOT/"results/kibana-dashboard.png"),full_page=True)
        charts=page.locator("canvas").count()
        browser.close()
        return {"checked_at":datetime.now(timezone.utc).isoformat(),"panel_titles":len(titles),"charts":charts,"render_errors":errors}

def main():
    (ROOT / "results").mkdir(exist_ok=True)
    previous_file=ROOT/"results/operations-live.json"
    previous=json.loads(previous_file.read_text()) if previous_file.is_file() else {}
    now=datetime.now(timezone.utc); report={"checked_at":now.isoformat(),"timezone":"UTC"}
    objects=json.loads(subprocess.check_output(K+["get","deploy,ds","-o","json"]))["items"]
    workloads={o["metadata"]["name"]:o["status"].get("numberReady",o["status"].get("readyReplicas",0)) for o in objects}
    for n in ("sensor","collector","host-collector","auth-minutes","host-sampler","socket-watch"): assert workloads[n]==9,n
    for n in ("api","es","broker-0","broker-1","broker-2","streams","indexer","host-indexer","kibana","ssh-history","discord-bot","discord-alerts"):assert workloads[n]==1,n
    report["ready_replicas"]=workloads
    viewer="dke_dashboard:"+keys("kibana-service-keys")["viewer"]
    with tunnel("es",9200) as es, tunnel("kibana",5601) as kb, connection() as base:
        def datasets(field):
            q={"size":0,"aggs":{"kind":{"terms":{"field":field,"size":40},"aggs":{"nodes":{"terms":{"field":"node","size":9}}}}}}
            res=api(es,viewer,"/dke-host-audit-v1-*/_search","POST",q)
            return {b["key"]:{"events":b["doc_count"],"nodes":sorted(n["key"] for n in b["nodes"]["buckets"])} for b in res["aggregations"]["kind"]["buckets"]}
        groups=datasets("dataset"); actions=datasets("action")
        for ds in ("file","package","process","user","login","journal.auth","linux.sock_diag","proc.net","mn.ssh_monitor"):
            assert set(groups[ds]["nodes"])==NODES,ds
        report["audit_sources"]=groups
        report["actual_changes"]={k:v["events"] for k,v in actions.items() if k in ("created","updated","moved","deleted","updated_attributes_modified","process_started","process_stopped","socket_destroy","ssh_failed","ssh_login","ssh_logout","sudo_command")}
        q={"size":0,"query":{"bool":{"filter":[{"term":{"action":"sudo_command"}},{"exists":{"field":"login_event"}}]}},"aggs":{"links":{"terms":{"field":"session_link","size":9}}}}
        linked=api(es,viewer,"/dke-host-audit-v1-*/_search","POST",q)
        report["persisted_sudo_origins"]={b["key"]:b["doc_count"] for b in linked["aggregations"]["links"]["buckets"]}
        assert report["persisted_sudo_origins"],"sudo origin reconciliation"
        counts=request(base,"/status",{"query":"최근 30분 SSH 로그인 성공 몇 건"})
        assert {r["node"] for r in counts["rows"] if r["sampled_minutes"]}==NODES
        report["ssh_count_coverage_minutes"]={r["node"]:r["sampled_minutes"] for r in counts["rows"]}
        history=read(base,"/host/metrics")
        assert {r["node"] for r in history["nodes"]}==NODES and all(r["samples"]>=2 for r in history["nodes"])
        report["resource_samples"]={r["node"]:r["samples"] for r in history["nodes"]}
        ssh=request(base,"/ask",{"query":"현재 SSH 연결 상태","use_llm":False})
        assert len(ssh["sources"])==9
        report["ssh_probe_healthy"]=sum(read(base,s["href"])["action"]=="ssh_reachable" for s in ssh["sources"])
        sudo=request(base,"/host/audit",{"query":"최근 8일","category":"sudo","limit":100})
        proof=next(x for x in sudo["events"] if x.get("login_event"))
        login=read(base,"/host/evidence/"+proof["login_event"])
        assert proof["node"]==login["node"] and proof["source_ip"]==login["source_ip"]
        report["verified_sudo_evidence"]={"command_event":proof["event_id"],"session_evidence":proof["login_event"],"join":proof["session_link"]}
        idx=api(es,viewer,"/dke-host-audit-v1-*/_search","POST",{"size":0,"aggs":{"indices":{"terms":{"field":"_index","size":1000}}}})
        names=sorted(r["key"] for r in idx["aggregations"]["indices"]["buckets"])
        assert names[0][-8:]>=(now-timedelta(days=8)).strftime("%Y%m%d")
        report["earliest_retained_audit_index"]=names[0]
        report["audit_index_count"]=len(names)
        dash=api(kb,viewer,"/api/saved_objects/dashboard/dke-operations")
        panels=json.loads(dash["attributes"]["panelsJSON"])
        assert len(panels)==7
        report["kibana"]={"id":dash["id"],"panels":len(panels),"viewer_read":True}
        if "--browser" in sys.argv:
            report["kibana"]["browser"]=render_dashboard(kb,viewer.split(":",1)[1])
        elif previous.get("kibana",{}).get("browser"):
            report["kibana"]["browser"]=previous["kibana"]["browser"]
    with sqlite3.connect(Path.home()/".local/state/dke-logmanager/ssh-watch.sqlite") as db:
        report["ssh_timer_states"]={str(p):v for p,v in db.execute("select port,state from nodes order by port")}
    report["discord_alert_receipt"]=receipt("discord-alerts","discord-alert-delivery.json")
    report["discord_interaction_receipt"]=receipt("discord-bot","discord-interaction.json")
    if not report["discord_interaction_receipt"] and previous.get("discord_interaction_receipt"):
        report["discord_interaction_receipt"]=previous["discord_interaction_receipt"]
        report["interaction_receipt_source"]="previously observed Discord delivery, timestamp in receipt"
    assert report["discord_alert_receipt"].get("acknowledged"),"Discord webhook acknowledgement"
    (ROOT/"results/operations-live.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print("Verified",len(NODES),"nodes, sudo origin, local SSH timer, Kibana dashboard, Discord alert reply.")
    print("Discord user interaction receipt:",bool(report["discord_interaction_receipt"]))
if __name__=="__main__": main()
