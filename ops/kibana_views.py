"""Saved objects with explicit data-view references; every panel runs an Elasticsearch aggregation."""
import json
views={"dke-log-events":("dke-logs-events-v1-*","at"),"dke-host-events":("dke-host-audit-v1-*","@timestamp"),
       "dke-history":("dke-host-metrics-v1-*","@timestamp"),"dke-auth-counts":("dke-auth-minutes-v1","minute")}
def agg(i,name,schema,**params):
    return {"id":str(i),"enabled":True,"type":name,"schema":schema,"params":params}
def chart(id_,title,view,kind,aggs):
    params={"addTooltip":True,"addLegend":True,"legendPosition":"right","type":kind}
    if kind=="table": params["perPage"]=12
    state={"title":title,"type":kind,"params":params,"aggs":aggs}
    ref="kibanaSavedObjectMeta.searchSourceJSON.index"
    return {"type":"visualization","id":id_,"attributes":{"title":title,"description":"","visState":json.dumps(state),"uiStateJSON":"{}",
          "kibanaSavedObjectMeta":{"searchSourceJSON":json.dumps({"query":{"language":"kuery","query":""},"filter":[],"indexRefName":ref})}},
          "references":[{"name":ref,"type":"index-pattern","id":view}]}
def objects():
    charts=[]
    def timed(id_,title,view,field,metric,split):
        charts.append(chart(id_,title,view,"line",[metric,agg(2,"date_histogram","segment",field=field,interval="auto",min_doc_count=1,drop_partials=False),
                     agg(3,"terms","group",field=split,size=12,order="desc",orderBy="1")]))
    timed("dke-volume","등급별 로그 발생량","dke-log-events","at",agg(1,"count","metric"),"level")
    for field,title in [("cpu_percent","노드별 CPU 사용률 (%)"),("memory_percent","노드별 메모리 사용률 (%)")]:
        timed("dke-"+field,title,"dke-history","@timestamp",agg(1,"avg","metric",field=field),"node")
    for field,title in [("ssh_failed","노드별 SSH 인증 실패"),("ssh_login","노드별 SSH 로그인"),("sudo_count","노드별 sudo 실행")]:
        timed("dke-"+field,title,"dke-auth-counts","minute",agg(1,"sum","metric",field=field),"host")
    charts.append(chart("dke-audit-kinds","호스트 감사 이벤트 종류","dke-host-events","table",[
        agg(1,"count","metric"),agg(2,"terms","bucket",field="category",size=12,order="desc",orderBy="1"),
        agg(3,"terms","bucket",field="action",size=12,order="desc",orderBy="1")]))
    dashboard={"type":"dashboard","id":"dke-operations","attributes":{"title":"DKE 서버 운영","description":"MN · SN01–SN08 로그, 감사와 자원 이력",
        "timeRestore":False,"optionsJSON":json.dumps({"useMargins":True,"hidePanelTitles":False}),
        "kibanaSavedObjectMeta":{"searchSourceJSON":json.dumps({"query":{"language":"kuery","query":""},"filter":[]})}},"references":[]}
    panels=[]
    for i,c in enumerate(charts):
        key=str(i+1)
        panels.append({"panelIndex":key,"panelRefName":"panel_"+key,"type":"visualization","version":"9.5.7",
                       "gridData":{"x":(i%2)*24,"y":(i//2)*12,"w":24,"h":12,"i":key},"embeddableConfig":{}})
        dashboard["references"].append({"name":"panel_"+key,"type":"visualization","id":c["id"]})
    dashboard["attributes"]["panelsJSON"]=json.dumps(panels)
    return [*charts,dashboard]
