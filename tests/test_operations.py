from datetime import datetime,timezone
import json
from pathlib import Path
import socket
import sqlite3
import struct
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock,patch
from dke_logmanager import discord_alerts,host_indexer,host_query,socket_watch
from dke_logmanager.discord_digest import Digest, next_boundary
from dke_logmanager.discord_bot import allowed,render,evidence_text
from ops.ssh_watch import transitions,PORTS

class OperationalFeatures(TestCase):
    def test_single_ssh_alert_recovery_and_shared_path(self):
        db=sqlite3.connect(":memory:")
        db.executescript("CREATE TABLE nodes(port INTEGER PRIMARY KEY,state TEXT,at TEXT); CREATE TABLE outbox(id INTEGER PRIMARY KEY,message TEXT)")
        states={p:"up" for p in PORTS}
        port = next(p for p, node in PORTS.items() if node == "SN07")
        transitions(db,states,"t0")
        states[port]="시간 초과"; transitions(db,states,"t1"); transitions(db,states,"t2")
        self.assertEqual(db.execute("select count(*) from outbox").fetchone()[0],1)
        states[port]="up"; transitions(db,states,"t3")
        self.assertIn("복구",db.execute("select message from outbox order by id desc limit 1").fetchone()[0])
        transitions(db,{p:"연결 거부" for p in PORTS},"t4")
        self.assertEqual(db.execute("select count(*) from outbox").fetchone()[0],3)
        self.assertIn("9개",db.execute("select message from outbox order by id desc limit 1").fetchone()[0])

    def test_event_clock_retention_and_stable_id(self):
        clock=datetime(2026,12,6,tzinfo=timezone.utc).timestamp()
        row={"node":"sn07","sec":clock,"nano":0,"dataset":"file","category":"file","action":["updated","attributes_modified"]}
        self.assertIsNone(host_indexer.normalize({**row,"observed_at":"2023-11-15T00:00:00Z"},clock))
        event=host_indexer.normalize(row,clock)
        self.assertEqual(event["event_id"],host_indexer.normalize(row,clock)["event_id"])
        self.assertEqual(event["action"],"updated_attributes_modified")

    def test_audit_provenance_and_natural_filters(self):
        self.assertEqual(host_query.route("지금 SN07 SSH 연결 상태"),"ssh")
        self.assertEqual(host_query.route("최근 30분 CPU 추이"),"metrics")
        self.assertEqual(host_query.route("어제 SN07에 누가 접속해서 어떤 sudo 명령을 실행했어?"),"sudo")
        self.assertIsNone(host_query.route("최근 30분 SSH 실패 몇 건"))
        doc={"node":"sn01","action":"sudo_command","user":"user","@timestamp":"2026-12-06T10:00:00.000+00:00"}
        self.assertEqual(host_indexer.linked(None,doc),doc)
        with patch.object(host_query,"query_es",return_value={"hits":{"total":{"value":0},"hits":[]}}) as search:
            host_query.search("최근 2시간 파일 변경","file")
            self.assertIn("initial_scan",str(search.call_args))
            self.assertIn("must_not",str(search.call_args))

    def test_kernel_socket_metadata(self):
        row=bytearray(72); row[0]=socket.AF_INET
        struct.pack_into("!HH",row,4,50123,22);row[8:12]=bytes([192,0,2,1]);row[24:28]=bytes([192,0,2,2])
        struct.pack_into("=II",row,64,1000,910)
        raw=struct.pack("=IHHII",88,20,0,0,0)+row
        docs=list(socket_watch.unpack(raw,1))
        self.assertEqual((docs[0]["transport"],docs[0]["dest_port"],docs[0]["uid"]),("tcp","22","1000"))
        self.assertEqual(list(socket_watch.unpack(raw[:-3],1)),[])

    def test_discord_scope_mentions_and_safe_fallback(self):
        self.assertTrue(allowed("1","2",1,2))
        self.assertFalse(allowed("1","3",1,2))
        digest=Digest()
        digest.add("dke.logs.alerts",{"verification":True,"level":"ERROR"})
        digest.add("dke.host.audit",{"dataset":"file"})
        self.assertEqual(digest.event_count(),0)
        message=render({"intent":"log_search","answer":"SENSITIVE_FALLBACK","llm":{"status":"network_unavailable"},
            "sources":[{"id":"a","title":"MN WARN · 2건","href":"/logs/groups/a"}],"cited_ids":["a"]})
        self.assertNotIn("SENSITIVE_FALLBACK",message)
        self.assertIn("/logs/groups/a",message)
        live=render({"answer":"9대 Ready","sources":[{"id":"live","title":"Kubernetes Ready condition","href":"/status?query=private"}],"cited_ids":["live"]})
        self.assertIn("Kubernetes Ready condition",live)
        self.assertNotIn("private",live)

    def test_one_ten_minute_card_and_distinct_log_counts(self):
        start=int(datetime(2026,12,6,14,50,tzinfo=timezone.utc).timestamp())
        self.assertEqual(next_boundary(start+599), start+600)
        self.assertEqual(next_boundary(start+600), start+1200)
        d=Digest()
        row={"level":"ERROR","source":"kubelet","node":"sn01","at":100,
             "message":"websocket: close 1006 (abnormal closure) @everyone private-body"}
        for i,node in ((1,"sn01"),(1,"sn01"),(2,"sn02")):
            d.add("dke.logs.alerts",{**row,"node":node,"at":100+i,"event_id":f"20261206-{i:012x}"+"f"*52})
        d.add("dke.host.audit",{"dataset":"journal.auth","action":"ssh_login","node":"mn","user":"private-name"})
        payload=d.payload(start,start+600)
        self.assertEqual(len(payload["embeds"]),1)
        self.assertEqual(d.event_count(),3)
        embed=payload["embeds"][0]
        self.assertIn("12/06 23:50–12/07 00:00 KST",embed["description"])
        self.assertEqual([x["value"] for x in embed["fields"][:3]],["**2건**","**0건**","**1건**"])
        self.assertIn("SN01 1건 · SN02 1건",str(embed))
        self.assertIn("20261206-000000000002",str(embed))
        for secret in ("@everyone","private-body","private-name","f"*52):
            self.assertNotIn(secret,str(payload))
        quiet=Digest().payload(start+600,start+1200)["embeds"][0]
        self.assertIn("알림 대상 기록이 없어",quiet["description"])
        self.assertEqual(quiet["fields"][0]["value"],"**0건**")

    def test_busy_digest_stays_one_card_with_a_visible_remainder(self):
        d=Digest()
        types=["i/o timeout","permission denied","imagepullbackoff","websocket: close 1006"]
        for i in range(10001):
            d.add("dke.logs.alerts",{"level":"WARN","source":"pods","node":f"sn{i%8+1:02d}",
                 "message":types[i%4],"event_id":f"20261206-{i:064x}"})
        payload=d.payload(0,600)
        self.assertEqual(d.event_count(),10001)
        self.assertEqual(len(payload["embeds"]),1)
        fields=payload["embeds"][0]["fields"]
        self.assertIn("그 외 1개 유형",fields[-1]["value"])
        self.assertTrue(all(len(field["value"])<=1024 for field in fields))

    def test_discord_short_code_resolves_inside_project_only(self):
        code="20300102-0123456789ab"
        with patch("dke_logmanager.discord_bot.local",return_value={"node":"sn02","event_id":code+"0"*52,
                "message":"websocket: close 1006 internal-text"}) as local:
            text=evidence_text(code)
            self.assertIn("WebSocket",text)
            self.assertNotIn("internal-text",text)
            local.assert_called_once_with("/logs/events/"+code)
            evidence_text("https://example.org/"+code)
            self.assertEqual(local.call_count,1)

    def test_scheduled_delivery_commits_after_receipt_and_sends_quiet_window(self):
        clock=[900]
        msg=Mock()
        msg.error.return_value=None
        msg.topic.return_value="dke.logs.alerts"
        msg.partition.return_value=0
        msg.offset.return_value=99
        msg.value.return_value=json.dumps({"node":"sn02","level":"ERROR","source":"kubelet",
                                          "event_id":"19700101-"+"a"*64}).encode()
        consumer=Mock()
        consumer.subscribe.side_effect=lambda topics,on_assign,**kw: on_assign(consumer,[0])
        polls=iter(((1199,[msg]),(1200,[]),(1800,[])))
        def consume(*args,**kwargs):
            now,batch=next(polls)
            clock[0]=now
            return batch
        consumer.consume.side_effect=consume
        history=[]
        def send(payload):
            history.append(("sent",clock[0],payload["embeds"][0]["fields"][0]["value"]))
            return {"id":"id","embeds":payload["embeds"]}
        def commit(offsets,asynchronous):
            history.append(("commit",offsets[0].offset))
            return offsets
        consumer.commit.side_effect=commit
        with TemporaryDirectory() as tmp, patch("confluent_kafka.Consumer",return_value=consumer), \
             patch.object(discord_alerts,"wait_secrets"), patch.object(discord_alerts,"signal"), \
             patch.object(discord_alerts,"READY",Path(tmp)/"ready"), \
             patch.object(discord_alerts,"RECEIPT",Path(tmp)/"receipt.json"), \
             patch.object(discord_alerts.time,"time",side_effect=lambda:clock[0]), \
             patch.object(discord_alerts,"send_digest",side_effect=send):
            with self.assertRaises(StopIteration): discord_alerts.main()
        self.assertEqual(history,[("sent",1200,"**1건**"),("commit",100),("sent",1800,"**0건**")])
        consumer.close.assert_called_once()
