from datetime import datetime,timezone
from unittest import TestCase
from unittest.mock import patch
from dke_logmanager import log_rag as logs
from dke_logmanager.log_store import GROUPS,EVENTS,index_for
from dke_logmanager.status import intent

class CollectedLogs(TestCase):
    def test_short_event_prefix_requires_a_unique_match_on_its_day(self):
        code="20261206-0123456789ab"
        sample={"event_id":code+"a"*52,"at":1000}
        with patch.object(logs,"reader") as reader:
            reply=reader.return_value.post.return_value
            reply.status_code=200
            reply.json.return_value={"hits":{"hits":[{"_source":sample.copy()}]}}
            self.assertEqual(logs.evidence(EVENTS,code)["event_id"],sample["event_id"])
            self.assertEqual(reader.return_value.post.call_args.args[0],"/"+EVENTS+"20261206/_search")
            reply.json.return_value={"hits":{"hits":[{},{}]}}
            with self.assertRaises(ValueError): logs.evidence(EVENTS,code)
            reply.json.return_value={"hits":{"hits":[]}}
            self.assertIsNone(logs.evidence(EVENTS,code))
            self.assertIsNone(logs.evidence(GROUPS,code))

    def test_calendar_yesterday_and_routing(self):
        q="어제 SN07에서 어떤 오류가 반복됐어?"
        scope=logs.scope_for(q,clock=datetime(2026,12,6,2,tzinfo=timezone.utc))
        self.assertTrue(logs.wants_logs(q,intent(q)))
        self.assertEqual(scope.describe()["from"],"2026-12-04T15:00:00.000+00:00")
        self.assertEqual(scope.describe()["to_exclusive"],"2026-12-05T15:00:00.000+00:00")
        self.assertEqual((scope.nodes,scope.levels,scope.proof),(["sn07"],[],False))
        self.assertTrue(scope.failure_text)
        self.assertFalse(logs.scope_for("SN07 ERROR 로그").failure_text)
        self.assertEqual(logs.scope_for("SN07 ERROR 로그").levels,["ERROR"])
        self.assertEqual(logs.terms_for(q,scope),[])
        self.assertFalse(logs.wants_logs("지금 Ready가 아닌 노드는?", "nodes"))
    def test_scope_fields_and_id(self):
        q="최근 30분 kube-system 네임스페이스에서 WARN 로그"
        scope=logs.scope_for(q,{"nodes":["SN07"]})
        self.assertEqual((scope.namespace,scope.nodes,scope.levels),("kube-system",["sn07"],["WARN"]))
        self.assertIn({"term":{"verification":False}},scope.filters(events=True))
        with self.assertRaises(ValueError):
            logs.scope_for("SN99 로그")
        with self.assertRaises(ValueError):
            index_for(GROUPS,"clock")
    def test_proof_marker_constrains_semantic_neighbors(self):
        q="SN07 dkecheckabcd 검증 ERROR 로그"
        scope=logs.scope_for(q)
        expected={"match_phrase":{"pattern":"dkecheckabcd"}}
        self.assertTrue(scope.proof)
        self.assertTrue(all(expected in scope.filters(events=flag) for flag in (True,False)))
        self.assertEqual(logs.terms_for(q,scope),["dkecheckabcd"])
        self.assertNotIn(expected,logs.scope_for("SN07 ERROR 로그").filters())
    def test_closed_record_scope(self):
        data={"source":"pods","level":"ERROR","node":"sn07","count":2,
              "pattern":"failed user-private-text","first_seen":"2026-12-06T09:00Z","last_seen":"2026-12-06T09:01Z",
              "matched_text":True,"id":"group","evidence":"/logs/groups/group","event_evidence":["/logs/events/event"]}
        with patch.object(logs,"retrieve",return_value={"hits":[data],"terms":["failed"],"scope":{}}), \
             patch.object(logs.openai_api,"generate",return_value=({"answer":"오류 2건","sources":["group"]},{"status":"ok"})) as model:
            out=logs.answer("private question",True)
            self.assertEqual(out["corpus"],"collected_logs")
            self.assertEqual(out["sources"][0]["events"],["/logs/events/event"])
            payload=str(model.call_args)
            self.assertNotIn("user-private-text",payload)
            self.assertNotIn("private question",payload)
            self.assertIn("failed",payload)
    def test_separate_no_coverage_and_no_hit(self):
        for count in (0,11):
            with patch.object(logs,"retrieve",return_value={"hits":[],"terms":[],"scope":{}}), \
                 patch.object(logs,"es_query",return_value={"hits":{"total":{"value":count}}}) as es, \
                 patch.object(logs.openai_api,"generate") as model:
                out=logs.answer("어제 SN07 오류",True)
                self.assertEqual(out["scope_event_count"],count)
                self.assertEqual(es.call_args.args[0],EVENTS)
                self.assertFalse(model.called)
