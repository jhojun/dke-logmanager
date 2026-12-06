import json
from datetime import datetime,timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import httpx
from dke_logmanager import openai_api as oa
from dke_logmanager import shipper, status

class QueryTests(TestCase):
    def test_routing(self):
        for q,want in [("SN01과 SN08 상태","nodes"),("지금 메모리 가장 높은 노드","resources"),
                       ("최근 30분 SSH 실패 몇 건","auth"),("SN01 kubeadm join 시계 장애 사례","incident"),
                       ("현재 파드 재시작 수","pods"),("GPU 온도","unsupported")]:
            self.assertEqual(status.intent(q),want)
        self.assertEqual(status.node_scope("SN01과 sn 8 및 MN"),["sn01","sn08","mn"])
    def test_telemetry(self):
        t = datetime(2026,1,1,0,0,tzinfo=timezone.utc)
        epoch=shipper.minute_of("Dec 31 23:59:03 server sshd[1]: Failed password",t)
        self.assertEqual(datetime.fromtimestamp(epoch*60,timezone.utc).year,2025)
        self.assertEqual(shipper.classify("server sshd[123]: Failed password for user"),"ssh_failed")
        self.assertEqual(shipper.classify("server sudo: user : TTY=pts/2 ; COMMAND=/usr/bin/true"),"sudo_count")
        self.assertIsNone(shipper.classify("server sudo: pam_unix(sudo:session): session opened"))
    def test_missing_key_and_rotation(self):
        with TemporaryDirectory() as root, patch.object(oa,"KEY_FILE",Path(root)/"key"):
            self.assertEqual(oa.generate("status",[{"id":"live"}],[])[1]["status"],"key_missing")
            oa.KEY_FILE.write_text("mock-test-token")
            def respond(req):
                self.assertEqual(str(req.url),oa.URL)
                payload=json.loads(req.content)
                self.assertFalse(payload["store"])
                self.assertFalse("tools" in payload)
                return httpx.Response(200,json={"status":"completed","model":"test","output":[{"type":"message","content":[
                      {"type":"output_text","text":json.dumps({"answer":"측정 결과입니다.","sources":["live"]})}]}]})
            answer,meta=oa.generate("status",[{"id":"live"}],[],httpx.MockTransport(respond))
            self.assertEqual(meta["status"],"ok")
            self.assertEqual(answer["sources"],["live"])
    def test_numeric_grounding(self):
        from dke_logmanager.app import numbers
        self.assertTrue(numbers("9대 중 100%").issubset(numbers("09대 중 100.00%")))
        self.assertFalse(numbers("12대").issubset(numbers("9대 중 9대 Ready")))
    def test_upstream_errors(self):
        with patch.object(oa,"key",return_value="mock-test-token"):
            for http,code,want in [(401,"invalid_api_key","authentication_failed"),(429,"insufficient_quota","quota_exhausted"),
                                  (429,"rate_limit_exceeded","rate_limited"),(404,"model_not_found","model_unavailable")]:
                transport=httpx.MockTransport(lambda req:httpx.Response(http,json={"error":{"code":code}}))
                self.assertEqual(oa.generate("status",[{"id":"live"}],[],transport)[1]["status"],want)
            msg=json.dumps({"answer":"근거 없는 답변","sources":["unknown"]})
            transport=httpx.MockTransport(lambda req:httpx.Response(200,json={"status":"completed",
                "output":[{"type":"message","content":[{"type":"output_text","text":msg}]}]}))
            self.assertEqual(oa.generate("status",[{"id":"live"}],[],transport)[1]["status"],"invalid_evidence")
