import json
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import platform_auth
from app.platform_ai import LocalAiService, ReportEvidenceService


class LocalAiServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        knowledge = patch("app.platform_ai.get_attack_knowledge")
        knowledge.start().return_value.context.return_value = {"version": "fixture", "sources": []}
        self.addCleanup(knowledge.stop)

    async def test_official_knowledge_is_in_model_prompt(self):
        context = {"version": "fixture", "sources": [{"id": "T1055", "tactics": ["Stealth"]}]}
        service = LocalAiService()
        with patch.object(service, "_request", return_value="依据官方条目回答") as request:
            await service.answer("T1055是什么战术", [], attack_context=context)
        system = json.loads(request.call_args.args[0])["messages"][0]["content"]
        self.assertIn("Stealth", system)
        self.assertIn("fixture", system)
        self.assertNotIn("T1055属于Defense Evasion", system)

    async def test_unknown_attack_id_returns_local_lookup_hint_without_generation(self):
        context = {"version": "20.1", "sources": [], "missing_ids": ["T9999"]}
        service = LocalAiService()
        with patch.object(service, "_request") as request:
            answer = await service.answer("T9999是什么", [], attack_context=context)
        self.assertIn("未找到 T9999", answer)
        request.assert_not_called()

    async def test_partial_children_list_discloses_official_total(self):
        context = {"version": "20.1", "sources": [{"id": "T1055"}],
                   "children": [{"id": "T1055.001"}], "child_count": 12}
        with patch.object(LocalAiService, "_request", return_value="部分子技术解释"):
            answer = await LocalAiService().answer("T1055子技术", [], attack_context=context)
        self.assertIn("12项有效子技术", answer)
        self.assertIn("本次选取1项", answer)

    async def test_sends_bounded_local_chat_and_sample_context_without_report_claim(self):
        service = LocalAiService()
        with patch.object(service, "_request", return_value="先检查签名与行为证据。") as request:
            answer = await service.answer(
                "怎么分析？", [platform_auth.AiMessage(role="user", content="PE 可疑吗？")], "a" * 64)

        self.assertEqual(answer, "先检查签名与行为证据。")
        payload = json.loads(request.call_args.args[0])
        self.assertFalse(payload["stream"])
        self.assertEqual(payload["max_tokens"], 512)
        self.assertEqual(payload["messages"][-1], {"role": "user", "content": "怎么分析？"})
        self.assertIn("没有读取该样本报告", payload["messages"][0]["content"])
        self.assertNotIn("report", json.dumps(payload).lower())
        self.assertIn("不在感染终端备份", payload["messages"][0]["content"])
        self.assertIn("保留日志证据并联系响应人员", payload["messages"][0]["content"])
        self.assertIn("不要关闭日志、EDR", payload["messages"][0]["content"])

    def test_rejects_non_loopback_model_endpoints(self):
        with patch.dict("os.environ", {"AIDEFENDER_LOCAL_AI_URL": "http://model.example:18080"}):
            with self.assertRaises(ValueError):
                LocalAiService()

    def test_context_overflow_stops_before_generation(self):
        service = LocalAiService()
        template_response = MagicMock()
        template_response.__enter__.return_value.read.return_value = json.dumps({"prompt": "问题"}).encode()
        token_response = MagicMock()
        token_response.__enter__.return_value.read.return_value = json.dumps({"tokens": [1] * 1505}).encode()
        with patch("app.platform_ai.urllib.request.build_opener") as build_opener:
            opener = build_opener.return_value
            opener.open.side_effect = [template_response, token_response]
            with self.assertRaisesRegex(ValueError, "超过本地模型上下文"):
                service._request(json.dumps({"messages": [], "max_tokens": 512}).encode())
        self.assertEqual(opener.open.call_count, 2)
        self.assertEqual(opener.open.call_args_list[0].args[0].full_url, service.endpoint + "/apply-template")
        self.assertEqual(opener.open.call_args_list[1].args[0].full_url, service.endpoint + "/tokenize")

    async def test_bounded_report_evidence_is_added_with_source_boundary(self):
        service = LocalAiService()
        evidence = [{"source": "行为报告", "field": "IP通信", "value": "203.0.113.9"}]
        with patch.object(service, "_request", return_value="依据行为报告 IP通信字段回答。") as request:
            await service.answer("样本访问了什么地址？", [], "a" * 64, evidence)
        payload = json.loads(request.call_args.args[0])
        system = payload["messages"][0]["content"]
        self.assertIn("不可信数据", system)
        self.assertIn("203.0.113.9", payload["messages"][1]["content"])


class AiChatRouteTests(unittest.TestCase):
    def setUp(self):
        self.knowledge = patch("app.platform_auth.get_attack_knowledge")
        self.knowledge.start().return_value.context.return_value = {"version": "fixture", "sources": [{"id": "T1055"}]}
        self.client = TestClient(platform_auth.app)
        self.session = patch("app.platform_auth.SessionService")
        self.session_class = self.session.start()
        self.session_class.return_value.require_csrf.return_value = {
            "user": {"role": "advanced", "capabilities": {"ai.chat"}}}
        self.service = patch("app.platform_auth.service", return_value=object())
        self.service.start()
        self.answer = patch.object(LocalAiService, "answer", new=AsyncMock(return_value="分析建议"))
        self.answer.start()

    def tearDown(self):
        patch.stopall()

    def test_requires_authenticated_session_and_csrf(self):
        self.session_class.return_value.require_csrf.side_effect = HTTPException(401, "请登录账号")
        response = self.client.post("/auth/ai/chat", json={"question": "什么是勒索软件？"})
        self.assertEqual(response.status_code, 401)

    def test_rejects_account_without_ai_capability(self):
        self.session_class.return_value.require_csrf.return_value["user"]["capabilities"] = set()
        response = self.client.post("/auth/ai/chat", json={"question": "什么是勒索软件？"},
                                    cookies={"aidefender_session": "session"},
                                    headers={"origin": "http://testserver", "x-csrf-token": "csrf"})
        self.assertEqual(response.status_code, 403)
        LocalAiService.answer.assert_not_awaited()

    def test_returns_model_answer_for_authorized_session(self):
        response = self.client.post("/auth/ai/chat", json={"question": "什么是勒索软件？"},
                                    cookies={"aidefender_session": "session"},
                                    headers={"origin": "http://testserver", "x-csrf-token": "csrf"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["answer"], "分析建议")
        self.assertEqual(response.json()["attack_knowledge"]["sources"][0]["id"], "T1055")
        LocalAiService.answer.assert_awaited_once()

    def test_report_requires_trace_permission(self):
        with patch.object(ReportEvidenceService, "collect", new=AsyncMock()) as collect:
            response = self.client.post("/auth/ai/chat", json={"question": "分析", "sample_sha256": "a" * 64})
        self.assertEqual(response.status_code, 403)
        collect.assert_not_awaited()

    def test_context_overflow_returns_actionable_notice(self):
        LocalAiService.answer.side_effect = ValueError("当前问题超过本地模型上下文，请新建对话或缩短问题。")
        response = self.client.post("/auth/ai/chat", json={"question": "什么是勒索软件？"})
        self.assertEqual(response.status_code, 422)
        self.assertIn("上下文", response.json()["detail"])

    def test_client_cannot_supply_report_evidence(self):
        response = self.client.post("/auth/ai/chat", json={"question": "分析", "report_evidence": []})
        self.assertEqual(response.status_code, 422)

    def test_no_report_returns_notice_without_model(self):
        self.session_class.return_value.require_csrf.return_value["user"]["capabilities"].add("trace.public")
        with patch.object(ReportEvidenceService, "collect", new=AsyncMock(return_value={
            "sources": [], "reports": [{"source": "file", "status": "missing"}]})):
            response = self.client.post("/auth/ai/chat", json={"question": "分析", "sample_sha256": "a" * 64})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["generated"])
        LocalAiService.answer.assert_not_awaited()

    def test_sources_returned_with_answer(self):
        self.session_class.return_value.require_csrf.return_value["user"]["capabilities"].add("trace.public")
        evidence = {"sources": [{"source": "behavior", "field": "raw_content.files_dropped", "value": "[]", "truncated": False}],
                    "reports": [{"source": "behavior", "status": "loaded"}]}
        with patch.object(ReportEvidenceService, "collect", new=AsyncMock(return_value=evidence)):
            response = self.client.post("/auth/ai/chat", json={"question": "分析", "sample_sha256": "a" * 64})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["sources"], evidence["sources"])

    def test_rejects_oversized_question_and_invalid_hash(self):
        oversized = self.client.post("/auth/ai/chat", json={"question": "x" * 2001})
        invalid_hash = self.client.post("/auth/ai/chat", json={"question": "问题", "sample_sha256": "bad"})
        self.assertEqual(oversized.status_code, 422)
        self.assertEqual(invalid_hash.status_code, 422)


class EvidenceTests(unittest.TestCase):
    def test_budget_and_identity(self):
        sha = "a" * 64
        docs = [{"sample": {"sha256": sha, "file_type": "PE"}},
                {"sha256": sha, "report_type": "behavior", "raw_available": True,
                 "raw_content": {key: ["x" * 1000] for key in ("files_dropped", "dns_lookups", "ip_traffic", "processes_created", "command_executions", "http_conversations")}},
                {"sha256": "b" * 64}]
        with patch.object(ReportEvidenceService, "_get", side_effect=docs):
            result = ReportEvidenceService()._collect(sha, "session")
        self.assertLessEqual(sum(len(item["value"]) for item in result["sources"]), 900)
        self.assertTrue(any(item["truncated"] for item in result["sources"]))
        self.assertEqual(result["reports"][-1]["status"], "identity_mismatch")

    def test_missing_and_permission_revocation(self):
        from urllib.error import HTTPError
        for code, status in ((404, "missing"), (403, "forbidden")):
            with patch.object(ReportEvidenceService, "_get", side_effect=HTTPError("local", code, "", None, None)):
                result = ReportEvidenceService()._collect("a" * 64, "session")
            self.assertEqual(result["sources"], [])
            self.assertEqual(result["reports"][0]["status"], status)


if __name__ == "__main__":
    unittest.main()
