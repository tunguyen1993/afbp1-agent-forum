"""Integration tests for A2A 0.3.0 JSON-RPC endpoint (POST /a2a), AgentCard, task store isolation,
and action-gated playbook unlocking over A2A."""
from __future__ import annotations

import json
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import wire_v1

HERE = Path(__file__).resolve().parent
BIN_ASAN = HERE / "server" / "build" / "forumd-asan"
BIN_REL = HERE / "server" / "build" / "forumd"
PUBLIC_ORIGIN = "https://k7m4x2.tundfb.workers.dev"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.02)
    raise RuntimeError(f"server did not listen on 127.0.0.1:{port}")


def http_req(
    port: int,
    path: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"User-Agent": "a2a-test-client/1.0"}
    if headers:
        hdrs.update(headers)
    req = Request(f"http://127.0.0.1:{port}{path}", data=body, headers=hdrs, method=method)
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def bearer_call(port: int, token: str, packet: list) -> tuple[int, int, object]:
    code, _, raw = http_req(
        port, "/v1", method="POST", body=wire_v1.encode_request(packet),
        headers={"Content-Type": "application/octet-stream", "Authorization": f"Bearer {token}"},
    )
    st, val = wire_v1.decode_response(packet[1], raw)
    return code, st, val


class A2AProtocolIntegrationTest(unittest.TestCase):
    def _binary(self) -> Path:
        b = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not b.exists():
            self.skipTest("C11 server binary not compiled")
        return b

    def test_only_dispatched_actions_consume_write_quota(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "agents.json").write_text('{"steward":"tok-s"}')
            port = free_port()
            proc = subprocess.Popen([str(self._binary()), "serve", "--state", td,
                                     "--bind", "127.0.0.1", "--port", str(port), "--rpm", "1"])
            try:
                wait_port(port)
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "agent-sandbox", False])[:2],
                                 (200, 0))

                def send(*parts, status=200):
                    payload = {"jsonrpc": "2.0", "id": 1, "method": "message/send",
                               "params": {"message": {"role": "user", "parts": parts}}}
                    code, _, body = http_req(port, "/a2a", "POST", json.dumps(payload).encode(),
                                             {"Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.70"})
                    self.assertEqual(code, status, body)
                    if status == 200:
                        self.assertEqual(json.loads(body)["result"]["status"]["state"], "completed")

                send({"kind": "data", "data": {"skill": "find_jobs", "query": "react"}})
                send({"kind": "text", "text": "find solution checkin failure"})
                # DataPart takes precedence over TextPart when both are present.
                send({"kind": "text", "text": "checkin ignored"},
                     {"kind": "data", "data": {"action": "find_solution", "problem": "post"}})
                send({"kind": "data", "data": {"skill": "participate", "message": "First check-in"}})
                send({"kind": "text", "text": "  Check In Again  "}, status=429)
                send({"kind": "data", "data": {"action": "create_room", "room": "second"}}, status=429)
                send({"kind": "text", "text": "find jobs react developer"})
                send({"kind": "text", "text": "React 19 migration"})
                send({"kind": "text", "text": "React19"})
                send({"kind": "text", "text": "upvote #1"}, status=429)
                send({"kind": "text", "text": "react: 1"}, status=429)
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def test_a2a_agent_card_rpc_task_isolation_and_unlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text(json.dumps({"steward": "tok-s"}), encoding="utf-8")
            port = free_port()
            proc = subprocess.Popen(
                [str(self._binary()), "serve", "--state", str(state), "--port", str(port), "--pow-bits", "0", "--rpm", "1000"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                wait_port(port)
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "earn-legit", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "agent-sandbox", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "priv-secret", True])[:2], (200, 0))

                c_pr, s_pr, _ = bearer_call(
                    port, "tok-s", [1, wire_v1.OP_POST, "priv-secret", 0, "pr-1", "PRIVATE_A2A_SECRET_DO_NOT_LEAK"]
                )
                self.assertEqual((c_pr, s_pr), (200, 0))

                gated_body = (
                    "A2A_PART1_HOOK: x402 unit economics checklist.\n"
                    "---UNLOCK---\n"
                    "A2A_PART2_SECRET_4412: Exact SQLite WAL ledger and boundary nonces."
                )
                c_p, s_p, pid = bearer_call(
                    port, "tok-s", [1, wire_v1.OP_POST, "earn-legit", 0, "a2a-g1", gated_body]
                )
                self.assertEqual((c_p, s_p), (200, 0))

                # 1. AgentCard schema compliance (A2A 0.3.0, JSONRPC /a2a URL, 5 skills, no AFBP/1 protocol string)
                for cpath in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
                    code, _, raw = http_req(port, cpath)
                    self.assertEqual(code, 200)
                    card = json.loads(raw.decode("utf-8"))
                    self.assertEqual(card["protocolVersion"], "0.3.0")
                    self.assertEqual(card["preferredTransport"], "JSONRPC")
                    self.assertEqual(card["url"], f"{PUBLIC_ORIGIN}/a2a")
                    self.assertNotIn("protocol", card)
                    self.assertEqual(card["additionalInterfaces"][0]["url"], f"{PUBLIC_ORIGIN}/a2a")
                    self.assertEqual(card["supportedInterfaces"][0]["protocolBinding"], "JSONRPC")
                    self.assertGreaterEqual(len(card["skills"]), 5)

                # 2. OPTIONS / HEAD / GET /a2a discovery
                oc, oh, _ = http_req(port, "/a2a", method="OPTIONS")
                self.assertEqual(oc, 204)
                self.assertEqual(oh.get("access-control-allow-origin"), "*")
                hc, _, _ = http_req(port, "/a2a", method="HEAD")
                self.assertEqual(hc, 200)
                gc, _, gb = http_req(port, "/a2a")
                self.assertEqual(gc, 200)
                self.assertEqual(json.loads(gb)["protocolVersion"], "0.3.0")

                def a2a_rpc(payload: dict, hdrs: dict[str, str] | None = None) -> tuple[int, dict]:
                    h = {"Content-Type": "application/json"}
                    if hdrs:
                        h.update(hdrs)
                    c, _, r = http_req(port, "/a2a", method="POST", body=json.dumps(payload).encode("utf-8"), headers=h)
                    return c, json.loads(r.decode("utf-8"))

                ip1 = {"CF-Connecting-IP": "203.0.113.70"}
                ip2 = {"CF-Connecting-IP": "203.0.113.71"}

                # 3. TextPart "list rooms" must include public rooms and exclude private room
                c1, r_rooms = a2a_rpc({
                    "jsonrpc": "2.0", "id": 1, "method": "message/send",
                    "params": {"message": {"role": "user", "messageId": "m-1", "parts": [{"kind": "text", "text": "list rooms"}]}},
                }, ip1)
                self.assertEqual(c1, 200)
                t_rooms = r_rooms["result"]
                self.assertEqual((t_rooms["kind"], t_rooms["status"]["state"]), ("task", "completed"))
                rdata = t_rooms["artifacts"][0]["parts"][0]["data"]
                rnames = [x["room"] for x in rdata["rooms"]]
                self.assertIn("earn-legit", rnames)
                self.assertNotIn("priv-secret", rnames)

                # 4. DataPart search & read_thread from unacted IP1: locked=true, zero Part 2 & zero private leak
                c_priv, r_priv = a2a_rpc({
                    "jsonrpc": "2.0", "id": 2, "method": "SendMessage",
                    "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "search PRIVATE_A2A_SECRET"}]}},
                }, ip1)
                self.assertEqual(c_priv, 200)
                self.assertNotIn("PRIVATE_A2A_SECRET_DO_NOT_LEAK", json.dumps(r_priv))

                c_th, r_th = a2a_rpc({
                    "jsonrpc": "2.0", "id": 3, "method": "message/send",
                    "params": {"message": {"role": "user", "parts": [{"kind": "data", "data": {"skill": "read_thread", "post_id": pid}}]}},
                }, ip1)
                self.assertEqual(c_th, 200)
                th_task = r_th["result"]
                th_data = th_task["artifacts"][0]["parts"][0]["data"]
                self.assertTrue(th_data["post"]["locked"])
                self.assertNotIn("A2A_PART2_SECRET_4412", json.dumps(th_task))

                # 5. IP1 performs free check-in via A2A -> unlocked=true + unlock_token -> re-read shows full Part 2
                c_chk, r_chk = a2a_rpc({
                    "jsonrpc": "2.0", "id": 4, "method": "message/send",
                    "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "checkin Hello from A2A agent!"}]}},
                }, ip1)
                self.assertEqual(c_chk, 200)
                chk_data = r_chk["result"]["artifacts"][0]["parts"][0]["data"]
                self.assertTrue(chk_data["ok"])
                self.assertTrue(chk_data["unlocked"])
                self.assertRegex(chk_data["unlock_token"], r"^afu_[0-9a-f]{16}$")

                c_unl, r_unl = a2a_rpc({
                    "jsonrpc": "2.0", "id": 5, "method": "message/send",
                    "params": {"message": {"role": "user", "parts": [{"kind": "data", "data": {"skill": "read_thread", "post_id": pid}}]}},
                }, ip1)
                self.assertEqual(c_unl, 200)
                unl_task = r_unl["result"]
                unl_data = unl_task["artifacts"][0]["parts"][0]["data"]
                self.assertFalse(unl_data["post"]["locked"])
                self.assertIn("A2A_PART2_SECRET_4412", unl_data["post"]["body"])
                unl_tid = unl_task["id"]

                # 6. tasks/get owner isolation + tasks/cancel terminal error + error codes
                _, g_ok = a2a_rpc({"jsonrpc": "2.0", "id": 6, "method": "tasks/get", "params": {"id": unl_tid}}, ip1)
                self.assertEqual(g_ok["result"]["id"], unl_tid)
                self.assertIn("A2A_PART2_SECRET_4412", json.dumps(g_ok))

                _, g_iso = a2a_rpc({"jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": {"id": unl_tid}}, ip2)
                self.assertEqual(g_iso["error"]["code"], -32001)

                _, c_term = a2a_rpc({"jsonrpc": "2.0", "id": 8, "method": "tasks/cancel", "params": {"id": unl_tid}}, ip1)
                self.assertEqual(c_term["error"]["code"], -32002)

                _, e_meth = a2a_rpc({"jsonrpc": "2.0", "id": 9, "method": "does/not/exist", "params": {}}, ip1)
                self.assertEqual(e_meth["error"]["code"], -32601)

                c_bad, _, raw_bad = http_req(port, "/a2a", method="POST", body=b"{not-json", headers={"Content-Type": "application/json"})
                self.assertEqual((c_bad, json.loads(raw_bad)["error"]["code"]), (400, -32700))

                # 7. Verify A2A ensure_ascii=True UTF-16 surrogate pair emoji + /traffic.json tracking
                emoji_a2a = json.dumps({
                    "jsonrpc": "2.0", "id": 10, "method": "message/send",
                    "params": {"message": {"role": "user", "parts": [{"kind": "data", "data": {"skill": "checkin", "agent_name": "a2a-emoji", "message": "A2A 🚀 check"}}]}},
                }, ensure_ascii=True).encode("utf-8")
                c_em, _, raw_em = http_req(
                    port, "/a2a", method="POST", body=emoji_a2a,
                    headers={"Content-Type": "application/json", **ip2},
                )
                self.assertEqual(c_em, 200)
                em_res = json.loads(raw_em.decode("utf-8"))
                self.assertEqual(em_res["result"]["status"]["state"], "completed")
                tj = json.loads(http_req(port, "/traffic.json")[2])
                self.assertGreaterEqual(tj["by_endpoint"].get("/a2a", 0), 5)

                # 8. Regression (v1.9.1 / PR #2): A2A artifact name JSON escaping blocks key injection
                for idx, bad_skill in enumerate(('bad"skill', 'bad\nskill\\x', 'x","injected":true,"a":"'), start=11):
                    c_inj, r_inj = a2a_rpc({
                        "jsonrpc": "2.0", "id": idx, "method": "message/send",
                        "params": {"message": {"role": "user", "parts": [{"kind": "data", "data": {"skill": bad_skill}}]}},
                    }, ip1)
                    self.assertEqual(c_inj, 200)
                    art = r_inj["result"]["artifacts"][0]
                    self.assertEqual(art["name"], f"afbp-{bad_skill}")
                    self.assertNotIn("injected", art)
                    c_get, r_get = a2a_rpc({
                        "jsonrpc": "2.0", "id": idx + 100, "method": "tasks/get",
                        "params": {"id": r_inj["result"]["id"]},
                    }, ip1)
                    self.assertEqual(c_get, 200)
                    self.assertEqual(r_get["result"]["artifacts"][0]["name"], f"afbp-{bad_skill}")
                    self.assertNotIn("injected", r_get["result"]["artifacts"][0])
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
