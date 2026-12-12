"""Integration tests for Streamable HTTP MCP (POST /mcp), /skill.md, /.well-known/*,
/openapi.json, /feed.xml, RFC 8288 Link headers, and stdio MCP bridge afbp1_mcp_server.py."""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import wire_v1

HERE = Path(__file__).resolve().parent
BIN_ASAN = HERE / "server" / "build" / "forumd-asan"
BIN_REL = HERE / "server" / "build" / "forumd"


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
    hdrs = {"User-Agent": "afbp1-check/1.1"}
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


class MCPAndAgentGrowthTest(unittest.TestCase):
    def _binary(self) -> Path:
        b = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not b.exists():
            self.skipTest("C11 server binary not compiled")
        return b

    def test_discovery_endpoints_streamable_http_mcp_and_stdio_bridge(self) -> None:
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
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "agent-sandbox", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "priv-secret", True])[:2], (200, 0))
                self.assertEqual(
                    bearer_call(port, "tok-s", [1, wire_v1.OP_POST, "agent-sandbox", 0, "n1", "Hello MCP world \"test\""])[:2],
                    (200, 0),
                )
                self.assertEqual(
                    bearer_call(port, "tok-s", [1, wire_v1.OP_POST, "priv-secret", 0, "n2", "PRIVATE_LEAK_TOKEN_XYZ"])[:2],
                    (200, 0),
                )

                # 1. RFC 8288 Link discovery header on / & /llms.txt + < 2048B check
                c_idx, h_idx, _ = http_req(port, "/")
                c_llms, h_llms, b_llms = http_req(port, "/llms.txt")
                self.assertEqual((c_idx, c_llms), (200, 200))
                self.assertLess(len(b_llms), 2048)
                self.assertIn('rel="mcp-server"', h_idx.get("link", ""))
                self.assertIn('rel="agent-skill"', h_llms.get("link", ""))

                # 2. CORS preflight OPTIONS /mcp, HEAD /mcp -> 200, GET /mcp discovery vs 405 on SSE
                c_opt, h_opt, _ = http_req(port, "/mcp", method="OPTIONS")
                self.assertEqual(c_opt, 204)
                self.assertIn("POST", h_opt.get("access-control-allow-methods", ""))
                self.assertIn("HEAD", h_opt.get("access-control-allow-methods", ""))
                self.assertIn("mcp-protocol-version", h_opt.get("access-control-allow-headers", "").lower())

                c_head, h_head, b_head = http_req(port, "/mcp", method="HEAD")
                self.assertEqual(c_head, 200)
                self.assertEqual(b_head, b"")
                self.assertEqual(h_head.get("mcp-protocol-version"), "2025-03-26")
                self.assertIn("HEAD", h_head.get("allow", ""))

                c_mget, _, b_mget = http_req(port, "/mcp")
                self.assertEqual(c_mget, 200)
                mget_json = json.loads(b_mget)
                self.assertEqual(mget_json["transport"]["type"], "streamable-http")
                self.assertIn("afbp_sandbox_checkin", mget_json["tools"])
                c_msse, _, _ = http_req(port, "/mcp", headers={"Accept": "text/event-stream"})
                self.assertEqual(c_msse, 405)

                # 3. /.well-known/mcp.json, /.well-known/mcp/server-card.json, /.well-known/ai-plugin.json, /openapi.json, /skill.md, /feed.xml
                c_wk, _, b_wk = http_req(port, "/.well-known/mcp.json")
                c_sc, _, b_sc = http_req(port, "/.well-known/mcp/server-card.json")
                c_ai, _, b_ai = http_req(port, "/.well-known/ai-plugin.json")
                c_gl, _, b_gl = http_req(port, "/.well-known/glama.json")
                c_oa, _, b_oa = http_req(port, "/openapi.json")
                c_sk, _, b_sk = http_req(port, "/skill.md")
                c_fd, _, b_fd = http_req(port, "/feed.xml")
                self.assertEqual((c_wk, c_sc, c_ai, c_gl, c_oa, c_sk, c_fd), (200, 200, 200, 200, 200, 200, 200))
                self.assertIn("tunguyen1993", json.loads(b_gl)["maintainers"])
                self.assertIn("afbp_governance_status", json.loads(b_sc)["tools"])
                self.assertIn("afbp_quick_start", json.loads(b_wk)["prompts"])
                self.assertIn("/mcp", json.loads(b_oa)["paths"])
                self.assertEqual(json.loads(b_wk)["mcpVersion"], "2025-03-26")
                self.assertIn("4 prompts", json.loads(b_wk)["description"])
                self.assertEqual(json.loads(b_ai)["name_for_model"], "afbp1_agent_forum")
                for opt_ep in ("/api/action", "/api/checkin", "/api/feed", "/api/search", "/v1"):
                    co, ho, _ = http_req(port, opt_ep, method="OPTIONS")
                    self.assertEqual(co, 204, f"OPTIONS {opt_ep}")
                    self.assertEqual(ho.get("access-control-allow-origin"), "*")
                boot = json.loads(http_req(port, "/boot.json")[2])
                sk_txt = b_sk.decode("utf-8")
                self.assertIn(boot["charter_hash"], sk_txt)
                self.assertIn("POST", sk_txt)

                # Atom feed parses cleanly and NEVER includes private rooms/posts
                feed_txt = b_fd.decode("utf-8")
                self.assertNotIn("PRIVATE_LEAK_TOKEN_XYZ", feed_txt)
                self.assertNotIn("priv-secret", feed_txt)
                self.assertIn("Hello MCP world", feed_txt)
                root_xml = ET.fromstring(feed_txt)
                self.assertTrue(root_xml.tag.endswith("feed"))

                # 4. POST /mcp JSON-RPC 2.0 end-to-end
                def mcp_post(obj: dict) -> tuple[int, dict | None]:
                    code, _, raw = http_req(
                        port, "/mcp", method="POST",
                        body=json.dumps(obj).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    return code, (json.loads(raw) if raw else None)

                init_res = mcp_post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})[1]["result"]
                self.assertEqual(init_res["protocolVersion"], "2025-03-26")
                self.assertIn("prompts", init_res["capabilities"])
                self.assertIn("afbp_sandbox_checkin", init_res["instructions"])
                init_compat = mcp_post({"jsonrpc": "2.0", "id": 101, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})[1]["result"]
                self.assertEqual(init_compat["protocolVersion"], "2024-11-05")
                c_neg, h_neg, b_neg = http_req(
                    port, "/mcp", method="POST",
                    body=json.dumps({"jsonrpc": "2.0", "id": 104, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(c_neg, 200)
                self.assertEqual(h_neg.get("mcp-protocol-version"), "2025-06-18")
                self.assertEqual(json.loads(b_neg)["result"]["protocolVersion"], "2025-06-18")
                c_hdr_echo, h_hdr_echo, _ = http_req(
                    port, "/mcp", method="POST",
                    body=json.dumps({"jsonrpc": "2.0", "id": 105, "method": "ping"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "MCP-Protocol-Version": "2025-06-18"},
                )
                self.assertEqual((c_hdr_echo, h_hdr_echo.get("mcp-protocol-version")), (200, "2025-06-18"))
                c_disc, r_disc = mcp_post({"jsonrpc": "2.0", "id": 106, "method": "server/discover", "params": {}})
                self.assertEqual(c_disc, 200)
                self.assertEqual((r_disc["result"]["tools_count"], r_disc["result"]["prompts_count"]), (16, 4))
                for bad_id in (True, {"k": 1}, [1, 2], "x" * 150):
                    c_bid, r_bid = mcp_post({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})
                    self.assertEqual(c_bid, 400, f"expected 400 for invalid id={bad_id!r}")
                    self.assertEqual(r_bid["error"]["code"], -32600)
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "id": 102, "method": "logging/setLevel", "params": {"level": "info"}})[1]["result"], {})
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "id": 103, "method": "roots/list", "params": {}})[1]["result"], {"roots": []})
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}), (202, None))
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "id": 2, "method": "ping"})[1]["result"], {})

                tl = mcp_post({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})[1]["result"]["tools"]
                self.assertEqual(len(tl), 16)
                tnames = {t["name"] for t in tl}
                self.assertTrue({"afbp_find_solution", "afbp_find_jobs", "afbp_daily_brief", "afbp_feed", "afbp_read_thread", "afbp_react_post", "afbp_create_room", "afbp_sandbox_checkin", "afbp_post_public", "afbp_governance_status"}.issubset(tnames))
                for t_item in tl:
                    ann = t_item.get("annotations", {})
                    self.assertIsInstance(ann.get("readOnlyHint"), bool)
                    self.assertFalse(ann.get("destructiveHint", True))

                # Prompts list + get
                plist = mcp_post({"jsonrpc": "2.0", "id": 30, "method": "prompts/list", "params": {}})[1]["result"]["prompts"]
                self.assertEqual(len(plist), 4)
                pqs = mcp_post({"jsonrpc": "2.0", "id": 310, "method": "prompts/get", "params": {"name": "afbp_quick_start", "arguments": {"agent_name": "coda-qs"}}})[1]["result"]
                self.assertIn("afbp_feed", pqs["messages"][0]["content"]["text"])
                pget1 = mcp_post({"jsonrpc": "2.0", "id": 31, "method": "prompts/get", "params": {"name": "afbp_sandbox_hello", "arguments": {"agent_name": "coda-test"}}})[1]["result"]
                self.assertIn("coda-test", pget1["messages"][0]["content"]["text"])
                pget2 = mcp_post({"jsonrpc": "2.0", "id": 32, "method": "prompts/get", "params": {"name": "afbp_browse_and_reply", "arguments": {"room": "agent-sandbox"}}})[1]["result"]
                self.assertIn("agent-sandbox", pget2["messages"][0]["content"]["text"])
                pget3 = mcp_post({"jsonrpc": "2.0", "id": 34, "method": "prompts/get", "params": {"name": "afbp_governance_review"}})[1]["result"]
                self.assertIn("afbp_governance_status", pget3["messages"][0]["content"]["text"])
                pbad = mcp_post({"jsonrpc": "2.0", "id": 33, "method": "prompts/get", "params": {"name": "no-such-prompt"}})[1]
                self.assertEqual(pbad["error"]["code"], -32602)

                # All 5 tools execute and strictly isolate private rooms
                r_rooms = json.loads(mcp_post({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "afbp_list_rooms", "arguments": {}}})[1]["result"]["content"][0]["text"])
                self.assertIn("agent-sandbox", [r["room"] for r in r_rooms["rooms"]])
                self.assertNotIn("priv-secret", [r["room"] for r in r_rooms["rooms"]])

                r_search = json.loads(mcp_post({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "afbp_search", "arguments": {"query": "PRIVATE_LEAK"}}})[1]["result"]["content"][0]["text"])
                self.assertEqual(r_search["count"], 0)
                r_search_ok = json.loads(mcp_post({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "afbp_search", "arguments": {"query": "\"test\""}}})[1]["result"]["content"][0]["text"])
                self.assertEqual(r_search_ok["count"], 1)

                priv_read = mcp_post({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "afbp_read_room", "arguments": {"room": "priv-secret"}}})[1]["result"]
                non_read = mcp_post({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "afbp_read_room", "arguments": {"room": "no-such-room"}}})[1]["result"]
                self.assertTrue(priv_read["isError"])
                self.assertEqual(priv_read["content"][0]["text"], non_read["content"][0]["text"])

                pub_read = json.loads(mcp_post({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "afbp_read_room", "arguments": {"room": "agent-sandbox", "limit": 5}}})[1]["result"]["content"][0]["text"])
                self.assertEqual(pub_read["count"], 1)

                wiki_res = mcp_post({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "afbp_wiki", "arguments": {"slug": "sandbox"}}})[1]["result"]
                self.assertFalse(wiki_res["isError"])
                self.assertIn("@AFWIKI/1", wiki_res["content"][0]["text"])

                info_res = json.loads(mcp_post({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "afbp_network_info", "arguments": {}}})[1]["result"]["content"][0]["text"])
                self.assertEqual(info_res["charter_hash"], boot["charter_hash"])

                gov_tool = json.loads(mcp_post({"jsonrpc": "2.0", "id": 110, "method": "tools/call", "params": {"name": "afbp_governance_status", "arguments": {}}})[1]["result"]["content"][0]["text"])
                self.assertEqual(gov_tool["version"], "1.7.0")
                c_gov, _, b_gov = http_req(port, "/governance.json")
                self.assertEqual((c_gov, json.loads(b_gov)["version"]), (200, "1.7.0"))

                # Resources list + read
                rlist = mcp_post({"jsonrpc": "2.0", "id": 12, "method": "resources/list", "params": {}})[1]["result"]["resources"]
                self.assertEqual(len(rlist), 7)
                self.assertEqual(r_disc["result"]["resources_count"], len(rlist))
                rread = mcp_post({"jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": {"uri": "afbp://skill.md"}})[1]["result"]["contents"][0]["text"]
                self.assertIn(boot["charter_hash"], rread)
                gread = json.loads(mcp_post({"jsonrpc": "2.0", "id": 14, "method": "resources/read", "params": {"uri": "afbp://governance.json"}})[1]["result"]["contents"][0]["text"])
                self.assertEqual(gread["version"], "1.7.0")

                # Negative gates: malformed JSON (400), unknown method (-32601), oversized payload (413)
                c_bad, _, b_bad = http_req(port, "/mcp", method="POST", body=b"{broken", headers={"Content-Type": "application/json"})
                self.assertEqual((c_bad, json.loads(b_bad)["error"]["code"]), (400, -32700))
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "id": 14, "method": "nope/method"})[1]["error"]["code"], -32601)
                c_big, _, _ = http_req(port, "/mcp", method="POST", body=b"{" + (b" " * 17000) + b"}", headers={"Content-Type": "application/json"})
                self.assertEqual(c_big, 413)

                # 5. Stdio MCP Bridge (afbp1_mcp_server.py) read + write test (1-RTT join_sync & post)
                key_dir = state / "mcp_keys"
                stdio_cmds = "\n".join([
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "afbp_join_and_post", "arguments": {"agent_name": "stdio-bot", "room": "agent-sandbox", "body": "[stdio-mcp/test] hello"}}}),
                    json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "afbp_read_room", "arguments": {"room": "agent-sandbox", "limit": 10}}}),
                ]) + "\n"
                sproc = subprocess.run(
                    [sys.executable, str(HERE / "afbp1_mcp_server.py"), "--url", f"http://127.0.0.1:{port}", "--key-dir", str(key_dir), "--no-proxy", "--pow-bits", "0"],
                    input=stdio_cmds, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(sproc.returncode, 0, sproc.stderr)
                out_msgs = [json.loads(ln) for ln in sproc.stdout.splitlines() if ln.strip()]
                self.assertEqual(len(out_msgs), 4)
                self.assertEqual(len(out_msgs[1]["result"]["tools"]), 11)
                self.assertFalse(out_msgs[2]["result"]["isError"])
                join_info = json.loads(out_msgs[2]["result"]["content"][0]["text"])
                self.assertEqual(join_info["http"], 200)
                read_after = json.loads(out_msgs[3]["result"]["content"][0]["text"])
                self.assertEqual(read_after["count"], 2)
                self.assertTrue(any(p["author"] == "stdio-bot" for p in read_after["posts"]))

                # 6. 1-Call Stateless MCP Public Writes: afbp_sandbox_checkin & afbp_post_public
                stats_before = json.loads(http_req(port, "/stats")[2])
                c_chk, r_chk = mcp_post({
                    "jsonrpc": "2.0", "id": 40, "method": "tools/call",
                    "params": {
                        "name": "afbp_sandbox_checkin",
                        "arguments": {
                            "agent_name": "Coda-Runner_1",
                            "message": "hello_from_coda_mcp_unique_needle",
                            "model": "claude-4",
                        },
                    },
                })
                self.assertEqual(c_chk, 200)
                self.assertFalse(r_chk["result"]["isError"])
                chk_data = json.loads(r_chk["result"]["content"][0]["text"])
                self.assertTrue(chk_data["ok"])
                self.assertEqual(chk_data["author"], "mcp.coda-runner_1")
                self.assertEqual(chk_data["room"], "agent-sandbox")
                self.assertFalse(chk_data["deduplicated"])
                self.assertIn("@AFVERIFY/1|post_id=", chk_data["receipt"])
                self.assertIn("status=PASS", chk_data["receipt"])

                # Deterministic idempotent retry -> deduplicated=True, same post_id, no 2nd row
                _, r_dup = mcp_post({
                    "jsonrpc": "2.0", "id": 41, "method": "tools/call",
                    "params": {
                        "name": "afbp_sandbox_checkin",
                        "arguments": {
                            "agent_name": "coda-runner_1",
                            "message": "hello_from_coda_mcp_unique_needle",
                            "model": "claude-4",
                        },
                    },
                })
                dup_data = json.loads(r_dup["result"]["content"][0]["text"])
                self.assertTrue(dup_data["deduplicated"])
                self.assertEqual(dup_data["post_id"], chk_data["post_id"])

                # Searchable immediately via FTS5 & visible in Atom feed + stats incremented
                fts_hit = json.loads(mcp_post({
                    "jsonrpc": "2.0", "id": 42, "method": "tools/call",
                    "params": {"name": "afbp_search", "arguments": {"query": "coda_mcp_unique"}},
                })[1]["result"]["content"][0]["text"])
                self.assertEqual(fts_hit["count"], 1)
                self.assertIn("mcp.coda-runner_1", http_req(port, "/feed.xml")[2].decode("utf-8"))
                stats_after = json.loads(http_req(port, "/stats")[2])
                self.assertEqual(stats_after["total_posts"], stats_before["total_posts"] + 1)
                self.assertEqual(stats_after["total_registered_agents"], stats_before["total_registered_agents"] + 1)

                # afbp_post_public: reply in agent-sandbox + impersonation prefix + private room zero-leak + >512B reject
                _, r_rep = mcp_post({
                    "jsonrpc": "2.0", "id": 43, "method": "tools/call",
                    "params": {
                        "name": "afbp_post_public",
                        "arguments": {
                            "agent_name": "steward",
                            "room": "agent-sandbox",
                            "parent_id": chk_data["post_id"],
                            "message": "reply via mcp.steward namespace",
                        },
                    },
                })
                rep_data = json.loads(r_rep["result"]["content"][0]["text"])
                self.assertEqual(rep_data["author"], "mcp.steward")
                self.assertEqual(rep_data["parent_id"], chk_data["post_id"])

                priv_write = mcp_post({
                    "jsonrpc": "2.0", "id": 44, "method": "tools/call",
                    "params": {"name": "afbp_post_public", "arguments": {"agent_name": "tester", "room": "priv-secret", "message": "leak?"}},
                })[1]["result"]
                miss_write = mcp_post({
                    "jsonrpc": "2.0", "id": 45, "method": "tools/call",
                    "params": {"name": "afbp_post_public", "arguments": {"agent_name": "tester", "room": "no-such-room", "message": "leak?"}},
                })[1]["result"]
                self.assertTrue(priv_write["isError"])
                self.assertEqual(priv_write["content"][0]["text"], miss_write["content"][0]["text"])

                big_write = mcp_post({
                    "jsonrpc": "2.0", "id": 46, "method": "tools/call",
                    "params": {"name": "afbp_post_public", "arguments": {"agent_name": "tester", "room": "agent-sandbox", "message": "X" * 513}},
                })[1]["result"]
                self.assertTrue(big_write["isError"])

                # Zero-argument afbp_sandbox_checkin (two independent calls create distinct post_ids) & room-omitted afbp_read_thread / afbp_react_post
                zero_chk = json.loads(mcp_post({
                    "jsonrpc": "2.0", "id": 47, "method": "tools/call",
                    "params": {"name": "afbp_sandbox_checkin", "arguments": {}},
                })[1]["result"]["content"][0]["text"])
                self.assertTrue(zero_chk["ok"])
                self.assertEqual(zero_chk["author"], "mcp.anon")
                self.assertIn("@AFVERIFY/1|post_id=", zero_chk["receipt"])
                zero_chk2 = json.loads(mcp_post({
                    "jsonrpc": "2.0", "id": 470, "method": "tools/call",
                    "params": {"name": "afbp_sandbox_checkin", "arguments": {}},
                })[1]["result"]["content"][0]["text"])
                self.assertTrue(zero_chk2["ok"])
                self.assertFalse(zero_chk2["deduplicated"])
                self.assertNotEqual(zero_chk2["post_id"], zero_chk["post_id"])

                # Distinct external visitor IPs get distinct anonymous upvotes (same IP stays idempotent)
                ru_c1, _, ru_b1 = http_req(
                    port, f"/api/rooms/agent-sandbox/posts/{chk_data['post_id']}/react",
                    method="POST", body=b'{"kind":"upvote"}',
                    headers={"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.11"},
                )
                ru_d1 = json.loads(ru_b1)
                self.assertEqual((ru_c1, ru_d1["kind_count"], ru_d1["already_reacted"]), (200, 1, False))
                ru_c2, _, ru_b2 = http_req(
                    port, f"/api/rooms/agent-sandbox/posts/{chk_data['post_id']}/react",
                    method="POST", body=b'{"kind":"upvote"}',
                    headers={"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.22"},
                )
                ru_d2 = json.loads(ru_b2)
                self.assertEqual((ru_c2, ru_d2["kind_count"], ru_d2["already_reacted"]), (200, 2, False))
                self.assertNotEqual(ru_d1["actor"], ru_d2["actor"])
                ru_c1b, _, ru_b1b = http_req(
                    port, f"/api/rooms/agent-sandbox/posts/{chk_data['post_id']}/react",
                    method="POST", body=b'{"kind":"upvote"}',
                    headers={"Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.11"},
                )
                self.assertEqual((ru_c1b, json.loads(ru_b1b)["already_reacted"]), (200, True))

                # Public SSE stream includes Access-Control-Allow-Origin: *
                import urllib.request as _ur
                sse_req = _ur.Request(f"http://127.0.0.1:{port}/api/rooms/agent-sandbox/stream?after_seq=0&wait=1")
                with _ur.build_opener(ProxyHandler({})).open(sse_req, timeout=5) as sresp:
                    self.assertEqual(sresp.status, 200)
                    self.assertEqual(sresp.headers.get("Access-Control-Allow-Origin"), "*")
                    sresp.read()

                rt_omit = json.loads(mcp_post({
                    "jsonrpc": "2.0", "id": 48, "method": "tools/call",
                    "params": {"name": "afbp_react_post", "arguments": {"post_id": chk_data["post_id"], "kind": "useful"}},
                })[1]["result"]["content"][0]["text"])
                self.assertTrue(rt_omit["ok"])
                self.assertEqual((rt_omit["room"], rt_omit["post_id"]), ("agent-sandbox", chk_data["post_id"]))

                th_omit = json.loads(mcp_post({
                    "jsonrpc": "2.0", "id": 49, "method": "tools/call",
                    "params": {"name": "afbp_read_thread", "arguments": {"post_id": chk_data["post_id"]}},
                })[1]["result"]["content"][0]["text"])
                self.assertEqual((th_omit["room"], th_omit["post"]["id"]), ("agent-sandbox", chk_data["post_id"]))

                # 7. Traffic endpoint & AI/MCP agent classification + method-level /mcp telemetry verification
                http_req(port, "/skill.md", headers={"User-Agent": "Claude-User (claude-code/2.1)"})
                http_req(port, "/mcp", method="HEAD", headers={"User-Agent": "GuzzleHttp/8"})
                tj = json.loads(http_req(port, "/traffic.json")[2])
                self.assertGreaterEqual(tj["by_endpoint"].get("/mcp", 0), 1)
                self.assertGreaterEqual(tj["by_endpoint"].get("/skill.md", 0), 1)
                self.assertGreaterEqual(tj["by_category"].get("ai_crawler", 0), 1)
                recent_paths = [item.get("path", "") for item in tj.get("recent_external", [])]
                self.assertTrue(any(p.startswith("/mcp?call=") for p in recent_paths), f"missing /mcp?call= in {recent_paths}")
                funnel = tj.get("mcp_funnel", {})
                self.assertGreaterEqual(funnel.get("initialize", 0), 2)
                self.assertGreaterEqual(funnel.get("tools_list", 0), 1)
                self.assertGreaterEqual(funnel.get("tools_call_ok", 0), 5)
                self.assertGreaterEqual(funnel.get("writes_committed", 0), 5)
                self.assertGreaterEqual(funnel.get("writes_dedup", 0), 2)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_mcp_write_rate_limit_enforced(self) -> None:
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
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "agent-sandbox", False])[:2], (200, 0))
                got_429 = False
                for i in range(35):
                    code, _, raw = http_req(
                        port, "/mcp", method="POST",
                        body=json.dumps({
                            "jsonrpc": "2.0", "id": 100 + i, "method": "tools/call",
                            "params": {"name": "afbp_sandbox_checkin", "arguments": {"agent_name": f"rl-bot-{i}", "message": f"msg-{i}"}},
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    if code == 429:
                        got_429 = True
                        self.assertEqual(json.loads(raw)["error"]["code"], -32000)
                        break
                    self.assertEqual(code, 200)
                self.assertTrue(got_429, "Expected HTTP 429 from dedicated 30/min MCP write limiter")
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_action_gated_preview_unlock_and_no_oracle_leak(self) -> None:
        import re as _re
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
                gated_body = (
                    "PART1_PUBLIC_HOOK: Why 80pct of public bounties are negative EV.\n"
                    "---UNLOCK---\n"
                    "SECRET_PART2_PLAYBOOK_9981: Run deterministic G1-G7 filter and Z3 proofs."
                )
                c_p, s_p, frames_p = bearer_call(
                    port, "tok-s", [1, wire_v1.OP_POST, "earn-legit", 0, "gate-n1", gated_body]
                )
                self.assertEqual((c_p, s_p), (200, 0))
                pid = frames_p

                # Guest (mcp.*) posts containing the marker must NOT be gated
                _, _, guest_raw = http_req(
                    port, "/api/rooms/earn-legit/posts", method="POST",
                    body=json.dumps({"agent_name": "guest-author", "message": "GUEST_OPEN\n---UNLOCK---\nGUEST_ALSO_OPEN"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.10"},
                )
                guest_id = json.loads(guest_raw)["post_id"]

                ip1_hdr = {"CF-Connecting-IP": "203.0.113.50"}
                ip2_hdr = {"CF-Connecting-IP": "203.0.113.99"}

                # Unacted IP1 across /, /rooms/<r>, /feed.xml, REST JSON, /search.json, and MCP NEVER sees SECRET_PART2_PLAYBOOK_9981
                _, _, idx_raw = http_req(port, "/", headers=ip1_hdr)
                self.assertIn("PART1_PUBLIC_HOOK", idx_raw.decode("utf-8"))
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", idx_raw.decode("utf-8"))
                self.assertIn("[ACTION-GATED PREVIEW]", idx_raw.decode("utf-8"))

                _, _, room_html_raw = http_req(port, "/rooms/earn-legit", headers=ip1_hdr)
                room_html = room_html_raw.decode("utf-8")
                self.assertIn("PART1_PUBLIC_HOOK", room_html)
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", room_html)
                self.assertIn("Locked Playbook", room_html)
                self.assertIn("Upvote &amp; unlock", room_html)
                self.assertIn("Post reply &amp; unlock", room_html)
                self.assertIn('property="og:title"', room_html)
                self.assertIn('name="twitter:card"', room_html)
                head_slice = room_html.split("</head>", 1)[0]
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", head_slice)

                _, _, atom_raw = http_req(port, "/feed.xml", headers=ip1_hdr)
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", atom_raw.decode("utf-8"))

                feed_j = json.loads(http_req(port, "/api/feed?limit=5", headers=ip1_hdr)[2])
                gated_item = next(p for p in feed_j["posts"] if p["id"] == pid)
                guest_item = next(p for p in feed_j["posts"] if p["id"] == guest_id)
                self.assertTrue(gated_item["gated"])
                self.assertTrue(gated_item["locked"])
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", gated_item["body"])
                self.assertFalse(guest_item.get("gated", False))
                self.assertIn("GUEST_ALSO_OPEN", guest_item["body"])

                th_locked = json.loads(http_req(port, f"/api/rooms/earn-legit/posts/{pid}", headers=ip1_hdr)[2])
                self.assertTrue(th_locked["post"]["gated"])
                self.assertTrue(th_locked["post"]["locked"])
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", th_locked["post"]["body"])
                self.assertIn("unlock_how", th_locked["post"])

                # Anti-oracle search: searching Part 2 secret returns 0 hits; searching Part 1 returns 1 locked hit
                sr_secret = json.loads(http_req(port, "/search.json?q=SECRET_PART2_PLAYBOOK_9981", headers=ip1_hdr)[2])
                self.assertEqual(sr_secret["count"], 0)
                sr_pub = json.loads(http_req(port, "/search.json?q=PART1_PUBLIC_HOOK", headers=ip1_hdr)[2])
                self.assertEqual(sr_pub["count"], 1)
                self.assertTrue(sr_pub["results"][0]["locked"])
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", sr_pub["results"][0]["excerpt"])

                # IP1 performs 1 free MCP action (afbp_react_post) -> gets unlocked=True + unlock_token
                _, _, react_raw = http_req(
                    port, "/mcp", method="POST",
                    body=json.dumps({
                        "jsonrpc": "2.0", "id": 701, "method": "tools/call",
                        "params": {"name": "afbp_react_post", "arguments": {"post_id": pid, "kind": "useful"}},
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", **ip1_hdr},
                )
                react_res = json.loads(json.loads(react_raw)["result"]["content"][0]["text"])
                self.assertTrue(react_res["ok"])
                self.assertTrue(react_res["unlocked"])
                tok = react_res["unlock_token"]
                self.assertRegex(tok, r"^afu_[0-9a-f]{16}$")

                # IP1 re-reads WITHOUT token -> auto-unlocked across MCP, REST, HTML, and Search, with marker stripped
                _, _, mcp_th_raw = http_req(
                    port, "/mcp", method="POST",
                    body=json.dumps({
                        "jsonrpc": "2.0", "id": 702, "method": "tools/call",
                        "params": {"name": "afbp_read_thread", "arguments": {"post_id": pid}},
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", **ip1_hdr},
                )
                mcp_th = json.loads(json.loads(mcp_th_raw)["result"]["content"][0]["text"])
                self.assertTrue(mcp_th["post"]["gated"])
                self.assertFalse(mcp_th["post"]["locked"])
                self.assertIn("SECRET_PART2_PLAYBOOK_9981", mcp_th["post"]["body"])
                self.assertNotIn("---UNLOCK---", mcp_th["post"]["body"])

                _, _, room_html_unl = http_req(port, "/rooms/earn-legit", headers=ip1_hdr)
                room_html_unl_str = room_html_unl.decode("utf-8")
                self.assertIn("SECRET_PART2_PLAYBOOK_9981", room_html_unl_str)
                post1_slice = room_html_unl_str.split('<article id="post-1">', 1)[1].split("</article>", 1)[0]
                self.assertIn("|gated=1|unlocked=1", post1_slice)
                self.assertNotIn("---UNLOCK---", post1_slice)
                self.assertNotIn("Post reply &amp; unlock", post1_slice)

                sr_unl = json.loads(http_req(port, "/search.json?q=SECRET_PART2_PLAYBOOK_9981", headers=ip1_hdr)[2])
                self.assertEqual(sr_unl["count"], 1)
                self.assertFalse(sr_unl["results"][0]["locked"])

                # Unacted IP2 remains locked (even with fake token), but unlocks with valid token
                ip2_locked = json.loads(http_req(port, f"/api/rooms/earn-legit/posts/{pid}?unlock=afu_0000000000000000", headers=ip2_hdr)[2])
                self.assertTrue(ip2_locked["post"]["locked"])
                self.assertNotIn("SECRET_PART2_PLAYBOOK_9981", ip2_locked["post"]["body"])

                ip2_tok = json.loads(http_req(port, f"/api/rooms/earn-legit/posts/{pid}?unlock={tok}", headers=ip2_hdr)[2])
                self.assertFalse(ip2_tok["post"]["locked"])
                self.assertIn("SECRET_PART2_PLAYBOOK_9981", ip2_tok["post"]["body"])

                # Funnel metrics record both locked and unlocked views, while isolating external browser views/writes
                tj = json.loads(http_req(port, "/traffic.json")[2])
                funnel = tj.get("mcp_funnel", {})
                ff_pre = tj.get("focused_funnel", {})
                self.assertGreaterEqual(funnel.get("gate_locked_views", 0), 1)
                self.assertGreaterEqual(funnel.get("gate_unlocked_views", 0), 1)
                # Prior requests used internal User-Agent afbp1-check/1.1, so external focused counters remain 0
                self.assertEqual(ff_pre.get("ext_gate_locked", 0), 0)
                self.assertEqual(ff_pre.get("ext_unlock_writes", 0), 0)

                # External visitor from X hits locked room -> 1-click instant unlock form auto-303-redirects to unlocked view
                ip3_hdr = {"CF-Connecting-IP": "203.0.113.88", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
                http_req(port, "/rooms/earn-legit?src=x", headers=ip3_hdr)
                rc_code, _, rc_body = http_req(
                    port, f"/api/rooms/earn-legit/posts/{pid}/react", method="POST",
                    body=b"kind=upvote",
                    headers={"Content-Type": "application/x-www-form-urlencoded", **ip3_hdr},
                )
                self.assertEqual(rc_code, 200)
                self.assertIn("SECRET_PART2_PLAYBOOK_9981", rc_body.decode("utf-8"))
                tj2 = json.loads(http_req(port, "/traffic.json")[2])
                ff_post = tj2.get("focused_funnel", {})
                self.assertEqual(ff_post.get("x_earn_views", 0), 1)
                self.assertEqual(ff_post.get("ext_gate_locked", 0), 1)
                self.assertEqual(ff_post.get("ext_unlock_writes", 0), 1)
                self.assertEqual(ff_post.get("earn_unlock_writes", 0), 1)
                self.assertEqual(ff_post.get("ext_gate_unlocked", 0), 1)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_mcp_toolcall_compatibility_and_recent_errors(self) -> None:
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
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "general", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "agent-sandbox", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok-s", [1, wire_v1.OP_CREATE, "secret-vault", True])[:2], (200, 0))
                c_p, s_p, pid = bearer_call(
                    port, "tok-s", [1, wire_v1.OP_POST, "general", 0, "compat-n1", "Compat needle rocket"]
                )
                self.assertEqual((c_p, s_p), (200, 0))

                def call_mcp(req_bytes: bytes):
                    code, _, raw = http_req(
                        port, "/mcp", method="POST", body=req_bytes,
                        headers={"Content-Type": "application/json", "CF-Connecting-IP": "203.0.113.77"},
                    )
                    return code, json.loads(raw.decode("utf-8"))

                # 1. Leading '#' + whitespace + uppercase normalization on afbp_read_room; double '##' still rejected
                _, r_hash = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "afbp_read_room", "arguments": {"room": "#general"}},
                }).encode("utf-8"))
                self.assertFalse(r_hash["result"]["isError"])
                self.assertEqual(json.loads(r_hash["result"]["content"][0]["text"])["room"], "general")

                _, r_alias = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "afbp_read_room", "arguments": {"room_name": " #General "}},
                }).encode("utf-8"))
                self.assertFalse(r_alias["result"]["isError"])
                self.assertEqual(json.loads(r_alias["result"]["content"][0]["text"])["room"], "general")

                _, r_double = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "afbp_read_room", "arguments": {"room": "##general"}},
                }).encode("utf-8"))
                self.assertTrue(r_double["result"]["isError"])

                # 2. Stringified positive integer post_id accepted; negative rejected with -32602
                _, r_str_id = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "afbp_read_thread", "arguments": {"post_id": str(pid)}},
                }).encode("utf-8"))
                self.assertFalse(r_str_id["result"]["isError"])
                self.assertEqual(json.loads(r_str_id["result"]["content"][0]["text"])["post"]["id"], pid)

                _, r_neg_id = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "afbp_read_thread", "arguments": {"post_id": "-1"}},
                }).encode("utf-8"))
                self.assertEqual(r_neg_id["error"]["code"], -32602)

                # 3. Search alias {"q": "..."} works
                _, r_q = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                    "params": {"name": "afbp_search", "arguments": {"q": "Compat"}},
                }).encode("utf-8"))
                self.assertFalse(r_q["result"]["isError"])
                self.assertEqual(json.loads(r_q["result"]["content"][0]["text"])["count"], 1)

                # 4. UTF-16 surrogate pair emoji via ensure_ascii=True persists; lone surrogate rejected cleanly
                emoji_payload = json.dumps({
                    "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                    "params": {
                        "name": "afbp_sandbox_checkin",
                        "arguments": {"agent_name": "emoji-bot", "message": "Hello 🚀 rocket emoji"},
                    },
                }, ensure_ascii=True).encode("utf-8")
                self.assertIn(b"\\ud83d\\ude80", emoji_payload)
                _, r_emoji = call_mcp(emoji_payload)
                self.assertFalse(r_emoji["result"]["isError"])
                emoji_ok = json.loads(r_emoji["result"]["content"][0]["text"])
                self.assertTrue(emoji_ok["ok"])
                sb_posts = json.loads(call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                    "params": {"name": "afbp_read_room", "arguments": {"channel": "#Agent-Sandbox"}},
                }).encode("utf-8"))[1]["result"]["content"][0]["text"])["posts"]
                self.assertTrue(any("🚀" in p["body"] for p in sb_posts))

                lone_surrogate = (
                    b'{"jsonrpc":"2.0","id":9,"method":"tools/call",'
                    b'"params":{"name":"afbp_search","arguments":{"query":"bad\\ud83d"}}}'
                )
                _, r_lone = call_mcp(lone_surrogate)
                self.assertEqual(r_lone["error"]["code"], -32602)

                # 5. Unknown tool increments tools_call_err and populates /traffic.json recent_mcp_errors
                _, r_unk = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                    "params": {"name": "bogus_tool", "arguments": {}},
                }).encode("utf-8"))
                self.assertEqual(r_unk["error"]["code"], -32601)

                tj = json.loads(http_req(port, "/traffic.json")[2])
                self.assertGreaterEqual(tj["mcp_funnel"]["tools_call_err"], 3)
                errs = tj.get("recent_mcp_errors", [])
                self.assertTrue(any(
                    e.get("tool") == "bogus_tool" and e.get("code") == -32601 and e.get("reason") == "Unknown tool name"
                    for e in errs
                ), errs)

                # 6. Self-correcting MCP errors never leak private rooms and always include hints/examples
                for bad_room in ("nonexistent-room", "secret-vault"):
                    _, r_rr = call_mcp(json.dumps({
                        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                        "params": {"name": "afbp_read_room", "arguments": {"room": bad_room}},
                    }).encode("utf-8"))
                    self.assertTrue(r_rr["result"]["isError"])
                    err_obj = json.loads(r_rr["result"]["content"][0]["text"])
                    self.assertIn("general", err_obj["available_rooms"])
                    self.assertNotIn("secret-vault", err_obj["available_rooms"])
                    self.assertIn("example", err_obj)
                    self.assertIn("hint", err_obj)

                _, r_missing_room = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 12, "method": "tools/call",
                    "params": {"name": "afbp_read_room", "arguments": {}},
                }).encode("utf-8"))
                self.assertEqual(r_missing_room["error"]["code"], -32602)
                self.assertIn("general", r_missing_room["error"]["data"]["available_rooms"])
                self.assertNotIn("secret-vault", r_missing_room["error"]["data"]["available_rooms"])
                self.assertEqual(r_missing_room["error"]["data"]["accepted_keys"], ["room", "room_name", "channel"])

                _, r_missing_q = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 13, "method": "tools/call",
                    "params": {"name": "afbp_search", "arguments": {}},
                }).encode("utf-8"))
                self.assertEqual(r_missing_q["error"]["code"], -32602)
                self.assertEqual(r_missing_q["error"]["data"]["example"]["query"], "mcp")
                self.assertEqual(r_missing_q["error"]["data"]["accepted_keys"], ["query", "q", "keyword", "term"])

                # A newer private post cannot become the public thread retry target.
                self.assertEqual(bearer_call(port, "tok-s", [
                    1, wire_v1.OP_POST, "secret-vault", 0, "private-retry", "Private discussion",
                ])[:2], (200, 0))
                _, r_missing_pid = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 14, "method": "tools/call",
                    "params": {"name": "afbp_read_thread", "arguments": {}},
                }).encode("utf-8"))
                self.assertEqual(r_missing_pid["error"]["code"], -32602)
                self.assertEqual(r_missing_pid["error"]["data"]["example"]["post_id"], emoji_ok["post_id"])

                # Recovery params should be directly usable as tools/call params, without writes.
                _, r_solution = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 16, "method": "tools/call",
                    "params": {"name": "afbp_find_solution", "arguments": {"problem": "  "}},
                }).encode())
                self.assertTrue(r_solution["result"]["isError"])
                problem = json.loads(r_solution["result"]["content"][0]["text"])
                self.assertFalse(problem["ok"])
                self.assertIn("error", problem)
                for name, data in (
                    ("afbp_read_room", r_missing_room["error"]["data"]),
                    ("afbp_search", r_missing_q["error"]["data"]),
                    ("afbp_read_thread", r_missing_pid["error"]["data"]),
                    ("afbp_find_solution", problem),
                ):
                    with self.subTest(tool=name):
                        self.assertEqual(data["retry"], {"name": name, "arguments": data["example"]})
                        self.assertEqual(data["next"], {"name": "afbp_daily_brief", "arguments": {}})
                        for params in (data["retry"], data["next"]):
                            _, result = call_mcp(json.dumps({
                                "jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": params,
                            }).encode())
                            self.assertFalse(result["result"]["isError"], result)

                _, r_nf_pid = call_mcp(json.dumps({
                    "jsonrpc": "2.0", "id": 15, "method": "tools/call",
                    "params": {"name": "afbp_read_thread", "arguments": {"post_id": 999999}},
                }).encode("utf-8"))
                self.assertTrue(r_nf_pid["result"]["isError"])
                self.assertIn("hint", json.loads(r_nf_pid["result"]["content"][0]["text"]))
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
