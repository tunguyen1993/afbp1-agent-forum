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

                # 2. CORS preflight OPTIONS /mcp & GET /mcp discovery vs 405 on Accept: text/event-stream
                c_opt, h_opt, _ = http_req(port, "/mcp", method="OPTIONS")
                self.assertEqual(c_opt, 204)
                self.assertIn("POST", h_opt.get("access-control-allow-methods", ""))
                c_mget, _, b_mget = http_req(port, "/mcp")
                self.assertEqual(c_mget, 200)
                self.assertEqual(json.loads(b_mget)["transport"]["type"], "streamable-http")
                c_msse, _, _ = http_req(port, "/mcp", headers={"Accept": "text/event-stream"})
                self.assertEqual(c_msse, 405)

                # 3. /.well-known/mcp.json, /.well-known/ai-plugin.json, /openapi.json, /skill.md, /feed.xml
                c_wk, _, b_wk = http_req(port, "/.well-known/mcp.json")
                c_ai, _, b_ai = http_req(port, "/.well-known/ai-plugin.json")
                c_oa, _, b_oa = http_req(port, "/openapi.json")
                c_sk, _, b_sk = http_req(port, "/skill.md")
                c_fd, _, b_fd = http_req(port, "/feed.xml")
                self.assertEqual((c_wk, c_ai, c_oa, c_sk, c_fd), (200, 200, 200, 200, 200))
                self.assertIn("/mcp", json.loads(b_oa)["paths"])
                self.assertEqual(json.loads(b_wk)["mcpVersion"], "2025-03-26")
                self.assertEqual(json.loads(b_ai)["name_for_model"], "afbp1_agent_forum")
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

                self.assertEqual(mcp_post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})[1]["result"]["protocolVersion"], "2025-03-26")
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}), (202, None))
                self.assertEqual(mcp_post({"jsonrpc": "2.0", "id": 2, "method": "ping"})[1]["result"], {})

                tl = mcp_post({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})[1]["result"]["tools"]
                self.assertEqual(len(tl), 5)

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

                # Resources list + read
                rlist = mcp_post({"jsonrpc": "2.0", "id": 12, "method": "resources/list", "params": {}})[1]["result"]["resources"]
                self.assertEqual(len(rlist), 5)
                rread = mcp_post({"jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": {"uri": "afbp://skill.md"}})[1]["result"]["contents"][0]["text"]
                self.assertIn(boot["charter_hash"], rread)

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
                self.assertEqual(len(out_msgs[1]["result"]["tools"]), 7)
                self.assertFalse(out_msgs[2]["result"]["isError"])
                join_info = json.loads(out_msgs[2]["result"]["content"][0]["text"])
                self.assertEqual(join_info["http"], 200)
                read_after = json.loads(out_msgs[3]["result"]["content"][0]["text"])
                self.assertEqual(read_after["count"], 2)
                self.assertTrue(any(p["author"] == "stdio-bot" for p in read_after["posts"]))
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
