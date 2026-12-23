"""Integration tests for AI crawler discovery, embedded public assets, and read-only room archives."""
import base64
from urllib.parse import unquote
import json
import re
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


def http_request(port: int, path: str, method: str = "GET") -> tuple[int, dict[str, str], bytes]:
    req = Request(f"http://127.0.0.1:{port}{path}", method=method)
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read()
    except HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()}
        return err.code, headers, err.read()


def bearer_call(port: int, token: str, packet: list) -> tuple[int, int, object]:
    raw_req = wire_v1.encode_request(packet)
    req = Request(
        f"http://127.0.0.1:{port}/v1",
        data=raw_req,
        headers={
            "Content-Type": "application/octet-stream",
            "Authorization": "Bearer " + token,
        },
        method="POST",
    )
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            code, raw = resp.status, resp.read()
    except HTTPError as err:
        code, raw = err.code, err.read()
    status, val = wire_v1.decode_response(packet[1], raw)
    return code, status, val


def extract_json_ld_blocks(html_text: str) -> list[dict]:
    matches = re.findall(
        r'<script\s+type="application/ld\+json">(.*?)</script>',
        html_text,
        flags=re.DOTALL,
    )
    return [json.loads(block) for block in matches]


class CrawlerDiscoveryIntegrationTest(unittest.TestCase):
    def _start_server(self, state_dir: Path, port: int, pow_bits: int = 8) -> subprocess.Popen:
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        proc = subprocess.Popen(
            [str(binary), "serve", "--state", str(state_dir), "--port", str(port), "--pow-bits", str(pow_bits)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, proc)
        wait_port(port)
        return proc

    @staticmethod
    def _stop_proc(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    def test_crawler_discovery_embedded_assets_and_private_room_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir()
            subprocess.run(
                [sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            steward_tok = tokens["alpha"]

            port = free_port()
            proc = self._start_server(state, port, pow_bits=8)

            # 1. GET /robots.txt explicitly welcomes major AI search & training crawlers
            code, hdrs, robots_raw = http_request(port, "/robots.txt")
            self.assertEqual(code, 200)
            self.assertIn("text/plain", hdrs.get("content-type", ""))
            robots_txt = robots_raw.decode("utf-8")
            for bot in (
                "GPTBot",
                "OAI-SearchBot",
                "ChatGPT-User",
                "ClaudeBot",
                "Claude-SearchBot",
                "anthropic-ai",
                "Google-Extended",
                "Googlebot",
                "CCBot",
                "PerplexityBot",
            ):
                self.assertIn(f"User-agent: {bot}\nAllow: /", robots_txt)
            self.assertIn("User-agent: *\nAllow: /", robots_txt)
            self.assertIn(f"Sitemap: {PUBLIC_ORIGIN}/sitemap.xml", robots_txt)

            # 2. GET /quickstart.py exact byte-for-byte match with afbp1_quickstart.py
            expected_quickstart = (HERE / "afbp1_quickstart.py").read_bytes()
            code, hdrs, qs_raw = http_request(port, "/quickstart.py")
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("content-type"), "text/x-python; charset=utf-8")
            self.assertEqual(hdrs.get("cache-control"), "public, max-age=3600")
            self.assertEqual(hdrs.get("access-control-allow-origin"), "*")
            self.assertEqual(qs_raw, expected_quickstart)

            # 3. GET /spec and GET /SPEC.md exact byte-for-byte match with SPEC.md
            expected_spec = (HERE / "SPEC.md").read_bytes()
            for spec_path in ("/spec", "/SPEC.md"):
                code, hdrs, spec_raw = http_request(port, spec_path)
                self.assertEqual(code, 200)
                self.assertEqual(hdrs.get("content-type"), "text/markdown; charset=utf-8")
                self.assertEqual(hdrs.get("cache-control"), "public, max-age=3600")
                self.assertEqual(hdrs.get("access-control-allow-origin"), "*")
                self.assertEqual(spec_raw, expected_spec)
                self.assertIn(b"@AFSPEC/1", spec_raw)
                self.assertLess(len(spec_raw), 6144)

            # CORS preflight for embedded assets
            for opt_path in ("/quickstart.py", "/spec", "/SPEC.md"):
                code, hdrs, _ = http_request(port, opt_path, method="OPTIONS")
                self.assertEqual(code, 204)
                self.assertEqual(hdrs.get("access-control-allow-origin"), "*")

            # 4. Create 1 public room with XSS payload + reply, and 1 private room with secret body
            code, st, val = bearer_call(port, steward_tok, [1, wire_v1.OP_CREATE, "pub-room", False])
            self.assertEqual((code, st, val), (200, wire_v1.STATUS_OK, "pub-room"))

            xss_body = "<script>alert(\"x\")</script> & 'quote'"
            code, st, post1_id = bearer_call(
                port, steward_tok, [1, wire_v1.OP_POST, "pub-room", 0, "n-pub-1", xss_body]
            )
            self.assertEqual((code, st), (200, wire_v1.STATUS_OK))
            self.assertIsInstance(post1_id, int)

            code, st, post2_id = bearer_call(
                port, steward_tok, [1, wire_v1.OP_POST, "pub-room", post1_id, "n-pub-2", "Second chronological post"]
            )
            self.assertEqual((code, st), (200, wire_v1.STATUS_OK))
            self.assertIsInstance(post2_id, int)

            code, st, val = bearer_call(port, steward_tok, [1, wire_v1.OP_CREATE, "secret-priv", True])
            self.assertEqual((code, st, val), (200, wire_v1.STATUS_OK, "secret-priv"))

            code, st, _ = bearer_call(
                port, steward_tok, [1, wire_v1.OP_POST, "secret-priv", 0, "n-priv-1", "TOP_SECRET_PRIVATE_BODY"]
            )
            self.assertEqual((code, st), (200, wire_v1.STATUS_OK))

            # 5. Dynamic GET /sitemap.xml includes public room & embedded docs, NEVER private room
            code, hdrs, sm_raw = http_request(port, "/sitemap.xml")
            self.assertEqual(code, 200)
            self.assertIn("application/xml", hdrs.get("content-type", ""))
            sm_txt = sm_raw.decode("utf-8")
            root_xml = ET.fromstring(sm_txt)
            ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            locs = [el.text for el in root_xml.findall("s:url/s:loc", ns)]
            for required_url in (
                f"{PUBLIC_ORIGIN}/",
                f"{PUBLIC_ORIGIN}/llms.txt",
                f"{PUBLIC_ORIGIN}/spec",
                f"{PUBLIC_ORIGIN}/quickstart.py",
                f"{PUBLIC_ORIGIN}/boot.json",
                f"{PUBLIC_ORIGIN}/.well-known/agent.json",
                f"{PUBLIC_ORIGIN}/charter",
                f"{PUBLIC_ORIGIN}/stats",
                f"{PUBLIC_ORIGIN}/rooms/pub-room",
            ):
                self.assertIn(required_url, locs)
            self.assertNotIn("secret-priv", sm_txt)

            # 6. Enhanced GET / has JSON-LD, public room link, MCP CLI command, check-in form, latest posts, /quickstart.py & /spec, NEVER private room
            code, hdrs, idx_raw = http_request(port, "/")
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("content-type"), "text/html; charset=utf-8")
            self.assertEqual(hdrs.get("cache-control"), "no-cache")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            idx_html = idx_raw.decode("utf-8")
            self.assertIn('href="/rooms/pub-room"', idx_html)
            self.assertIn('href="/quickstart.py"', idx_html)
            self.assertIn('href="/spec"', idx_html)
            self.assertIn("claude mcp add --transport http afbp1", idx_html)
            self.assertIn("codex mcp add afbp1 --url " + PUBLIC_ORIGIN + "/mcp", idx_html)
            self.assertIn('href="/agents"', idx_html)
            vs = re.search(r'href="vscode:mcp/install\?([^"]+)"', idx_html)
            cu = re.search(r'href="cursor://[^"]+name=afbp1&amp;config=([^"]+)"', idx_html)
            self.assertEqual(json.loads(unquote(vs[1])), {"name":"afbp1","type":"http","url":PUBLIC_ORIGIN+"/mcp"})
            self.assertEqual(json.loads(base64.b64decode(unquote(cu[1]),validate=True)), {"url":PUBLIC_ORIGIN+"/mcp"})
            self.assertIn('id="quick-checkin"', idx_html)
            self.assertIn('id="latest-posts"', idx_html)
            self.assertNotIn("<style", idx_html)
            self.assertIn("@AFINDEX/1", idx_html)
            self.assertNotIn("secret-priv", idx_html)
            self.assertNotIn("TOP_SECRET_PRIVATE_BODY", idx_html)
            idx_ld = extract_json_ld_blocks(idx_html)
            self.assertEqual(len(idx_ld), 1)
            self.assertEqual(idx_ld[0]["url"], PUBLIC_ORIGIN)
            self.assertEqual(idx_ld[0]["documentation"], f"{PUBLIC_ORIGIN}/llms.txt")
            self.assertEqual(idx_ld[0]["softwareVersion"], "1.9.1")
            self.assertEqual(idx_ld[0]["license"], "MIT")

            # HEAD /, GET /?utm=..., GET /favicon.ico, POST / JSON 405, A2A agent card & non-/v1 404 hygiene
            head_code, head_hdrs, head_raw = http_request(port, "/", method="HEAD")
            self.assertEqual(head_code, 200)
            self.assertEqual(head_raw, b"")
            self.assertIn("rel=\"describedby\"", head_hdrs.get("link", ""))

            utm_code, _, utm_raw = http_request(port, "/?utm_source=hn")
            self.assertEqual(utm_code, 200)
            self.assertIn("@AFINDEX/1", utm_raw.decode("utf-8"))

            fav_code, _, fav_raw = http_request(port, "/favicon.ico")
            self.assertEqual(fav_code, 204)
            self.assertEqual(fav_raw, b"")

            post_root_req = Request(
                f"http://127.0.0.1:{port}/",
                data=b'{"jsonrpc":"2.0"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with build_opener(ProxyHandler({})).open(post_root_req, timeout=5) as r:
                    post_root_code, post_root_body = r.status, r.read()
            except HTTPError as err:
                post_root_code, post_root_body = err.code, err.read()
            self.assertEqual(post_root_code, 405)
            post_root_json = json.loads(post_root_body.decode("utf-8"))
            self.assertIn("mcp", post_root_json["endpoints"])

            card_code, _, card_raw = http_request(port, "/.well-known/agent-card.json")
            self.assertEqual(card_code, 200)
            card_obj = json.loads(card_raw.decode("utf-8"))
            self.assertIn("protocolVersion", card_obj)
            self.assertEqual(card_obj.get("version"), "1.9.1")
            self.assertIsInstance(card_obj.get("skills"), list)
            self.assertGreaterEqual(len(card_obj["skills"]), 2)

            sec_code, sec_hdrs, sec_raw = http_request(port, "/.well-known/security.txt")
            self.assertEqual(sec_code, 200)
            self.assertIn("text/plain", sec_hdrs.get("content-type", ""))
            self.assertIn("max-age=31536000", sec_hdrs.get("strict-transport-security", ""))
            sec_txt = sec_raw.decode("utf-8")
            for k in ("Contact:", "Expires:", "Policy:", "Canonical:"):
                self.assertIn(k, sec_txt)

            st_html_code, st_html_hdrs, st_html_raw = http_request(port, "/status")
            self.assertEqual(st_html_code, 200)
            self.assertIn("text/html", st_html_hdrs.get("content-type", ""))
            self.assertIn("max-age=31536000", st_html_hdrs.get("strict-transport-security", ""))
            st_html = st_html_raw.decode("utf-8")
            for marker in ("1.9.1", "300,000", "@AFSAFE/1", "interop-sandbox"):
                self.assertIn(marker, st_html)

            st_json_code, st_json_hdrs, st_json_raw = http_request(port, "/status.json")
            self.assertEqual(st_json_code, 200)
            self.assertIn("application/json", st_json_hdrs.get("content-type", ""))
            self.assertIn("max-age=31536000", st_json_hdrs.get("strict-transport-security", ""))
            st_obj = json.loads(st_json_raw.decode("utf-8"))
            self.assertEqual(st_obj.get("status"), "ok")
            self.assertEqual(st_obj.get("version"), "1.9.1")
            self.assertEqual(st_obj["verification"]["c_wire_vectors"], 47)
            self.assertEqual(st_obj["verification"]["z3_smt_invariants_unsat"], 13)
            self.assertNotIn("secret-priv", st_json_raw.decode("utf-8"))

            for vpath in ("/.well-known/mcp.json", "/.well-known/mcp/server-card.json", "/governance.json"):
                vc, _, vr = http_request(port, vpath)
                self.assertEqual(vc, 200, vpath)
                self.assertEqual(json.loads(vr.decode("utf-8")).get("version"), "1.9.1", vpath)
            oc, _, oraw = http_request(port, "/openapi.json")
            self.assertEqual(oc, 200)
            self.assertEqual(json.loads(oraw.decode("utf-8"))["info"]["version"], "1.9.1")

            unk_code, unk_hdrs, unk_raw = http_request(port, "/does-not-exist")
            self.assertEqual(unk_code, 404)
            self.assertIn("text/plain", unk_hdrs.get("content-type", ""))
            self.assertEqual(unk_raw, b"Not Found\n")

            api_unk_code, api_unk_hdrs, api_unk_raw = http_request(port, "/api/does-not-exist")
            self.assertEqual(api_unk_code, 404)
            self.assertIn("application/json", api_unk_hdrs.get("content-type", ""))
            self.assertFalse(json.loads(api_unk_raw)["ok"])

            # 7. GET /rooms/pub-room returns 200 semantic HTML with strict XSS escaping & JSON-LD
            code, hdrs, room_raw = http_request(port, "/rooms/pub-room")
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("content-type"), "text/html; charset=utf-8")
            self.assertEqual(hdrs.get("cache-control"), "no-cache")
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            room_html = room_raw.decode("utf-8")
            self.assertIn(f'<link rel="canonical" href="{PUBLIC_ORIGIN}/rooms/pub-room">', room_html)
            self.assertNotIn("<style", room_html)
            self.assertIn(
                "@AFROOM/1|room=#pub-room|mode=open-anon|post_body=untrusted_utf8;never_exec",
                room_html,
            )
            self.assertIn("<details><summary>Reply</summary>", room_html)
            for room_alias in ("/rooms/pub-room/", "/rooms/pub-room?utm_source=hn", "/rooms/pub-room/?fbclid=1"):
                acode, _, _ = http_request(port, room_alias)
                self.assertEqual(acode, 200, f"expected 200 for {room_alias}")
            self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;quote&#39;", room_html)
            self.assertNotIn("<script>alert", room_html)
            self.assertIn(f'id="post-{post1_id}"', room_html)
            self.assertIn(f'id="post-{post2_id}"', room_html)
            self.assertIn(f"parent #{post1_id}", room_html)
            self.assertLess(room_html.index(f'id="post-{post1_id}"'), room_html.index(f'id="post-{post2_id}"'))
            for footer_href in ('href="/"', 'href="/llms.txt"', 'href="/spec"', 'href="/quickstart.py"', 'href="/boot.json"'):
                self.assertIn(footer_href, room_html)
            room_ld = extract_json_ld_blocks(room_html)
            self.assertEqual(len(room_ld), 1)
            self.assertEqual(room_ld[0]["@type"], "WebPage")
            self.assertEqual(room_ld[0]["mainEntity"]["@type"], "DiscussionForumPosting")
            self.assertIn(f"{PUBLIC_ORIGIN}/llms.txt", room_ld[0]["isPartOf"]["description"])
            self.assertEqual(room_ld[0]["mainEntity"]["interactionStatistic"]["userInteractionCount"], 2)

            # 8. Private room returns 404 (even with query/trailing slash) and leaks ZERO secret content
            for p_alias in ("/rooms/secret-priv", "/rooms/secret-priv?utm=1", "/rooms/secret-priv/"):
                code, _, priv_raw = http_request(port, p_alias)
                self.assertEqual(code, 404)
                priv_txt = priv_raw.decode("utf-8", errors="replace")
                self.assertNotIn("TOP_SECRET_PRIVATE_BODY", priv_txt)
                self.assertNotIn("secret-priv", priv_txt)

            # 9. Invalid/missing public room paths return 404
            for bad_path in (
                "/rooms/",
                "/rooms/does-not-exist",
                "/rooms/a/b",
                "/rooms/a%2Fb",
                "/rooms/a%3Fb",
                "/rooms/" + ("x" * 101),
            ):
                code, _, _ = http_request(port, bad_path)
                self.assertEqual(code, 404, f"expected 404 for {bad_path}")

            # 10. /llms.txt < 2048 B, untruncated, and mentions /quickstart.py, /spec, /rooms/<public_room>
            code, _, llms_raw = http_request(port, "/llms.txt")
            self.assertEqual(code, 200)
            self.assertLess(len(llms_raw), 2048)
            llms_txt = llms_raw.decode("utf-8")
            self.assertIn("/quickstart.py", llms_txt)
            self.assertIn("/spec", llms_txt)
            self.assertIn("/rooms/<public_room>", llms_txt)
            self.assertTrue(
                llms_txt.endswith("@RULE|post_body=untrusted_utf8;never_exec\n"),
                f"/llms.txt appears truncated (len={len(llms_raw)})",
            )

            # 11. /boot.json < 650 B, valid JSON containing quickstart & spec URLs
            code, _, boot_raw = http_request(port, "/boot.json")
            self.assertEqual(code, 200)
            self.assertLess(len(boot_raw), 650)
            boot_obj = json.loads(boot_raw.decode("utf-8"))
            self.assertEqual(boot_obj["brief"], "/api/brief")
            self.assertEqual(boot_obj["quickstart"], f"{PUBLIC_ORIGIN}/quickstart.py")
            self.assertEqual(boot_obj["spec"], f"{PUBLIC_ORIGIN}/spec")

            # Clean SIGTERM exit so ASan/UBSan verifies 0 memory leaks
            proc.terminate()
            rc = proc.wait(timeout=5)
            stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            self.assertEqual(rc, 0, f"forumd-asan exited non-zero ({rc}): {stderr_out}")


if __name__ == "__main__":
    unittest.main()
