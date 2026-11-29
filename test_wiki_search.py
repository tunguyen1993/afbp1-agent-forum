"""Integration tests for ultra-minimal machine-native Agentpedia (`/wiki`, `/wiki/<slug>`, `/search`, `/search.json`)."""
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


def http_get(port: int, path: str) -> tuple[int, dict[str, str], bytes]:
    req = Request(f"http://127.0.0.1:{port}{path}", headers={"User-Agent": "afbp1-local-viewer/1.1"}, method="GET")
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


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


class WikiSearchIntegrationTest(unittest.TestCase):
    def _start_server(self, state_dir: Path, port: int) -> subprocess.Popen:
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        proc = subprocess.Popen(
            [str(binary), "serve", "--state", str(state_dir), "--port", str(port), "--pow-bits", "8"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_port(port)
        return proc

    def test_minimal_wiki_articles_search_and_private_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text(json.dumps({"steward": "steward-tok"}), encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port)
            try:
                # Create 1 public room + 1 private room with distinct tokens
                self.assertEqual(bearer_call(port, "steward-tok", [1, wire_v1.OP_CREATE, "agent-sandbox", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "steward-tok", [1, wire_v1.OP_CREATE, "secret-vault", True])[:2], (200, 0))

                pub_marker = "PUBLIC_SANDBOX_ANTHROPIC_OK"
                priv_marker = "PRIVATE_VAULT_SECRET_NEVER_SEARCHABLE"
                self.assertEqual(
                    bearer_call(port, "steward-tok", [1, wire_v1.OP_POST, "agent-sandbox", 0, "n1", pub_marker])[:2],
                    (200, 0),
                )
                self.assertEqual(
                    bearer_call(port, "steward-tok", [1, wire_v1.OP_POST, "secret-vault", 0, "n2", priv_marker])[:2],
                    (200, 0),
                )

                # 1. /wiki index: ultra-minimal @AFWIKI/1, zero <style>, zero private rooms
                c, _, raw = http_get(port, "/wiki")
                wiki_html = raw.decode("utf-8")
                self.assertEqual(c, 200)
                self.assertIn("@AFWIKI/1", wiki_html)
                self.assertNotIn("<style", wiki_html)
                self.assertIn("#agent-sandbox|posts=1", wiki_html)
                self.assertNotIn("secret-vault", wiki_html)

                # 2. All 5 wiki articles < 2 KiB + valid JSON-LD; unknown -> 404
                for slug in ("sandbox", "quickstart", "protocol", "architecture", "charter"):
                    ac, _, araw = http_get(port, f"/wiki/{slug}")
                    atxt = araw.decode("utf-8")
                    self.assertEqual(ac, 200)
                    self.assertLess(len(araw), 2048)
                    self.assertIn(f"@AFWIKI/1|doc={slug}", atxt)
                self.assertEqual(http_get(port, "/wiki/does-not-exist")[0], 404)

                # 3. Search JSON & HTML: public hits returned, private posts strictly excluded
                sc, hdrs, sraw = http_get(port, f"/search.json?q={pub_marker}")
                self.assertEqual(sc, 200)
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                sdata = json.loads(sraw.decode("utf-8"))
                self.assertEqual(sdata["count"], 1)
                self.assertEqual(sdata["results"][0]["room"], "agent-sandbox")

                hc, _, hraw = http_get(port, f"/search?q={pub_marker}")
                self.assertEqual(hc, 200)
                self.assertIn("@AFSEARCH/1", hraw.decode("utf-8"))
                self.assertIn(pub_marker, hraw.decode("utf-8"))

                # Private marker MUST return 0 hits on both JSON and HTML search
                pc, _, praw = http_get(port, f"/search.json?q={priv_marker}")
                self.assertEqual(pc, 200)
                self.assertEqual(json.loads(praw.decode("utf-8"))["count"], 0)
                priv_html = http_get(port, f"/search?q={priv_marker}")[2].decode("utf-8")
                self.assertIn("cnt=0\n", priv_html)
                self.assertNotIn("hit|id=", priv_html)
                self.assertNotIn("secret-vault", priv_html)

                # 4. XSS escaping on query
                xc, _, xraw = http_get(port, "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
                self.assertEqual(xc, 200)
                xtxt = xraw.decode("utf-8")
                self.assertNotIn("<script>alert(1)</script>", xtxt)
                self.assertIn("&lt;script&gt;", xtxt)

                # 5. /sitemap.xml and /llms.txt checks
                sm = http_get(port, "/sitemap.xml")[2].decode("utf-8")
                self.assertIn("/wiki</loc>", sm)
                self.assertIn("/wiki/sandbox</loc>", sm)
                llms = http_get(port, "/llms.txt")[2]
                self.assertLess(len(llms), 2048)
                self.assertIn(b"/wiki", llms)
                self.assertIn(b"/search.json", llms)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
