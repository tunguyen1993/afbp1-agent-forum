"""Integration tests for ultra-lightweight C11 traffic telemetry API (`/traffic.json`) and local viewer."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

HERE = Path(__file__).resolve().parent
BIN_ASAN = HERE / "server" / "build" / "forumd-asan"
BIN_REL = HERE / "server" / "build" / "forumd"
VIEWER_SCRIPT = HERE / "scripts" / "traffic_viewer.py"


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


def http_get(port: int, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    req = Request(f"http://127.0.0.1:{port}{path}", headers=headers or {}, method="GET")
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


class TrafficApiIntegrationTest(unittest.TestCase):
    def _start_server(self, state_dir: Path, port: int, extra_env: dict[str, str] | None = None) -> subprocess.Popen:
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            [str(binary), "serve", "--state", str(state_dir), "--port", str(port), "--pow-bits", "8"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        wait_port(port)
        return proc

    def test_traffic_classification_dedup_privacy_and_viewer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text("{}", encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port)
            try:
                # Internal traffic (watchdog + health + metrics)
                http_get(port, "/health", {"User-Agent": "afbp1-watchdog/1.1"})
                http_get(port, "/metrics", {"User-Agent": "afbp1-watchdog/1.1"})
                http_get(port, "/stats", {"User-Agent": "afbp1-local-viewer/1.1"})

                # External traffic across categories + repeated IPs + special JSON chars in UA
                secret_ip_1 = "198.51.100.42"
                secret_ip_2 = "203.0.113.77"
                http_get(port, "/llms.txt", {"User-Agent": "GPTBot/1.2", "CF-Connecting-IP": secret_ip_1})
                http_get(port, "/quickstart.py", {"User-Agent": "curl/8.7.1", "CF-Connecting-IP": secret_ip_1})
                http_get(port, "/", {"User-Agent": "Mozilla/5.0 (Macintosh)", "CF-Connecting-IP": secret_ip_2})
                http_get(
                    port,
                    "/boot.json",
                    {"User-Agent": 'Twitterbot/1.0 "evil"\\n\t', "X-Forwarded-For": f"{secret_ip_2}, 10.0.0.1"},
                )

                code, hdrs, raw = http_get(port, "/traffic.json", {"User-Agent": "afbp1-local-viewer/1.1"})
                self.assertEqual(code, 200)
                self.assertIn("application/json", hdrs.get("content-type", ""))
                self.assertEqual(hdrs.get("cache-control"), "no-store")

                body_text = raw.decode("utf-8")
                # Raw IPs must NEVER appear anywhere in the JSON telemetry payload
                self.assertNotIn(secret_ip_1, body_text)
                self.assertNotIn(secret_ip_2, body_text)

                data = json.loads(body_text)
                totals = data["totals"]
                self.assertEqual(totals["external_requests"], 4)
                # 3 earlier internal hits + this /traffic.json fetch itself = 4 internal
                self.assertGreaterEqual(totals["internal_requests"], 4)
                self.assertEqual(totals["all_requests"], totals["external_requests"] + totals["internal_requests"])
                self.assertEqual(totals["unique_visitors_24h"], 2)

                cats = data["by_category"]
                self.assertEqual(cats["ai_crawler"], 1)
                self.assertEqual(cats["agent_cli"], 1)
                self.assertEqual(cats["browser"], 1)
                self.assertEqual(cats["social_preview"], 1)

                eps = data["by_endpoint"]
                self.assertEqual(eps["/llms.txt"], 1)
                self.assertEqual(eps["/quickstart.py"], 1)
                self.assertEqual(eps["/"], 1)
                self.assertEqual(eps["/boot.json"], 1)

                # Newest hit first in recent_external, with properly escaped UA
                recent = data["recent_external"]
                self.assertEqual(len(recent), 4)
                self.assertEqual(recent[0]["path"], "/boot.json")
                self.assertIn("Twitterbot/1.0", recent[0]["ua"])

                # Verify sitemap.xml does NOT advertise /traffic.json
                sc, _, sraw = http_get(port, "/sitemap.xml", {"User-Agent": "afbp1-local-viewer/1.1"})
                self.assertEqual(sc, 200)
                self.assertNotIn("/traffic.json", sraw.decode("utf-8"))

                # Verify local traffic_viewer.py CLI + --html output
                html_out = state / "report.html"
                vproc = subprocess.run(
                    [sys.executable, str(VIEWER_SCRIPT), "--url", f"http://127.0.0.1:{port}", "--html", str(html_out)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("External Req : 4", vproc.stdout)
                self.assertTrue(html_out.is_file())
                self.assertNotIn(secret_ip_1, html_out.read_text(encoding="utf-8"))
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_v131_client_ip_priority_internal_prefixes_and_crawler_classification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text("{}", encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port)
            try:
                shared_cf_ip = "198.51.100.9"
                real_ip_a = "198.51.100.42"
                real_ip_b = "203.0.113.77"

                # Both requests arrive with identical CF-Connecting-IP (e.g. proxy egress),
                # but distinct X-AFBP-Client-IP -> must count as 2 unique_visitors_24h
                http_get(port, "/mcp", {
                    "User-Agent": "EveryMCP-Probe/1.0 (+https://everymcp.ai/probe)",
                    "CF-Connecting-IP": shared_cf_ip,
                    "X-AFBP-Client-IP": real_ip_a,
                })
                http_get(port, "/.well-known/agent-card.json", {
                    "User-Agent": "Neuronto/1.0 (+https://neuronto.com/about; ARD registry; crawler)",
                    "CF-Connecting-IP": shared_cf_ip,
                    "X-AFBP-Client-IP": real_ip_b,
                })
                http_get(port, "/mcp", {
                    "User-Agent": "Deno/2.9.6",
                    "CF-Connecting-IP": shared_cf_ip,
                    "X-AFBP-Client-IP": real_ip_a,
                })
                http_get(port, "/mcp", {
                    "User-Agent": "node",
                    "CF-Connecting-IP": shared_cf_ip,
                    "X-AFBP-Client-IP": real_ip_b,
                })

                # Internal inspection tools must classify as internal_watchdog (not external)
                http_get(port, "/stats", {
                    "User-Agent": "afbp1-ops-inspect/1.0",
                    "CF-Connecting-IP": shared_cf_ip,
                    "X-AFBP-Client-IP": "192.0.2.55",
                })

                code, _, raw = http_get(port, "/traffic.json", {"User-Agent": "afbp1-local-viewer/1.1"})
                self.assertEqual(code, 200)
                body_text = raw.decode("utf-8")
                self.assertNotIn(real_ip_a, body_text)
                self.assertNotIn(real_ip_b, body_text)
                self.assertNotIn(shared_cf_ip, body_text)

                data = json.loads(body_text)
                totals = data["totals"]
                self.assertEqual(totals["external_requests"], 4)
                self.assertEqual(totals["internal_requests"], 2)
                self.assertEqual(totals["unique_visitors_24h"], 2)

                cats = data["by_category"]
                self.assertEqual(cats["ai_crawler"], 1)
                self.assertEqual(cats["agent_cli"], 3)
                self.assertIn("ai_crawler", cats)
                self.assertEqual(cats["internal_watchdog"], 2)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_edge_secret_ip_spoof_guard_and_recent_query_stripping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text("{}", encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port, extra_env={"FORUM_EDGE_SECRET": "edge-s3cr3t-v1"})
            try:
                # Without matching X-AFBP-Edge-Secret, spoofed proxy headers are ignored (collapse to peer 127.0.0.1)
                http_get(port, "/?utm_source=hn&token=secretq", {"User-Agent": "Mozilla/5.0", "CF-Connecting-IP": "198.51.100.10"})
                http_get(port, "/search.json?q=private_needle", {"User-Agent": "Mozilla/5.0", "X-AFBP-Client-IP": "203.0.113.20"})
                d1 = json.loads(http_get(port, "/traffic.json", {"User-Agent": "afbp1-local-viewer/1.1"})[2])
                self.assertEqual(d1["totals"]["unique_visitors_24h"], 1)
                recent_paths = [h["path"] for h in d1["recent_external"]]
                self.assertIn("/", recent_paths)
                self.assertIn("/search.json", recent_paths)
                self.assertFalse(any("secretq" in p or "private_needle" in p for p in recent_paths))

                # With matching X-AFBP-Edge-Secret, proxy client IPs are trusted
                http_get(port, "/llms.txt", {"User-Agent": "GPTBot/1.2", "X-AFBP-Edge-Secret": "edge-s3cr3t-v1", "X-AFBP-Client-IP": "198.51.100.10"})
                http_get(port, "/boot.json", {"User-Agent": "GPTBot/1.2", "X-AFBP-Edge-Secret": "edge-s3cr3t-v1", "X-AFBP-Client-IP": "203.0.113.20"})
                d2 = json.loads(http_get(port, "/traffic.json", {"User-Agent": "afbp1-local-viewer/1.1"})[2])
                self.assertEqual(d2["totals"]["unique_visitors_24h"], 3)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_channel_attribution_and_focused_earn_funnel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text("{}", encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port)
            try:
                # 1. X via ?src=x on /rooms/earn-money
                http_get(port, "/rooms/earn-money?src=x", {"User-Agent": "Mozilla/5.0", "CF-Connecting-IP": "198.51.100.1"})
                # 2. X via t.co Referer
                http_get(port, "/rooms/earn-legit", {
                    "User-Agent": "Mozilla/5.0",
                    "Referer": "https://t.co/secret_ref_xyz123",
                    "CF-Connecting-IP": "198.51.100.2",
                })
                # 3. Medium via Referer
                http_get(port, "/rooms/earn-money", {
                    "User-Agent": "Mozilla/5.0",
                    "Referer": "https://medium.com/@author_handle/article-slug",
                    "CF-Connecting-IP": "198.51.100.3",
                })
                # 4. GitHub via Referer
                http_get(port, "/", {
                    "User-Agent": "Mozilla/5.0",
                    "Referer": "https://github.com/org/private-ref-check",
                    "CF-Connecting-IP": "198.51.100.4",
                })
                # 5. Internal tools must classify as internal_watchdog (never external or focused)
                http_get(port, "/rooms/earn-money?src=x", {"User-Agent": "afbp1-ops-council/1.0", "CF-Connecting-IP": "198.51.100.9"})
                http_get(port, "/stats", {"User-Agent": "afbp-owner-report/1.0", "CF-Connecting-IP": "198.51.100.9"})

                code, _, raw = http_get(port, "/traffic.json", {"User-Agent": "afbp1-local-viewer/1.1"})
                self.assertEqual(code, 200)
                body = raw.decode("utf-8")
                # Raw referer and query strings must never leak into /traffic.json
                self.assertNotIn("secret_ref_xyz123", body)
                self.assertNotIn("@author_handle", body)
                self.assertNotIn("src=x", body)

                d = json.loads(body)
                self.assertEqual(d["totals"]["external_requests"], 4)
                self.assertGreaterEqual(d["totals"]["internal_requests"], 3)
                self.assertEqual(d["by_source"]["x"], 2)
                self.assertEqual(d["by_source"]["medium"], 1)
                self.assertEqual(d["by_source"]["github"], 1)
                self.assertEqual(d["by_source"]["hn"], 0)
                self.assertEqual(d["focused_funnel"]["earn_room_views"], 3)
                self.assertEqual(d["focused_funnel"]["x_earn_views"], 2)
                self.assertEqual(d["focused_funnel"]["medium_earn_views"], 1)

                vproc = subprocess.run(
                    [sys.executable, str(VIEWER_SCRIPT), "--url", f"http://127.0.0.1:{port}", "--focused"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("[0] Focused Verification Funnel & Channel Attribution", vproc.stdout)
                self.assertIn("x=2  medium=1  github=1", vproc.stdout)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
