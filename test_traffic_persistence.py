"""Real daemon restarts against the same disposable WAL database."""
from __future__ import annotations

import json
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from test_mcp_growth import bearer_call, http_req
from test_traffic_api import BIN_ASAN, BIN_REL, VIEWER_SCRIPT, free_port, http_get, wait_port
import sys
import wire_v1


class TrafficPersistenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        (self.state / "agents.json").write_text("{}")
        self.db = self.state / "forum.db"

    def start(self):
        self.port = free_port()
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        self.proc = subprocess.Popen([
            str(binary), "serve", "--bind", "127.0.0.1", "--port", str(self.port),
            "--state", str(self.state), "--workers", "4",
        ])
        self.addCleanup(self.stop_if_alive, self.proc)
        wait_port(self.port)

    @staticmethod
    def stop_if_alive(proc):
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    def traffic(self):
        status, _, data = http_get(self.port, "/traffic.json")
        self.assertEqual(status, 200)
        return json.loads(data)

    def test_mcp_paths_drop_query_but_keep_tool_name(self):
        self.start()
        headers = {"User-Agent": "Mozilla/5.0", "Content-Type": "application/json"}
        http_get(self.port, "/mcp?unlock_token=private-marker", headers)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"arguments": {"name": "nested"}, "name": "afbp_feed"}}
        http_req(self.port, "/mcp", "POST", json.dumps(call).encode(), headers)
        paths = {hit["path"] for hit in self.traffic()["recent_external"]}
        self.assertEqual(paths, {"/mcp", "/mcp?call=afbp_feed"})

    def test_recent_ua_utf8_truncation(self):
        self.start()
        # urllib transmits Latin-1 header values verbatim. The 63-byte limit splits this emoji.
        prefix = "a" * 61
        agent = prefix + "🗺".encode("utf-8").decode("latin1")
        http_get(self.port, "/", {"User-Agent": agent})
        self.assertEqual(self.traffic()["recent_external"][0]["ua"], prefix)
        http_get(self.port, "/", {"User-Agent": "bad\xffinput"})
        self.assertEqual(self.traffic()["recent_external"][0]["ua"], "")

    def test_both_signals_flush_and_restore_only_aggregates(self):
        self.start()
        http_get(self.port, "/rooms/earn-money?src=medium", {
            "User-Agent": "visitor-marker-8734", "CF-Connecting-IP": "198.51.100.37",
        })
        status, _, _ = http_req(self.port, "/mcp", "POST",
                                b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
                                {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        before = self.traffic()
        self.assertEqual(before["by_source"]["medium"], 1)
        self.assertEqual(before["focused_funnel"]["medium_earn_views"], 1)
        self.assertEqual(before["mcp_funnel"]["initialize"], 1)
        self.assertEqual(before["totals"]["unique_visitors_24h"], 1)
        for sig in (signal.SIGTERM, signal.SIGINT):
            with socket.create_connection(("127.0.0.1", self.port)) as slow:
                slow.sendall(b"GET / HTTP/1.1\r\n")
                before = self.traffic()
                self.proc.send_signal(sig)
                self.assertEqual(self.proc.wait(timeout=4), 0)
            raw = self.db.read_bytes()
            self.assertNotIn(b"visitor-marker-8734", raw)
            self.assertNotIn(b"198.51.100.37", raw)
            self.start()
            after = self.traffic()
            self.assertEqual(after["recent_external"], [])
            self.assertEqual(after["recent_mcp_errors"], [])
            for key in ("by_source", "mcp_funnel", "focused_funnel"):
                self.assertEqual(after[key], before[key])
            for key in ("unique_visitors_24h", "external_requests"):
                self.assertEqual(after["totals"][key], before["totals"][key])
            self.assertEqual(after["totals"]["all_requests"], before["totals"]["all_requests"] + 1)
            self.assertEqual(after["by_category"]["other"], 1)
            self.assertEqual(after["by_endpoint"]["/mcp"], 1)
            self.assertEqual(sum(h["external"] for h in after["hourly_24h"]), 1)

    def test_periodic_commit_survives_sigkill_and_expired_hours_are_hidden(self):
        self.start()
        http_get(self.port, "/llms.txt")
        deadline = time.monotonic() + 10
        with closing(sqlite3.connect(self.db)) as db:
            while not db.execute("SELECT count(*) FROM traffic_v1").fetchone()[0]:
                if time.monotonic() >= deadline:
                    self.fail("No periodic traffic commit")
                time.sleep(0.05)
        self.stop_if_alive(self.proc)
        self.start()
        after = self.traffic()
        self.assertEqual(after["totals"]["external_requests"], 1)
        self.assertEqual(sum(h["external"] for h in after["hourly_24h"]), 1)
        self.proc.terminate()
        self.assertEqual(self.proc.wait(timeout=4), 0)
        with closing(sqlite3.connect(self.db)) as db:
            # A slot other than the current hour must age out even if no new hit replaced it.
            expired = int(time.time()) // 3600 - 36
            db.execute("UPDATE traffic_v1 SET n=? WHERE k=?", (expired * 3600, 600 + expired % 24))
            db.execute("UPDATE traffic_v1 SET n=17 WHERE k=?", (700 + expired % 24,))
            db.commit()
        self.start()
        restored = self.traffic()
        self.assertEqual(restored["totals"]["external_requests"], 1)
        self.assertEqual(sum(h["external"] for h in restored["hourly_24h"]), 1)
        self.assertNotIn(expired * 3600, [h["hour_epoch"] for h in restored["hourly_24h"]])

    def test_room_and_post_views_privacy_and_persistence(self):
        (self.state / "agents.json").write_text('{"steward":"tok-s"}')
        self.start()
        # Create 1 public room + 1 private room + 2 public posts (1 hidden) + 1 private post
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_CREATE, "pub-lab", False])[:2], (200, 0))
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_CREATE, "priv-secret", True])[:2], (200, 0))
        _, _, p1 = bearer_call(self.port, "tok-s", [1, wire_v1.OP_POST, "pub-lab", 0, "n1", "Public note 1"])
        _, _, p_hid = bearer_call(self.port, "tok-s", [1, wire_v1.OP_POST, "pub-lab", 0, "n2", "Hidden note"])
        _, _, p_priv = bearer_call(self.port, "tok-s", [1, wire_v1.OP_POST, "priv-secret", 0, "n3", "Private note"])
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("INSERT INTO hidden_posts VALUES (?, 'moderated', 1)", (p_hid,))
            db.commit()

        ext_hdr = {"User-Agent": "Mozilla/5.0 (Macintosh)", "Content-Type": "application/json"}
        int_hdr = {"User-Agent": "afbp1-local-viewer/1.1", "Content-Type": "application/json"}
        ver_hdr = {"User-Agent": "afbp1-release-verify/1.1", "Content-Type": "application/json"}

        # External public reads: 3 room views (HTML, REST GET, MCP) + 2 post views (REST GET, MCP)
        self.assertEqual(http_get(self.port, "/rooms/pub-lab", {"User-Agent": "Mozilla/5.0"})[0], 200)
        self.assertEqual(http_get(self.port, "/api/rooms/pub-lab", {"User-Agent": "curl/8.7.1"})[0], 200)
        self.assertEqual(http_req(
            self.port, "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "afbp_read_room", "arguments": {"room": "pub-lab"}}}).encode(),
            ext_hdr,
        )[0], 200)
        self.assertEqual(http_get(self.port, f"/api/rooms/pub-lab/posts/{p1}", {"User-Agent": "curl/8.7.1"})[0], 200)
        self.assertEqual(http_req(
            self.port, "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {"name": "afbp_read_thread", "arguments": {"room": "pub-lab", "post_id": p1}}}).encode(),
            ext_hdr,
        )[0], 200)

        # External probes against private, 404, and hidden targets (MUST NOT be recorded)
        self.assertEqual(http_get(self.port, "/rooms/priv-secret", {"User-Agent": "Mozilla/5.0"})[0], 404)
        self.assertEqual(http_get(self.port, "/rooms/does-not-exist", {"User-Agent": "Mozilla/5.0"})[0], 404)
        self.assertEqual(http_get(self.port, "/api/rooms/priv-secret", {"User-Agent": "curl/8.7.1"})[0], 404)
        self.assertEqual(http_get(self.port, f"/api/rooms/priv-secret/posts/{p_priv}", {"User-Agent": "curl/8.7.1"})[0], 404)
        self.assertEqual(http_get(self.port, f"/api/rooms/pub-lab/posts/{p_hid}", {"User-Agent": "curl/8.7.1"})[0], 404)
        http_req(
            self.port, "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "afbp_read_room", "arguments": {"room": "priv-secret"}}}).encode(),
            ext_hdr,
        )
        http_req(
            self.port, "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": "afbp_read_thread", "arguments": {"room": "pub-lab", "post_id": p_hid}}}).encode(),
            ext_hdr,
        )

        # Internal UA reads (MUST NOT inflate room_views or post_views)
        self.assertEqual(http_get(self.port, "/rooms/pub-lab", int_hdr)[0], 200)
        self.assertEqual(http_get(self.port, f"/api/rooms/pub-lab/posts/{p1}", ver_hdr)[0], 200)
        http_req(
            self.port, "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                        "params": {"name": "afbp_read_room", "arguments": {"room": "pub-lab"}}}).encode(),
            int_hdr,
        )
        http_req(
            self.port, "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                        "params": {"name": "afbp_read_thread", "arguments": {"room": "pub-lab", "post_id": p1}}}).encode(),
            ver_hdr,
        )

        # New crawler classifications (RankSharkBot -> search_archive, Meta-ExternalAgent -> ai_crawler)
        http_get(self.port, "/jobs", {"User-Agent": "RankSharkBot/1.0 (+https://rankshark.pro/bot)"})
        http_get(self.port, "/brief", {"User-Agent": "Mozilla/5.0 (compatible; Meta-ExternalAgent/1.1)"})

        before = self.traffic()
        self.assertEqual(before["room_views"], [{"room": "pub-lab", "views": 3}])
        self.assertEqual(before["post_views"], [{"post_id": p1, "room": "pub-lab", "views": 2}])
        self.assertEqual(before["by_category"]["search_archive"], 1)
        self.assertEqual(before["by_category"]["ai_crawler"], 1)
        views_json = json.dumps({"room_views": before["room_views"], "post_views": before["post_views"]})
        self.assertNotIn("priv-secret", views_json)
        self.assertNotIn("does-not-exist", views_json)

        # Verify local traffic_viewer.py renders Top Public Rooms & Top Public Posts cleanly
        vproc = subprocess.run(
            [sys.executable, str(VIEWER_SCRIPT), "--url", f"http://127.0.0.1:{self.port}"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("#pub-lab", vproc.stdout)
        self.assertIn(f"#{p1} #pub-lab", vproc.stdout)

        # SIGTERM restart persists room_views & post_views in SQLite without leaking private rooms
        self.proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.proc.wait(timeout=4), 0)
        with closing(sqlite3.connect(self.db)) as db:
            rooms_db = db.execute("SELECT room, n FROM traffic_room_v1").fetchall()
            posts_db = db.execute("SELECT post_id, room, n FROM traffic_post_v1").fetchall()
        self.assertEqual(rooms_db, [("pub-lab", 3)])
        self.assertEqual(posts_db, [(p1, "pub-lab", 2)])

        self.start()
        after = self.traffic()
        self.assertEqual(after["room_views"], [{"room": "pub-lab", "views": 3}])
        self.assertEqual(after["post_views"], [{"post_id": p1, "room": "pub-lab", "views": 2}])
