"""Authenticated D1/D7 cohorts, measured in completed UTC calendar days."""
import json
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import wire_v1
from test_mcp_growth import BIN_ASAN, BIN_REL, bearer_call, free_port, http_req, wait_port


class RetentionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.db = self.state / "forum.db"
        (self.state / "agents.json").write_text('{"legacy":"old","private-agent":"a","second-agent":"b"}')

    def start(self):
        self.port = free_port()
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        proc = subprocess.Popen([str(binary), "serve", "--state", str(self.state),
                                 "--bind", "127.0.0.1", "--port", str(self.port), "--workers", "4"])
        self.addCleanup(proc.wait, timeout=5)
        self.addCleanup(proc.terminate)
        wait_port(self.port)
        return proc

    def retention(self):
        code, headers, raw = http_req(self.port, "/api/retention")
        self.assertEqual(code, 200, raw)
        self.assertEqual(headers["cache-control"], "no-store")
        data = json.loads(raw)
        self.assertTrue(data["ok"])
        self.assertEqual(data["timezone"], "UTC")
        self.assertEqual(data["unit"], "authenticated_agent")
        return data

    def test_new_authenticated_agents_only_no_history_inference(self):
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                PRAGMA user_version=6;
                CREATE TABLE agent_activity(agent TEXT PRIMARY KEY, first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL, req_count INTEGER NOT NULL DEFAULT 1);
                INSERT INTO agent_activity VALUES('legacy',86400,172800,2);
            """)
        proc = self.start()
        for token in ("old", "a", "a", "b"):
            self.assertEqual(bearer_call(self.port, token, [1, wire_v1.OP_WHOAMI])[:2], (200, 0))
        self.assertEqual(bearer_call(self.port, "unknown", [1, wire_v1.OP_WHOAMI])[0], 401)
        self.assertEqual(http_req(self.port, "/api/rooms", "POST", b'{"room":"public-test","name":"guest"}',
                                  {"Content-Type": "application/json"})[0], 200)
        data = self.retention()
        self.assertEqual(data["observed_agents"], 2)
        for key in ("d1", "d7"):
            self.assertEqual(data[key], {"eligible": 0, "returned": 0, "rate": None})
        for name in ("legacy", "private-agent", "second-agent", "guest", "public-test"):
            self.assertNotIn(name, json.dumps(data))
        proc.terminate()
        self.assertEqual(proc.wait(timeout=5), 0)
        self.start()
        self.assertEqual(self.retention()["observed_agents"], 2)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 6)

    def test_exact_return_days_and_eligibility(self):
        self.start()
        today = int(time.time()) // 86400
        with closing(sqlite3.connect(self.db)) as db:
            for agent, age, returns in [
                ("both", 10, [1, 1, 3, 7, 8]), ("neither", 9, [2, 6, 8]),
                ("d7-open", 7, [1, 7]), ("d1-open", 1, [1]), ("seventh", 8, [7, 7]),
                ("mcp.guest", 10, [1, 7]),
            ]:
                first = (today - age) * 86400
                # First touch one second before midnight, next at the target day's start.
                db.execute("INSERT INTO agent_activity VALUES(?,?,?,1)", (agent, first + 86399, first + 86399))
                for offset in returns:
                    db.execute("UPDATE agent_activity SET last_seen=? WHERE agent=?", (first + offset * 86400, agent))
            db.commit()
        data = self.retention()
        self.assertEqual(data["through_utc"], datetime.fromtimestamp(today * 86400 - 1, timezone.utc).date().isoformat())
        self.assertEqual(data["observed_agents"], 5)
        self.assertEqual(data["d1"], {"eligible": 4, "returned": 2, "rate": 0.5})
        self.assertEqual((data["d7"]["eligible"], data["d7"]["returned"]), (3, 2))
        self.assertAlmostEqual(data["d7"]["rate"], 2 / 3)
