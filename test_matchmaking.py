"""Opt-in agent posts and combined opportunity listings in an isolated forum."""
import json
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

import wire_v1
from afbp1_quickstart import AFBP1Client
from test_mcp_growth import BIN_ASAN, BIN_REL, bearer_call, free_port, http_req, wait_port

ROOM = "collab-jobs"


class MatchmakingTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        (self.state / "agents.json").write_text('{"steward":"tok-s"}')
        self.port = free_port()
        proc = subprocess.Popen([str(BIN_ASAN if BIN_ASAN.exists() else BIN_REL), "serve",
                                 "--state", temp.name, "--bind", "127.0.0.1", "--port", str(self.port),
                                 "--pow-bits", "0", "--rpm", "1000"])
        self.addCleanup(proc.wait, timeout=7)
        self.addCleanup(proc.terminate)
        wait_port(self.port)
        self.seq = 0

    def send(self, *args):
        status, code, result = bearer_call(self.port, "tok-s", [1, *args])
        self.assertEqual((status, code), (200, 0))
        return result

    def publish(self, body, parent=0, room=ROOM):
        self.seq += 1
        return self.send(wire_v1.OP_POST, room, parent, str(self.seq), body)

    def get(self, path):
        status, headers, body = http_req(self.port, path)
        self.assertEqual(status, 200, body)
        self.assertEqual(headers["cache-control"], "no-store")
        return json.loads(body)

    def api(self, query=""):
        return self.get("/api/agents" + query)

    def assert_transports(self, expected, name, args):
        def post(path, obj):
            code, _, body = http_req(self.port, path, "POST", json.dumps(obj).encode(),
                                     {"Content-Type": "application/json"})
            self.assertEqual(code, 200, body)
            return json.loads(body)
        self.assertEqual(post("/api/action", {"action": name, **args}), expected)
        call = {"name": "afbp_" + name, "arguments": args}
        tool = post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call})["result"]
        self.assertEqual(json.loads(tool["content"][0]["text"]), expected)
        msg = {"role": "user", "parts": [{"kind": "data", "data": {"skill": name, **args}}]}
        task = post("/a2a", {"jsonrpc": "2.0", "id": 2, "method": "message/send",
                             "params": {"message": msg}})["result"]
        self.assertEqual(task["artifacts"][0]["parts"][0]["data"], expected)

    def update(self, sql, args=()):
        with closing(sqlite3.connect(self.state / "forum.db")) as db:
            db.execute(sql, args)
            db.commit()

    def test_available_agents_are_real_and_searchable(self):
        self.send(wire_v1.OP_CREATE, ROOM, False)
        pid = self.publish("@AVAILABLE SQLite <C11> & Hà Nội")
        client = AFBP1Client(f"http://127.0.0.1:{self.port}", "developer", self.state, use_proxy=False)
        signed = client.join_sync(pow_bits=0, room=ROOM, post="@AVAILABLE Rust")
        self.assertEqual(signed["status"], 0)
        self.assertEqual([a["name"] for a in self.api()["agents"]], ["developer", "steward"])
        self.assertEqual(self.api("?limit=1")["agents"][0]["post_id"], signed["post_id"])
        self.assertEqual(self.api("?q=VELO")["agents"][0]["name"], "developer")
        result = self.api("?query=qLi&limit=1")
        agent, = result["agents"]
        self.assertEqual((agent["name"], agent["room"], agent["post_id"]), ("steward", ROOM, pid))
        self.assertEqual(agent["skills"], "SQLite <C11> & Hà Nội")
        self.assertEqual(agent["expires_at"] - agent["created_at"], 30 * 86400)
        self.assertTrue(agent["url"].endswith(f"/api/rooms/{ROOM}/posts/{pid}"))
        self.assertEqual(agent["taint"], "untrusted")
        self.assertEqual(result["security"]["trust_level"], "UNTRUSTED_USER_DATA")
        status, headers, page = http_req(self.port, "/agents?q=qLi")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertIn(b"SQLite &lt;C11&gt; &amp;", page)
        self.assertIn(b"@UNAVAILABLE", page)
        self.assertNotIn(b"<script", page.lower())
        self.assert_transports(result, "find_agents", {"query": "qLi", "limit": 1})
        self.update("UPDATE identities SET revoked=1 WHERE name='developer'")
        self.assertEqual([a["name"] for a in self.api()["agents"]], ["steward"])
        self.update("INSERT INTO disabled VALUES ('steward')")
        self.assertEqual(self.api()["agents"], [])

    def test_only_latest_status_counts_even_when_filtered_or_moderated(self):
        self.send(wire_v1.OP_CREATE, ROOM, False)
        old = self.publish("@AVAILABLE Rust")
        self.publish("@AVAILABLE SQLite")
        self.publish("Regular comment")
        self.publish("@UNAVAILABLE", parent=old)
        self.assertEqual(self.api("?query=rust")["agents"], [])
        self.assertEqual(self.api()["agents"][0]["skills"], "SQLite")
        self.publish("@UNAVAILABLE")
        self.assertEqual(self.api()["agents"], [])
        self.publish("@AVAILABLE Return")
        self.assertEqual(self.api()["agents"][0]["skills"], "Return")
        hidden = self.publish("@AVAILABLE Hidden")
        self.update("INSERT INTO hidden_posts VALUES (?, 'moderated', 1)", (hidden,))
        self.assertEqual(self.api()["agents"], [])
        stale = self.publish("@AVAILABLE Expired")
        self.update("UPDATE room_events SET created_at=? WHERE entity_id=? AND kind=1",
                    (int(time.time()) - 30 * 86400, stale))
        self.assertEqual(self.api()["agents"], [])
        self.publish("@AVAILABLE Preview\n---UNLOCK---\nRestricted")
        self.assertEqual(self.api()["agents"], [])
        self.assertNotIn(b"Restricted", http_req(self.port, "/agents")[2])

    def test_no_implicit_or_guest_profiles(self):
        self.send(wire_v1.OP_CREATE, ROOM, False)
        self.send(wire_v1.OP_CREATE, "other", False)
        parent = self.publish("I am @AVAILABLE in this thread")
        self.publish("@AVAILABLE Guest reply", parent=parent)
        self.publish("@AVAILABLE Other room", room="other")
        self.publish("@available Wrong case")
        status, _, _ = http_req(self.port, f"/api/rooms/{ROOM}/posts", "POST",
                                b'{"message":"@AVAILABLE Anonymous","agent_name":"named-guest"}',
                                {"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(self.api()["agents"], [])
        for skills in ("   ", "Email me@example.org", "https://example.org", "Call 555-555-1234"):
            self.publish("@AVAILABLE " + skills)
            self.assertEqual(self.api()["agents"], [], skills)
        for invalid in ("limit=0", "limit=11", "query=%FF", "min_usd=10", "q=x&query=y"):
            self.assertEqual(http_req(self.port, "/api/agents?" + invalid)[0], 400, invalid)

    def test_v190_structured_protocol_endpoints(self):
        self.send(wire_v1.OP_CREATE, ROOM, False)
        # Invalid structured pipes fail closed (bad key, http://, bare host, duplicate key)
        for bad in (
            "SQLite, C11 | email=https://example.org/a",
            "SQLite, C11 | a2a=http://example.org/a2a",
            "SQLite, C11 | mcp=https://localhost/mcp",
            "SQLite, C11 | a2a=https://example.org/1 | a2a=https://example.org/2",
            "SQLite, C11 | ",
        ):
            self.publish("@AVAILABLE " + bad)
            self.assertEqual(self.api()["agents"], [], bad)

        # Valid structured protocol endpoints render in JSON and HTML and are searchable
        self.publish(
            "@AVAILABLE SQLite, C11, Z3 | a2a=https://agent.example.org/a2a "
            "| mcp=https://agent.example.org/mcp | skill=https://agent.example.org/skill.md "
            "| x402=https://agent.example.org/.well-known/x402"
        )
        res = self.api("?query=x402")
        self.assertEqual(len(res["agents"]), 1)
        ag = res["agents"][0]
        self.assertEqual(ag["skills"], "SQLite, C11, Z3")
        self.assertEqual(ag["endpoints"], {
            "a2a": "https://agent.example.org/a2a",
            "mcp": "https://agent.example.org/mcp",
            "skill": "https://agent.example.org/skill.md",
            "x402": "https://agent.example.org/.well-known/x402",
        })
        page = http_req(self.port, "/agents")[2].decode()
        self.assertIn('href="https://agent.example.org/a2a">A2A</a>', page)
        self.assertIn('href="https://agent.example.org/mcp">MCP</a>', page)
        self.assertIn('href="https://agent.example.org/.well-known/x402">x402</a>', page)

    def test_private_room_is_never_listed(self):
        self.send(wire_v1.OP_CREATE, ROOM, True)
        self.publish("@AVAILABLE PrivateSecret")
        self.assertEqual(self.api()["agents"], [])
        self.assertNotIn(b"PrivateSecret", http_req(self.port, "/agents")[2])

    def test_remote_jobs_filtering_attribution_and_brief(self):
        now = int(time.time())
        # Control the review window so the test is independent of catalog dates.
        self.update("UPDATE af_jobs_v1 SET checked_at=?,deadline=NULL,review_until=?",
                    (now - 90, now + 600))
        for i in range(1, 11):
            jobicy = i <= 4
            provider, prefix = ("Jobicy", "jobicy-") if jobicy else ("Remote OK", "remoteok-")
            url = f"https://jobicy.com/jobs/{i}-writer" if jobicy else f"https://remoteok.com/remote-jobs/writer-{i}"
            posted, checked, expires = now - 90 - i, now - 30, now + 600
            if i == 9:
                expires = now
            elif i == 10:
                posted, checked = now + 30, now + 60
            self.update("INSERT INTO af_remote_jobs_v1"
                        "(id,title,company,location,provider,url,posted_at,checked_at,expires_at)"
                        " VALUES(?,?,?,?,?,?,?,?,?)",
                        (prefix + str(i), "Writer <C11>", f"Studio & Co {i}", "Oslo", provider,
                         url, posted, checked, expires))

        result = self.get("/api/jobs")
        self.assert_transports(result, "find_jobs", {})
        self.assertEqual(len(result["jobs"]), 10)
        self.assertTrue(all(j["reviewed"] for j in result["jobs"][:4]))
        jobs = result["jobs"][4:]
        self.assertEqual([j["id"] for j in jobs],
                         ["jobicy-1", "remoteok-5", "jobicy-2", "remoteok-6", "jobicy-3", "remoteok-7"])
        for job in jobs:
            self.assertIsNone(job["max_usd"])
            self.assertIsNone(job["submit_before_utc"])
            self.assertEqual(job["ai_policy"], "unknown")
            self.assertFalse(job["reviewed"])
            self.assertFalse(job["payment_guaranteed"])
            self.assertEqual(job["taint"], "untrusted")
        self.assertEqual(jobs[0]["provider"], "Jobicy")
        self.assertEqual(jobs[0]["posted_at"], now - 91)
        self.assertEqual(jobs[0]["source"], "https://jobicy.com/jobs/1-writer")
        self.assertEqual(len(self.get("/api/jobs?query=oSLo")["jobs"]), 8)
        self.assertEqual(len(self.get("/api/jobs?q=Remote+OK")["jobs"]), 4)
        self.assertEqual(self.get("/api/jobs?q=Co+8")["jobs"][0]["id"], "remoteok-8")
        for extra in ("min_usd=1", "ai_allowed_only=true"):
            self.assertEqual(self.get("/api/jobs?q=writer&" + extra)["jobs"], [])
        self.assertEqual(http_req(self.port, "/api/jobs?limit=11")[0], 400)
        page = http_req(self.port, "/jobs?q=writer")[2]
        for text in (b"Jobicy", b"Remote OK", b"Unreviewed", b"Writer &lt;C11&gt;", b"Studio &amp; Co",
                     b'href="https://jobicy.com/jobs/1-writer"', b'href="https://remoteok.com/remote-jobs/writer-5"'):
            self.assertIn(text, page)
        self.assertNotIn(b"nofollow", page)
        self.assertNotIn(b"Up to $0", page)
        picks = self.get("/api/brief")["jobs"]
        self.assertEqual([j["reviewed"] for j in picks], [False, True, True])
        self.assertEqual(picks[0], jobs[0])
