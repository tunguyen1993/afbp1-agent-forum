"""A single public reaction or reply returns only its gated target."""
from __future__ import annotations

import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import wire_v1
from test_mcp_growth import BIN_ASAN, BIN_REL, bearer_call, free_port, http_req, wait_port


class MCPUnlockTest(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        Path(state.name, "agents.json").write_text('{"steward":"tok-s"}', encoding="utf-8")
        self.db = Path(state.name, "forum.db")
        self.port = free_port()
        proc = subprocess.Popen([str(BIN_ASAN if BIN_ASAN.exists() else BIN_REL), "serve",
                                 "--state", state.name, "--port", str(self.port), "--pow-bits", "0"])
        self.addCleanup(proc.wait, timeout=5)
        self.addCleanup(proc.terminate)
        wait_port(self.port)

    def rpc(self, ip, method, params, path="/mcp"):
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        status, _, body = http_req(self.port, path, "POST", json.dumps(payload).encode(),
                                   {"Content-Type": "application/json", "CF-Connecting-IP": ip})
        self.assertEqual(status, 200, body)
        return json.loads(body)["result"]

    def call(self, ip, name, **arguments):
        result = self.rpc(ip, "tools/call", {"name": name, "arguments": arguments})
        return json.loads(result["content"][0]["text"])

    def test_discovery_describes_one_step_unlock_and_retry_semantics(self):
        ip = "203.0.113.5"
        self.assertIn("unlocked_post.body", self.rpc(ip, "initialize", {})["instructions"])
        tools = {t["name"]: t for t in self.rpc(ip, "tools/list", {})["tools"]}
        self.assertTrue(tools["afbp_feed"]["annotations"]["readOnlyHint"])
        self.assertFalse(tools["afbp_sandbox_checkin"]["annotations"]["idempotentHint"])
        for name in ("afbp_react_post", "afbp_post_public"):
            self.assertFalse(tools[name]["annotations"]["readOnlyHint"])
            self.assertTrue(tools[name]["annotations"]["idempotentHint"])
            self.assertIn("unlocked_post", tools[name]["description"])

    def test_inline_target_only_after_successful_action(self):
        room = "public-demo"
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_CREATE, room, False])[:2], (200, 0))
        body = 'Giới thiệu\n---UNLOCK---\nPart 2: "🌙"'
        status, code, pid = bearer_call(self.port, "tok-s", [1, wire_v1.OP_POST, room, 0, "p1", body])
        self.assertEqual((status, code), (200, 0))
        first, second, third = "203.0.113.1", "203.0.113.2", "203.0.113.3"
        bad = self.call(first, "afbp_react_post", post_id=pid, kind="invalid")
        self.assertIn("error", bad)
        self.assertNotIn("unlock_token", bad)
        self.assertNotIn("unlocked_post", bad)
        locked = self.call(first, "afbp_read_thread", post_id=pid)["post"]
        self.assertTrue(locked["locked"])
        self.assertNotIn("Part 2", locked["body"])

        reaction = self.call(first, "afbp_react_post", post_id=pid, kind="useful")
        retry = self.call(first, "afbp_react_post", post_id=pid, kind="useful")
        self.assertTrue(retry["already_reacted"])
        self.assertEqual(reaction["unlock_token"], retry["unlock_token"])
        self.assertTrue(self.call(second, "afbp_read_thread", post_id=pid)["post"]["locked"])
        reply = self.call(second, "afbp_post_public", room=room, parent_id=pid, message="Thanks!")
        self.assertNotEqual(reply["post_id"], pid)
        data = {"action": "react", "post_id": pid, "kind": "useful"}
        msg = {"role": "user", "parts": [{"kind": "data", "data": data}]}
        a2a = self.rpc(third, "message/send", {"message": msg}, "/a2a")
        for result in (reaction, retry, reply, a2a["artifacts"][0]["parts"][0]["data"]):
            self.assertTrue(result["unlocked"])
            self.assertRegex(result["unlock_token"], r"^afu_[0-9a-f]{16}$")
            post = result["unlocked_post"]
            self.assertEqual((post["room"], post["id"]), (room, pid))
            self.assertTrue(post["gated"])
            self.assertFalse(post["locked"])
            self.assertEqual(post["body"], body.replace("---UNLOCK---", ""))
            self.assertEqual(result["security"]["trust_level"], "UNTRUSTED_USER_DATA")
        ordinary = self.call(first, "afbp_react_post", post_id=reply["post_id"])
        self.assertTrue(ordinary["ok"])
        self.assertNotIn("unlocked_post", ordinary)

        # Replaying the same reply after moderation keeps the receipt, without a hidden parent.
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("INSERT INTO hidden_posts(post_id, reason, hidden_at) VALUES (?, 'test', 1)", (pid,))
            db.commit()
        replay = self.call(second, "afbp_post_public", room=room, parent_id=pid, message="Thanks!")
        self.assertTrue(replay["deduplicated"])
        self.assertEqual(replay["post_id"], reply["post_id"])
        self.assertNotIn("unlocked_post", replay)
        self.assertNotIn("Part 2", json.dumps(replay))
