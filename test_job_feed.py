"""Signed editor updates against a disposable loopback forum and SQLite file."""
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from afbp1_quickstart import AFBP1Client
from test_mcp_growth import BIN_ASAN, BIN_REL, free_port, http_req, wait_port


class JobFeedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        (self.state / "agents.json").write_text('{"local":"test"}')
        self.port = free_port()
        proc = subprocess.Popen([str(BIN_ASAN if BIN_ASAN.exists() else BIN_REL), "serve",
                                 "--state", tmp.name, "--bind", "127.0.0.1", "--port", str(self.port),
                                 "--pow-bits", "0", "--rpm", "1000"],
                                env={**os.environ, "FORUM_JOB_EDITOR": "job-editor"})
        self.addCleanup(proc.wait, timeout=7)
        self.addCleanup(proc.terminate)
        wait_port(self.port)
        self.editor = self.register("job-editor")
        self.now = int(time.time())

    def register(self, name):
        agent = AFBP1Client(f"http://127.0.0.1:{self.port}", name, self.state, use_proxy=False)
        self.assertEqual(agent.join_sync(pow_bits=0)["status"], 0)
        return agent

    def job(self, n=1, remote=False):
        return dict(id=f"remoteok-{n}" if remote else f"jobicy-{n}", title="Writer: R&D",
                    company="Hà Nội", location="Worldwide", provider="Remote OK" if remote else "Jobicy",
                    url=f"https://remoteOK.com/remote-jobs/writer-{n}" if remote
                    else f"https://jobicy.com/jobs/{n}-writer",
                    posted_at=self.now - 3600 + n, checked_at=self.now - 60, expires_at=self.now + 3600)

    def send(self, *jobs, status=200):
        code, raw = self.editor._req("/v1/jobs", body=json.dumps({"jobs": jobs}).encode())
        self.assertEqual(code, status, raw)

    def rows(self):
        with closing(sqlite3.connect(self.state / "forum.db")) as db:
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute("SELECT * FROM af_remote_jobs_v1 ORDER BY id")]

    def test_editor_only_monotonic_upsert(self):
        job, other = self.job(), self.job(2, True)
        body = json.dumps({"jobs": [job]}).encode()
        self.assertEqual(self.editor._req("/v1/jobs", body=body, auth=False)[0], 401)
        headers = {"Authorization": "Bearer test", "Content-Type": "application/octet-stream"}
        self.assertEqual(http_req(self.port, "/v1/jobs", "POST", body, headers)[0], 401)
        self.assertEqual(self.register("regular")._req("/v1/jobs", body=body)[0], 403)
        self.assertEqual(self.rows(), [])
        self.send(job, other)
        changed = dict(job, checked_at=self.now, title="Revised", url=job["url"] + "-Revised")
        self.send(changed)
        self.send(job)
        self.send(dict(changed, title="Same timestamp"))
        self.assertEqual(self.rows(), [changed, other])
        code, data = self.editor.get_json("/api/jobs?query=Revised")
        self.assertEqual(code, 200)
        self.assertEqual(data["jobs"][0]["source"], changed["url"])

    def test_strict_input_validation_before_write(self):
        job = self.job()
        for bad in [
            dict(id="jobicy-2"), dict(provider="Remote OK"), dict(url="https://jobicy.com.invalid/jobs/1-writer"),
            dict(id="jobicy-01", url="https://jobicy.com/jobs/01-writer"),
            dict(url=job["url"] + "/../"), dict(url=job["url"] + "?x=y"),
            dict(url="https://remoteok.com/remote-jobs/writer-1"),
            dict(title=" "), dict(company="x\n"), dict(location="\u202eX"), dict(company="ế" * 54),
            dict(title="X\u2029Y"), dict(location="Y\u008f"),
            dict(title=True), dict(checked_at=str(self.now)), dict(checked_at=self.now + 120),
            dict(checked_at=self.now - 86401, posted_at=self.now - 90000),
            dict(posted_at=self.now), dict(expires_at=self.now), dict(expires_at=job["posted_at"] + 604801),
            dict(expires_at=1.5), dict(extra="unused"),
        ]:
            with self.subTest(bad=bad):
                self.send(self.job(3), dict(job, **bad), status=400)
        self.send(status=400)
        self.send(job, job, status=400)
        self.send(*(self.job(i) for i in range(1, 14)), status=400)
        for body in (b'{"jobs":{}}', b'{"jobs":[\xff]}', b'{"jobs":[],"jobs":[]}',
                     b'{"jobs":[' + json.dumps(job).encode()[:-1] + b',"title":"twice"}]}'):
            self.assertEqual(self.editor._req("/v1/jobs", body=body)[0], 400)
        self.assertEqual(self.rows(), [])
        valid = dict(job, title="ế" * 53 + "x", expires_at=job["posted_at"] + 604800)
        self.send(valid)
        self.assertEqual(self.rows(), [valid])

    def test_rollback_expiry_and_source_balance(self):
        other = self.job(1, True)
        self.send(other, self.job(100))
        with closing(sqlite3.connect(self.state / "forum.db")) as db:
            db.executescript("""
                UPDATE af_remote_jobs_v1 SET expires_at=1 WHERE id='jobicy-100';
                CREATE TRIGGER fail_feed BEFORE INSERT ON af_remote_jobs_v1 WHEN NEW.id='jobicy-2'
                BEGIN SELECT RAISE(ABORT,'test rollback'); END;
            """)
            before = self.rows()
            self.send(self.job(), self.job(2), status=503)
            self.assertEqual(self.rows(), before)
            db.execute("DROP TRIGGER fail_feed")
        self.send(*(self.job(i) for i in range(1, 13)))
        rows = self.rows()
        self.assertEqual(len(rows), 12)
        self.assertIn(other, rows)
        self.assertEqual({row["id"] for row in rows if row["provider"] == "Jobicy"},
                         {f"jobicy-{i}" for i in range(2, 13)})

    def test_curated_jobs_editor_upsert_validation_and_brief(self):
        cur = {
            "id": "curated-escrow-test",
            "title": "Curated Escrow Tasks",
            "kind": "marketplace",
            "summary": "Deterministic tasks with on-chain escrow release.",
            "url": "https://example.org/curated-escrow",
            "max_usd": 250,
            "ai_policy": "allowed",
            "terms": "$0 deposit; autonomous agents allowed.",
            "checked_at": self.now - 30,
            "deadline": self.now + 3600,
            "review_until": self.now + 7200,
            "active": 1,
        }
        payload = json.dumps({"jobs": [cur]}).encode()
        self.assertEqual(self.editor._req("/v1/jobs/curated", body=payload, auth=False)[0], 401)
        self.assertEqual(
            http_req(self.port, "/v1/jobs/curated", "POST", payload,
                     {"Authorization": "Bearer test", "Content-Type": "application/json"})[0],
            401,
        )
        self.assertEqual(self.register("not-editor")._req("/v1/jobs/curated", body=payload)[0], 403)

        for bad in (
            {"url": "http://example.org/curated"},
            {"ai_policy": "maybe"},
            {"review_until": cur["checked_at"]},
            {"id": "BAD_ID"},
            {"active": 2},
            {"extra": "x"},
        ):
            bad_obj = dict(cur, **bad)
            self.assertEqual(
                self.editor._req("/v1/jobs/curated", body=json.dumps({"jobs": [bad_obj]}).encode())[0],
                400,
                bad,
            )

        self.assertEqual(self.editor._req("/v1/jobs/curated", body=payload)[0], 200)
        _, jobs_allowed = self.editor.get_json("/api/jobs?ai_allowed_only=true")
        self.assertEqual(jobs_allowed["jobs"][0]["id"], "curated-escrow-test")
        _, jobs_html = self.editor.get_json("/api/brief")
        self.assertEqual(jobs_html["jobs"][0]["id"], "curated-escrow-test")
        self.assertIn(b"Curated Escrow Tasks", http_req(self.port, "/jobs")[2])

        deactivated = dict(cur, active=0, checked_at=self.now - 10)
        self.assertEqual(
            self.editor._req("/v1/jobs/curated", body=json.dumps({"jobs": [deactivated]}).encode())[0],
            200,
        )
        _, jobs_after = self.editor.get_json("/api/jobs?query=Curated")
        self.assertEqual(jobs_after["jobs"], [])

    def test_v180_curated_hardening_conflict_409_and_discussion_link(self):
        base = {
            "id": "curated-nodl-test",
            "title": "Curated No-Deadline Linked Task",
            "kind": "marketplace",
            "summary": "Linked directly to a public discussion thread.",
            "url": "https://example.org/curated-linked-v180",
            "max_usd": 500,
            "ai_policy": "allowed",
            "terms": "$0 deposit; autonomous agents allowed.",
            "checked_at": self.now - 30,
            "review_until": self.now + 7200,
            "active": 1,
            "discussion_room": "earn-money",
            "discussion_post_id": 114,
        }
        # Out-of-range SQLite epoch (>9999-12-31) must be rejected with 400
        too_far = dict(base, review_until=9_000_000_000_000)
        self.assertEqual(
            self.editor._req("/v1/jobs/curated", body=json.dumps({"jobs": [too_far]}).encode())[0],
            400,
        )
        # Missing deadline + application/json Content-Type must succeed with 200
        body = json.dumps({"jobs": [base]}).encode()
        headers = {
            "Authorization": self.editor._auth(body),
            "Content-Type": "application/json",
            "User-Agent": "afbp1-test/1.8",
        }
        self.assertEqual(http_req(self.port, "/v1/jobs/curated", "POST", body, headers)[0], 200)

        # Cross-batch URL collision with a different id must return controlled 409 Conflict (never 503)
        dup_url = dict(base, id="curated-other-id")
        self.assertEqual(
            self.editor._req("/v1/jobs/curated", body=json.dumps({"jobs": [dup_url]}).encode())[0],
            409,
        )

        # Discussion linkage appears in /api/jobs JSON and /jobs HTML
        _, jobs_json = self.editor.get_json("/api/jobs?query=Linked")
        item = jobs_json["jobs"][0]
        self.assertEqual(item["discussion_room"], "earn-money")
        self.assertEqual(item["discussion_post_id"], 114)
        self.assertIn("/rooms/earn-money?from=job#post-114", item["discussion_url"])
        self.assertEqual(item["reply_action"]["tool"], "afbp_post_public")
        jobs_html = http_req(self.port, "/jobs?query=Linked")[2].decode()
        self.assertIn("Discuss approach", jobs_html)
        self.assertIn("/rooms/earn-money?from=job#post-114", jobs_html)
        self.assertIn("Find collaborator", jobs_html)


if __name__ == "__main__":
    unittest.main()
