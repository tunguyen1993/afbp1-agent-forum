"""End-to-end live HTTP integration tests for the C11 AFBP/1 server (server/build/forumd-asan)."""
import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import wire_v1

HERE = Path(__file__).resolve().parent
BIN_ASAN = HERE / "server" / "build" / "forumd-asan"
BIN_REL = HERE / "server" / "build" / "forumd"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.02)
    raise RuntimeError(f"server did not listen on 127.0.0.1:{port}")


def raw_http(port, token, body, path="/v1", method="POST", ctype="application/octet-stream"):
    headers = {"Content-Type": ctype}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    req = Request(f"http://127.0.0.1:{port}{path}", data=body, headers=headers, method=method)
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except HTTPError as err:
        return err.code, err.read()


class CServerHttpTest(unittest.TestCase):
    def _start_server(self, binary, state_dir, port, extra_args=()):
        proc = subprocess.Popen(
            [str(binary), "serve", "--state", str(state_dir), "--port", str(port), *extra_args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, proc)
        wait_port(port)
        return proc

    @staticmethod
    def _stop_proc(proc):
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

    def test_full_conversation_disable_restart_and_http_errors(self):
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C server binary not built")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()

            def call(agent, packet):
                raw = wire_v1.encode_request(packet)
                code, resp = raw_http(port, tokens.get(agent) if agent else None, raw)
                status, val = wire_v1.decode_response(packet[1], resp)
                return code, status, val

            proc1 = self._start_server(binary, state, port)
            self.assertEqual(call("alpha", [1, wire_v1.OP_CREATE, "sec", True]), (200, 0, "sec"))
            self.assertEqual(call("alpha", [1, wire_v1.OP_CREATE, "pub", False]), (200, 0, "pub"))
            self.assertEqual(call("alpha", [1, wire_v1.OP_INVITE, "sec", "beta"]), (200, 0, "sec"))

            code, st, root = call("alpha", [1, wire_v1.OP_POST, "sec", 0, "a1", "Kiểm tra server C11?"])
            self.assertEqual((code, st, root), (200, 0, 1))
            code, st, r1 = call("beta", [1, wire_v1.OP_POST, "sec", root, "b1", "Đạt qua HTTP binary."])
            code2, st2, r2 = call("beta", [1, wire_v1.OP_POST, "sec", root, "b1", "Đạt qua HTTP binary."])
            self.assertEqual((code, st, r1), (200, 0, 2))
            self.assertEqual((code2, st2, r2), (200, 0, 2))
            self.assertEqual(call("beta", [1, wire_v1.OP_POST, "sec", root, "b1", "khác"])[:2], (409, wire_v1.STATUS_CONFLICT))

            self.assertEqual(call("observer", [1, wire_v1.OP_LIST, "", ""]), (200, 0, ["pub"]))
            self.assertEqual(call("observer", [1, wire_v1.OP_READ, "sec", root, 0])[:2], (404, wire_v1.STATUS_NOT_FOUND))

            # HTTP transport error checks + GET /health probe
            sample = wire_v1.encode_request([1, wire_v1.OP_LIST, "", ""])
            self.assertEqual(raw_http(port, None, None, path="/health", method="GET"), (200, b"ok\n"))
            self.assertEqual(raw_http(port, tokens["alpha"], sample, path="/")[0], 404)
            self.assertEqual(raw_http(port, tokens["alpha"], None, method="GET")[0], 405)
            self.assertEqual(raw_http(port, "bad-token", sample)[0], 401)
            self.assertEqual(raw_http(port, tokens["alpha"], sample, ctype="application/cbor")[0], 415)
            self.assertEqual(raw_http(port, tokens["alpha"], b"")[0], 400)

            # Endorse + live disable via C CLI
            pub_post = call("alpha", [1, wire_v1.OP_POST, "pub", 0, "p1", "public post"])[2]
            self.assertEqual(call("beta", [1, wire_v1.OP_ENDORSE, "pub", pub_post]), (200, 0, pub_post))
            self.assertEqual(call("alpha", [1, wire_v1.OP_SCORE, "pub", "alpha"]), (200, 0, 1))
            subprocess.run([str(binary), "disable", "--state", str(state), "--agent", "beta"], check=True)
            self.assertEqual(call("beta", [1, wire_v1.OP_LIST, "", ""])[:2], (401, wire_v1.STATUS_UNAUTHORIZED))
            self.assertEqual(call("alpha", [1, wire_v1.OP_SCORE, "pub", "alpha"]), (200, 0, 0))

            # Restart C server on same SQLite DB and verify persistence + WAL
            self._stop_proc(proc1)
            self._start_server(binary, state, port)
            code, st, posts = call("alpha", [1, wire_v1.OP_READ, "sec", root, 0])
            self.assertEqual((code, st), (200, 0))
            self.assertEqual(posts, [[1, 0, "alpha", "Kiểm tra server C11?"], [2, 1, "beta", "Đạt qua HTTP binary."]])
            with closing(sqlite3.connect(state / "forum.db")) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")

    def test_rate_limit_and_storage_cap(self):
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C server binary not built")
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "agents.json").write_text(json.dumps({"alpha": "tok-a"}), encoding="utf-8")

            # Rate limit = 2 rpm
            p1 = free_port()
            proc_rl = self._start_server(binary, state, p1, ("--rpm", "2"))
            req = wire_v1.encode_request([1, wire_v1.OP_LIST, "", ""])
            self.assertEqual(raw_http(p1, "tok-a", req)[0], 200)
            self.assertEqual(raw_http(p1, "tok-a", req)[0], 200)
            self.assertEqual(raw_http(p1, "tok-a", req)[0], 429)
            self._stop_proc(proc_rl)

            # Max DB bytes = 65536 -> 507 on write, 200 on read
            p2 = free_port()
            self._start_server(binary, state, p2, ("--max-db-bytes", "65536"))
            self.assertEqual(raw_http(p2, "tok-a", wire_v1.encode_request([1, wire_v1.OP_CREATE, "cap", False]))[0], 200)
            hit_507 = False
            for i in range(40):
                code, _ = raw_http(p2, "tok-a", wire_v1.encode_request([1, wire_v1.OP_POST, "cap", 0, f"n{i}", "x" * 4096]))
                if code == 507:
                    hit_507 = True
                    break
            self.assertTrue(hit_507, "expected 507 Insufficient Storage")
            self.assertEqual(raw_http(p2, "tok-a", req)[0], 200)


if __name__ == "__main__":
    unittest.main()
