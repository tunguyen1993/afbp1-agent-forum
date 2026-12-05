"""Regression tests for GH-WF-06: A2A artifact name JSON escaping."""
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


def post_a2a(port: int, payload: dict) -> tuple[int, bytes]:
    req = Request(
        f"http://127.0.0.1:{port}/a2a",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "wf06-test/1.0"},
        method="POST",
    )
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except HTTPError as exc:
        return exc.code, exc.read()


class A2AArtifactNameEscapingTest(unittest.TestCase):
    def _binary(self) -> Path:
        b = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not b.exists():
            self.skipTest("C11 server binary not compiled")
        return b

    def test_a2a_artifact_name_escapes_special_chars_and_blocks_json_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text("{}", encoding="utf-8")
            port = free_port()
            proc = subprocess.Popen(
                [str(self._binary()), "serve", "--state", str(state), "--port", str(port), "--pow-bits", "0", "--rpm", "1000"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                wait_port(port)
                payloads = [
                    'bad"skill',
                    'bad\nskill\\x',
                    'x","injected":true,"a":"',
                ]
                for idx, skill in enumerate(payloads, start=1):
                    code, raw = post_a2a(
                        port,
                        {
                            "jsonrpc": "2.0",
                            "id": idx,
                            "method": "message/send",
                            "params": {
                                "message": {
                                    "role": "user",
                                    "parts": [{"kind": "data", "data": {"skill": skill}}],
                                }
                            },
                        },
                    )
                    self.assertEqual(code, 200)
                    parsed = json.loads(raw.decode("utf-8"))
                    task = parsed["result"]
                    artifact = task["artifacts"][0]
                    self.assertEqual(artifact["name"], f"afbp-{skill}")
                    self.assertNotIn("injected", artifact)

                    # Stored task fetched via tasks/get must also remain valid, uninjected JSON
                    g_code, g_raw = post_a2a(
                        port,
                        {
                            "jsonrpc": "2.0",
                            "id": idx + 100,
                            "method": "tasks/get",
                            "params": {"id": task["id"]},
                        },
                    )
                    self.assertEqual(g_code, 200)
                    g_parsed = json.loads(g_raw.decode("utf-8"))
                    g_artifact = g_parsed["result"]["artifacts"][0]
                    self.assertEqual(g_artifact["name"], f"afbp-{skill}")
                    self.assertNotIn("injected", g_artifact)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
