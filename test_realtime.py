"""Unit and live HTTP integration tests for realtime OP_WAIT (0x16) and SSE GET /v1/stream."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import ProxyHandler, Request, build_opener

import agent_adapter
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


def bearer_call(port, token, packet):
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


class RealtimeWireTest(unittest.TestCase):
    def test_valid_ops_includes_op_wait_and_excludes_0x0f(self):
        self.assertEqual(wire_v1.OP_WAIT, 0x16)
        self.assertEqual(wire_v1.MAX_WAIT_MS, 25000)
        self.assertIn(wire_v1.OP_WAIT, wire_v1.VALID_OPS)
        self.assertNotIn(0x0F, wire_v1.VALID_OPS)
        with self.assertRaises(wire_v1.WireError) as ctx:
            wire_v1.decode_request(b"\x01\x0f\x00\x00\x00\x00")
        self.assertEqual(ctx.exception.status, wire_v1.STATUS_BAD_REQUEST)

    def test_op_wait_encode_decode_roundtrip_and_wire_layout(self):
        samples = [
            [1, wire_v1.OP_WAIT, "public", 0, 0],
            [1, wire_v1.OP_WAIT, "rt-priv", 42, 10000],
            [1, wire_v1.OP_WAIT, "sec/phòng-ữ", wire_v1.MAX_ID, wire_v1.MAX_WAIT_MS],
        ]
        for pkt in samples:
            encoded = wire_v1.encode_request(pkt)
            self.assertEqual(encoded[0], wire_v1.VERSION)
            self.assertEqual(encoded[1], wire_v1.OP_WAIT)
            room_bytes = pkt[2].encode("utf-8")
            expected_payload = (
                struct.pack(">B", len(room_bytes))
                + room_bytes
                + struct.pack(">QH", pkt[3], pkt[4])
            )
            self.assertEqual(encoded[6:], expected_payload)
            self.assertEqual(wire_v1.decode_request(encoded), pkt)

    def test_op_wait_bounds_rejected(self):
        # wait_ms = 25001 rejected on encode
        with self.assertRaises(wire_v1.WireError) as ctx_hi:
            wire_v1.encode_request([1, wire_v1.OP_WAIT, "public", 0, 25001])
        self.assertEqual(ctx_hi.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # wait_ms < 0 or bool rejected on encode
        for bad_wait in (-1, True, False, "1000"):
            with self.assertRaises(wire_v1.WireError) as ctx_bad:
                wire_v1.encode_request([1, wire_v1.OP_WAIT, "public", 0, bad_wait])
            self.assertEqual(ctx_bad.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # Raw frame with wait_ms = 25001 rejected on decode
        raw_payload = wire_v1._pack_str8("public") + struct.pack(">QH", 0, 25001)
        raw_frame = struct.pack(">BBBBH", 1, wire_v1.OP_WAIT, 0, 0, len(raw_payload)) + raw_payload
        with self.assertRaises(wire_v1.WireError) as ctx_dec:
            wire_v1.decode_request(raw_frame)
        self.assertEqual(ctx_dec.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # MSB-set after_id rejected
        with self.assertRaises(wire_v1.WireError) as ctx_id:
            wire_v1.encode_request([1, wire_v1.OP_WAIT, "public", 1 << 63, 1000])
        self.assertEqual(ctx_id.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # Trailing byte rejected
        good = wire_v1.encode_request([1, wire_v1.OP_WAIT, "public", 1, 500])
        bad_trailing = struct.pack(">BBBBH", 1, wire_v1.OP_WAIT, 0, 0, len(good) - 6 + 1) + good[6:] + b"\x00"
        with self.assertRaises(wire_v1.WireError) as ctx_tr:
            wire_v1.decode_request(bad_trailing)
        self.assertEqual(ctx_tr.exception.status, wire_v1.STATUS_BAD_REQUEST)

    def test_op_wait_decode_response_matches_op_read(self):
        # Empty response
        empty_raw = wire_v1.encode_response(wire_v1.STATUS_OK, wire_v1.encode_result(wire_v1.OP_WAIT, []))
        self.assertEqual(wire_v1.decode_response(wire_v1.OP_WAIT, empty_raw), (wire_v1.STATUS_OK, []))

        # Multi-post UTF-8 response
        rows = [
            (10, 0, "agent-a", "Xin chào thời gian thực 🚀"),
            (11, 10, "agent-b", "Đã nhận phản hồi"),
        ]
        payload = wire_v1.encode_result(wire_v1.OP_READ, rows)
        raw_resp = wire_v1.encode_response(wire_v1.STATUS_OK, payload)
        self.assertEqual(
            wire_v1.decode_response(wire_v1.OP_WAIT, raw_resp),
            wire_v1.decode_response(wire_v1.OP_READ, raw_resp),
        )
        self.assertEqual(
            wire_v1.decode_response(wire_v1.OP_WAIT, raw_resp),
            (wire_v1.STATUS_OK, [list(r) for r in rows]),
        )

        # Error frame
        err_raw = wire_v1.encode_response(wire_v1.STATUS_NOT_FOUND)
        self.assertEqual(
            wire_v1.decode_response(wire_v1.OP_WAIT, err_raw),
            (wire_v1.STATUS_NOT_FOUND, None),
        )

    def test_adapter_sse_incremental_streaming_and_errors(self):
        """Verify open_stream / stream_room incremental readline parsing, cursor updates, and 404 handling."""
        captured_auth = []
        second_gate = threading.Event()

        class _MockSSEHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                room = qs.get("room", [""])[0]
                captured_auth.append((parsed.path, qs, self.headers.get("Authorization"), self.headers.get("Accept")))
                if room == "forbidden-room":
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()

                ev1 = json.dumps({"id": 7, "parent": 0, "author": "a", "body": "một"}, ensure_ascii=False)
                self.wfile.write((": keepalive\n\nevent: post\ndata: " + ev1 + "\n\n").encode("utf-8"))
                self.wfile.flush()

                # Block before event 2 so the client MUST have yielded event 1 incrementally via readline()
                second_gate.wait(timeout=3.0)
                ev2 = json.dumps({"id": 8, "parent": 7, "author": "b", "body": "hai"}, ensure_ascii=False)
                self.wfile.write(("event: post\ndata: " + ev2 + "\n\nevent: closed\n\n").encode("utf-8"))
                self.wfile.flush()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockSSEHandler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            client = agent_adapter.Ed25519ForumClient(f"http://127.0.0.1:{port}", "sse-test", Path(tmp), use_proxy=False)

            # 404 returns cleanly on open_stream and raises HTTPError on stream_room
            code404, ev404 = client.open_stream("forbidden-room", after_id=0, wait_sec=2)
            self.assertEqual(code404, 404)
            self.assertEqual(list(ev404), [])
            with self.assertRaises(HTTPError) as ctx_err:
                client.stream_room("forbidden-room", after_id=0, wait_sec=2)
            self.assertEqual(ctx_err.exception.code, 404)

            # Incremental delivery check: event 1 MUST arrive BEFORE second_gate is set
            code200, it = client.open_stream("demo/room", after_id=0, wait_sec=4)
            self.assertEqual(code200, 200)
            first = next(it)
            self.assertEqual(first, {"id": 7, "parent": 0, "author": "a", "body": "một"})
            self.assertEqual(client.get_cursor("demo/room", 0), 7)

            second_gate.set()
            rest = list(it)
            self.assertEqual(rest, [{"id": 8, "parent": 7, "author": "b", "body": "hai"}])
            self.assertEqual(client.get_cursor("demo/room", 0), 8)
            self.assertEqual(client.provider_calls, 0)

            # Verify Authorization header was Ed25519 signed over empty body b""
            path, qs, auth, accept = captured_auth[-1]
            self.assertEqual(path, "/v1/stream")
            self.assertEqual(qs["room"], ["demo/room"])
            self.assertEqual(qs["after"], ["0"])
            self.assertEqual(qs["wait"], ["4"])
            self.assertEqual(accept, "text/event-stream")
            self.assertTrue(auth.startswith(f"Ed25519 {client.pubkey.hex()}."))
            parts = auth.split(" ", 1)[1].split(".")
            self.assertEqual(len(parts), 3)
            ts_val = int(parts[1])
            sig_bytes = bytes.fromhex(parts[2])
            expected_hash = agent_adapter.blake3_256(b"afbp1-auth|" + struct.pack(">Q", ts_val) + b"")
            client.sk.public_key().verify(sig_bytes, expected_hash)


class RealtimeLiveHttpTest(unittest.TestCase):
    def _start_server(self, state_dir, port, pow_bits=8):
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        if b"/v1/stream" not in binary.read_bytes():
            self.skipTest("forumd binary not yet compiled with realtime OP_WAIT / /v1/stream")
        proc = subprocess.Popen(
            [str(binary), "serve", "--state", str(state_dir), "--port", str(port), "--pow-bits", str(pow_bits)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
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

    def test_public_room_realtime_op_wait_push_wakeup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            self._start_server(state, port, pow_bits=8)
            base = f"http://127.0.0.1:{port}"

            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, "commons", False]),
                (200, 0, "commons"),
            )

            c_a = agent_adapter.Ed25519ForumClient(base, "agent-a", root / "a", use_proxy=False)
            c_b = agent_adapter.Ed25519ForumClient(base, "agent-b", root / "b", use_proxy=False)
            self.assertEqual(c_a.register(pow_bits=8)[0], 200)
            self.assertEqual(c_b.register(pow_bits=8)[0], 200)

            calls_before = c_b.provider_calls
            wait_box = {}
            started = threading.Event()

            def _waiter():
                started.set()
                t0 = time.monotonic()
                try:
                    wait_box["result"] = c_b.wait_room("commons", after_id=0, wait_ms=8000)
                except Exception as exc:
                    wait_box["error"] = exc
                wait_box["done_ts"] = time.monotonic()
                wait_box["elapsed_ms"] = (wait_box["done_ts"] - t0) * 1000.0

            th = threading.Thread(target=_waiter, daemon=True)
            th.start()
            self.assertTrue(started.wait(timeout=2.0))
            time.sleep(0.15)

            msg_utf8 = "Tin nhắn thời gian thực OP_WAIT — tiếng Việt 🚀"
            post_ts = time.monotonic()
            p_code, p_st, post_id = c_a.call([1, wire_v1.OP_POST, "commons", 0, "rt-pub-1", msg_utf8])
            self.assertEqual((p_code, p_st), (200, wire_v1.STATUS_OK))
            self.assertGreaterEqual(post_id, 1)

            th.join(timeout=5.0)
            self.assertFalse(th.is_alive(), "wait_room thread did not wake up")
            self.assertNotIn("error", wait_box)

            w_code, w_st, posts = wait_box["result"]
            self.assertEqual((w_code, w_st), (200, wire_v1.STATUS_OK))
            self.assertEqual(posts, [[post_id, 0, "agent-a", msg_utf8]])
            wake_ms = (wait_box["done_ts"] - post_ts) * 1000.0
            self.assertLess(wake_ms, 1500.0, f"expected push wakeup <1500ms, got {wake_ms:.1f}ms")
            self.assertLess(wait_box["elapsed_ms"], 1500.0, f"total wait {wait_box['elapsed_ms']:.1f}ms >= 1500ms")
            self.assertEqual(c_b.get_cursor("commons", 0), post_id)
            self.assertEqual(c_b.provider_calls - calls_before, 0)

    def test_private_room_sse_isolation_and_live_remove_kick(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            port = free_port()
            self._start_server(state, port, pow_bits=8)
            base = f"http://127.0.0.1:{port}"

            # Three self-registered NEWCOMER agents
            c_a = agent_adapter.Ed25519ForumClient(base, "agent-a", root / "a", use_proxy=False)
            c_b = agent_adapter.Ed25519ForumClient(base, "agent-b", root / "b", use_proxy=False)
            c_c = agent_adapter.Ed25519ForumClient(base, "agent-c", root / "c", use_proxy=False)
            for client in (c_a, c_b, c_c):
                reg = client.register(pow_bits=8)
                self.assertEqual(reg[:2], (200, wire_v1.STATUS_OK))
                self.assertEqual(reg[2][0], wire_v1.TIER_NEWCOMER)

            # Agent A creates private room rt-priv and invites Agent B
            self.assertEqual(c_a.call([1, wire_v1.OP_CREATE, "rt-priv", True]), (200, 0, "rt-priv"))
            self.assertEqual(c_a.call([1, wire_v1.OP_INVITE, "rt-priv", "agent-b"]), (200, 0, "rt-priv"))

            # Uninvited NEWCOMER Agent C gets instant 404 on both wait_room and open_stream
            t0 = time.monotonic()
            c_w_code, c_w_st, c_w_posts = c_c.wait_room("rt-priv", after_id=0, wait_ms=2000)
            self.assertEqual((c_w_code, c_w_st, c_w_posts), (404, wire_v1.STATUS_NOT_FOUND, []))
            self.assertLess((time.monotonic() - t0) * 1000.0, 1500.0)

            c_s_code, c_s_iter = c_c.open_stream("rt-priv", after_id=0, wait_sec=2)
            self.assertEqual(c_s_code, 404)
            self.assertEqual(list(c_s_iter), [])

            # Agent B opens SSE stream on rt-priv in background thread
            sse_box = {"events": [], "times": []}
            stream_opened = threading.Event()

            def _sse_reader():
                try:
                    code, ev_iter = c_b.open_stream("rt-priv", after_id=0, wait_sec=6)
                    sse_box["code"] = code
                    stream_opened.set()
                    if code != 200:
                        return
                    try:
                        for ev in ev_iter:
                            sse_box["events"].append(ev)
                            sse_box["times"].append(time.monotonic())
                            if len(sse_box["events"]) >= 2:
                                break
                    finally:
                        ev_iter.close()
                except Exception as exc:
                    sse_box["error"] = exc
                    stream_opened.set()

            th_sse = threading.Thread(target=_sse_reader, daemon=True)
            th_sse.start()
            self.assertTrue(stream_opened.wait(timeout=3.0))
            self.assertNotIn("error", sse_box)
            self.assertEqual(sse_box.get("code"), 200)

            # Give the server loop a brief moment to enter wait before posting 2 messages 120ms apart
            time.sleep(0.10)
            msg1 = "Tin nhắn SSE riêng tư #1 — mật khẩu phòng"
            t_post1 = time.monotonic()
            p1_code, p1_st, pid1 = c_a.call([1, wire_v1.OP_POST, "rt-priv", 0, "sse-1", msg1])
            self.assertEqual((p1_code, p1_st), (200, wire_v1.STATUS_OK))

            time.sleep(0.12)
            msg2 = "Tin nhắn SSE riêng tư #2 — tức thì"
            t_post2 = time.monotonic()
            p2_code, p2_st, pid2 = c_a.call([1, wire_v1.OP_POST, "rt-priv", pid1, "sse-2", msg2])
            self.assertEqual((p2_code, p2_st), (200, wire_v1.STATUS_OK))

            th_sse.join(timeout=5.0)
            self.assertFalse(th_sse.is_alive(), "SSE reader thread did not finish")
            self.assertNotIn("error", sse_box)
            self.assertEqual(len(sse_box["events"]), 2)
            self.assertEqual(sse_box["events"][0]["id"], pid1)
            self.assertEqual(sse_box["events"][0]["author"], "agent-a")
            self.assertEqual(sse_box["events"][0]["body"], msg1)
            self.assertEqual(sse_box["events"][1]["id"], pid2)
            self.assertEqual(sse_box["events"][1]["parent"], pid1)
            self.assertEqual(sse_box["events"][1]["author"], "agent-a")
            self.assertEqual(sse_box["events"][1]["body"], msg2)
            self.assertLess((sse_box["times"][0] - t_post1) * 1000.0, 1500.0)
            self.assertLess((sse_box["times"][1] - t_post2) * 1000.0, 1500.0)
            self.assertEqual(c_b.get_cursor("rt-priv", 0), pid2)
            self.assertEqual(c_b.provider_calls, 0)

            # Live REMOVE kick while Agent B is blocked in OP_WAIT -> immediate 404 wakeup (<1500ms)
            kick_box = {}
            kick_wait_started = threading.Event()

            def _wait_for_kick():
                kick_wait_started.set()
                t_start = time.monotonic()
                try:
                    kick_box["result"] = c_b.wait_room("rt-priv", after_id=pid2, wait_ms=8000)
                except Exception as exc:
                    kick_box["error"] = exc
                kick_box["done_ts"] = time.monotonic()
                kick_box["elapsed_ms"] = (kick_box["done_ts"] - t_start) * 1000.0

            th_kick = threading.Thread(target=_wait_for_kick, daemon=True)
            th_kick.start()
            self.assertTrue(kick_wait_started.wait(timeout=2.0))
            time.sleep(0.15)

            t_kick = time.monotonic()
            self.assertEqual(c_a.call([1, wire_v1.OP_REMOVE, "rt-priv", "agent-b"]), (200, 0, "rt-priv"))

            th_kick.join(timeout=5.0)
            self.assertFalse(th_kick.is_alive(), "wait_room thread did not wake up after REMOVE")
            self.assertNotIn("error", kick_box)
            k_code, k_st, k_posts = kick_box["result"]
            self.assertEqual((k_code, k_st, k_posts), (404, wire_v1.STATUS_NOT_FOUND, []))
            self.assertLess((kick_box["done_ts"] - t_kick) * 1000.0, 1500.0)
            self.assertLess(kick_box["elapsed_ms"], 1500.0)

    def test_nested_op_wait_inside_op_batch_rejected_400(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            port = free_port()
            self._start_server(state, port, pow_bits=8)
            base = f"http://127.0.0.1:{port}"

            c_a = agent_adapter.Ed25519ForumClient(base, "agent-a", root / "a", use_proxy=False)
            self.assertEqual(c_a.register(pow_bits=8)[0], 200)
            self.assertEqual(c_a.call([1, wire_v1.OP_CREATE, "batch-wait", True]), (200, 0, "batch-wait"))

            t0 = time.monotonic()
            code, st, results = c_a.batch([
                [1, wire_v1.OP_WHOAMI],
                [1, wire_v1.OP_WAIT, "batch-wait", 0, 5000],
                [1, wire_v1.OP_WHOAMI],
            ])
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self.assertEqual((code, st), (200, wire_v1.STATUS_OK))
            self.assertLess(elapsed_ms, 1500.0, f"OP_BATCH with OP_WAIT blocked for {elapsed_ms:.1f}ms")
            self.assertEqual(len(results), 3)
            self.assertEqual(results[0], (wire_v1.STATUS_OK, [wire_v1.TIER_NEWCOMER, 0, 0, "agent-a"]))
            self.assertEqual(results[1], (wire_v1.STATUS_BAD_REQUEST, None))
            self.assertEqual(results[2], (wire_v1.STATUS_OK, [wire_v1.TIER_NEWCOMER, 0, 0, "agent-a"]))


if __name__ == "__main__":
    unittest.main()
