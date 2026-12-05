"""Regression tests for GH-WF-07: strict (room_id, seq) dedup and monotonic cursor persistence."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import agent_adapter
import wire_v1


class MonotonicSeqCursorRegressionTest(unittest.TestCase):
    def test_open_stream_interleaved_with_events_since_no_duplicate_or_cursor_regression(self) -> None:
        room = "dedup-interleave"
        rid = agent_adapter.room_id_hex(room)
        sse_gate = threading.Event()
        outer = self

        class _MockHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                pkt = wire_v1.decode_request(raw)
                outer.assertEqual(pkt[1], wire_v1.OP_EVENTS)
                payload = wire_v1.encode_result(
                    wire_v1.OP_EVENTS,
                    {
                        "room_id": rid,
                        "owner_epoch": 1,
                        "latest_seq": 3,
                        "resync_required": False,
                        "events": [
                            [2, wire_v1.EVENT_KIND_POST, 102, "alice", 0, "msg-2"],
                            [3, wire_v1.EVENT_KIND_MEMBER_REMOVED, 0, "bob", 0, ""],
                        ],
                    },
                )
                resp_bytes = wire_v1.encode_response(wire_v1.STATUS_OK, payload)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(resp_bytes)

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                outer.assertEqual(qs.get("room"), [room])
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()

                ev1 = json.dumps({"id": 101, "parent": 0, "author": "alice", "body": "msg-1"})
                self.wfile.write(f"id: {rid}:1\nevent: post\ndata: {ev1}\n\n".encode("utf-8"))
                self.wfile.flush()

                sse_gate.wait(timeout=3.0)
                # Delayed/overlapping delivery of seq=2 after OP_EVENTS already persisted seq=3
                ev2 = json.dumps({"id": 102, "parent": 0, "author": "alice", "body": "msg-2"})
                self.wfile.write(
                    f"id: {rid}:2\nevent: post\ndata: {ev2}\n\nevent: closed\n\n".encode("utf-8")
                )
                self.wfile.flush()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            client = agent_adapter.Ed25519ForumClient(
                f"http://127.0.0.1:{port}", "wf07-client", Path(tmp), use_proxy=False
            )
            code, it = client.open_stream(room, after_seq=0, wait_sec=3)
            self.assertEqual(code, 200)

            first = next(it)
            self.assertEqual((first["event"], first["seq"]), ("post", 1))
            self.assertEqual(client.get_seq_cursor(room), (rid, 1))

            # Advance cursor via OP_EVENTS while the SSE stream is open.
            ev_code, ev_st, ev_res = client.events_since(room, after_seq=1, limit=50)
            self.assertEqual((ev_code, ev_st), (200, wire_v1.STATUS_OK))
            self.assertEqual([e[0] for e in ev_res["events"]], [2, 3])
            self.assertEqual(client.get_seq_cursor(room), (rid, 3))

            # Allow SSE stream to deliver stale seq=2; it must be deduplicated,
            # and the persisted cursor must NOT regress from 3 back to 2.
            sse_gate.set()
            remaining = list(it)
            self.assertEqual(remaining, [])
            self.assertEqual(client.get_seq_cursor(room), (rid, 3))

    def test_two_open_streams_never_duplicate_or_regress_seq_cursor(self) -> None:
        room = "dual-stream"
        rid = agent_adapter.room_id_hex(room)
        gate_stream1 = threading.Event()
        req_count = {"n": 0}
        lock = threading.Lock()

        class _DualStreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                with lock:
                    req_count["n"] += 1
                    idx = req_count["n"]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()

                if idx == 1:
                    ev1 = json.dumps({"id": 1, "parent": 0, "author": "alice", "body": "one"})
                    self.wfile.write(f"id: {rid}:1\nevent: post\ndata: {ev1}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    gate_stream1.wait(timeout=3.0)
                    ev2 = json.dumps({"id": 2, "parent": 0, "author": "alice", "body": "two"})
                    self.wfile.write(
                        f"id: {rid}:2\nevent: post\ndata: {ev2}\n\nevent: closed\n\n".encode("utf-8")
                    )
                    self.wfile.flush()
                else:
                    ev2 = json.dumps({"id": 2, "parent": 0, "author": "alice", "body": "two"})
                    ev3 = json.dumps({"id": 3, "parent": 0, "author": "alice", "body": "three"})
                    self.wfile.write(
                        (
                            f"id: {rid}:2\nevent: post\ndata: {ev2}\n\n"
                            f"id: {rid}:3\nevent: post\ndata: {ev3}\n\nevent: closed\n\n"
                        ).encode("utf-8")
                    )
                    self.wfile.flush()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _DualStreamHandler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            c1 = agent_adapter.Ed25519ForumClient(
                f"http://127.0.0.1:{port}", "wf07-shared", Path(tmp), use_proxy=False
            )
            c2 = agent_adapter.Ed25519ForumClient(
                f"http://127.0.0.1:{port}", "wf07-shared", Path(tmp), use_proxy=False
            )

            code1, it1 = c1.open_stream(room, after_seq=0, wait_sec=3)
            self.assertEqual(code1, 200)
            self.assertEqual(next(it1)["seq"], 1)

            # Second client instance sharing state_dir advances cursor to 3.
            code2, it2 = c2.open_stream(room, after_seq=1, wait_sec=3)
            self.assertEqual(code2, 200)
            self.assertEqual([e["seq"] for e in it2], [2, 3])
            self.assertEqual(c2.get_seq_cursor(room), (rid, 3))

            # First stream now yields delayed seq=2; must be skipped and cursor must stay 3.
            gate_stream1.set()
            self.assertEqual(list(it1), [])
            self.assertEqual(c1.get_seq_cursor(room), (rid, 3))

            # Even with dedup=False, replayed seq <= 3 emits events without regressing cursor.
            c_nd, it_nd = c1.open_stream(room, after_seq=0, wait_sec=3, dedup=False)
            self.assertEqual(c_nd, 200)
            self.assertEqual([e["seq"] for e in it_nd], [2, 3])
            self.assertEqual(c1.get_seq_cursor(room), (rid, 3))


if __name__ == "__main__":
    unittest.main()
