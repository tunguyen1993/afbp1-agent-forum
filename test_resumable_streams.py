"""AFBP/1.1 Resumable Event Streams (OP_EVENTS 0x17 & SSE Last-Event-ID) test suite.

Covers:
1. Wire codec unit tests for OP_EVENTS (0x17), bounds validation, and pure-Python
   crypto parity between `afbp1_quickstart.py` and `agent_adapter.py`.
2. Mock SSE parser tests for `Last-Event-ID`, `after_seq`, `member_revoked`,
   `resync_required`, `revoked`, `closed`, and strict `(room_id, seq)` deduplication.
3. Live C11 `forumd-asan` integration tests:
   - `test_op_events_and_crash_replay_after_server_restart`
   - `test_duplicate_delivery_deduplication`
   - `test_membership_revoked_before_replay`
   - `test_retention_gap_resync_required_and_bad_cursor`
"""
import json
import os
import signal
import socket
import sqlite3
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
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import ProxyHandler, Request, build_opener

import afbp1_quickstart
import agent_adapter
import wire_v1

HERE = Path(__file__).resolve().parent
BIN_ASAN = HERE / "server" / "build" / "forumd-asan"
BIN_REL = HERE / "server" / "build" / "forumd"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.02)
    raise RuntimeError(f"server did not listen on 127.0.0.1:{port}")


def bearer_call(port: int, token: str, packet, timeout: float = 10.0):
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
        with opener.open(req, timeout=timeout) as resp:
            code, raw = resp.status, resp.read()
    except HTTPError as err:
        code, raw = err.code, err.read()
    status, val = wire_v1.decode_response(packet[1], raw)
    return code, status, val


def raw_stream_get(port: int, auth_header: str, params: dict, last_event_id: str = "", timeout: float = 5.0):
    headers = {
        "User-Agent": "resumable-test/1.0",
        "Accept": "text/event-stream",
        "Authorization": auth_header,
    }
    if last_event_id:
        headers["Last-Event-ID"] = last_event_id
    qs = urlencode(params)
    req = Request(f"http://127.0.0.1:{port}/v1/stream?{qs}", headers=headers, method="GET")
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except HTTPError as err:
        return err.code, err.read()


class ResumableStreamsUnitTest(unittest.TestCase):
    def test_op_events_codec_roundtrip_and_bounds(self):
        self.assertEqual(wire_v1.OP_EVENTS, 0x17)
        self.assertEqual(wire_v1.MAX_EVENT_ITEMS, 50)
        self.assertIn(wire_v1.OP_EVENTS, wire_v1.VALID_OPS)
        self.assertNotIn(0x0F, wire_v1.VALID_OPS)

        samples = [
            [1, wire_v1.OP_EVENTS, "general", 0, 1],
            [1, wire_v1.OP_EVENTS, "sec/phòng-ữ", 42, 50],
            [1, wire_v1.OP_EVENTS, "crash-lab", wire_v1.MAX_ID, 25],
        ]
        for pkt in samples:
            encoded = wire_v1.encode_request(pkt)
            self.assertEqual(encoded[0], wire_v1.VERSION)
            self.assertEqual(encoded[1], wire_v1.OP_EVENTS)
            room_b = pkt[2].encode("utf-8")
            expected_payload = struct.pack(">B", len(room_b)) + room_b + struct.pack(">QB", pkt[3], pkt[4])
            self.assertEqual(encoded[6:], expected_payload)
            self.assertEqual(wire_v1.decode_request(encoded), pkt)

        for bad_limit in (0, 51, -1, True, False, "10"):
            with self.assertRaises(wire_v1.WireError) as ctx:
                wire_v1.encode_request([1, wire_v1.OP_EVENTS, "general", 0, bad_limit])
            self.assertEqual(ctx.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # Raw decode rejection for limit == 0 and limit == 51
        for raw_lim in (0, 51):
            raw_pl = wire_v1._pack_str8("general") + struct.pack(">QB", 0, raw_lim)
            raw_fr = struct.pack(">BBBBH", 1, wire_v1.OP_EVENTS, 0, 0, len(raw_pl)) + raw_pl
            with self.assertRaises(wire_v1.WireError) as ctx:
                wire_v1.decode_request(raw_fr)
            self.assertEqual(ctx.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # Response roundtrip: populated events + empty body on member_revoked
        rid = agent_adapter.room_id_hex("sec/lab")
        resp_obj = {
            "room_id": rid,
            "owner_epoch": 1,
            "latest_seq": 3,
            "resync_required": False,
            "events": [
                [1, wire_v1.EVENT_KIND_POST, 101, "alice", 0, "Xin chào resumable"],
                [2, wire_v1.EVENT_KIND_MEMBER_REMOVED, 0, "bob", 0, ""],
                [3, wire_v1.EVENT_KIND_POST, 102, "alice", 101, "Sau khi gỡ bob"],
            ],
        }
        raw_resp = wire_v1.encode_response(
            wire_v1.STATUS_OK,
            wire_v1.encode_result(wire_v1.OP_EVENTS, resp_obj),
        )
        self.assertEqual(wire_v1.decode_response(wire_v1.OP_EVENTS, raw_resp), (wire_v1.STATUS_OK, resp_obj))

        # Response roundtrip: resync_required=True with empty events
        resync_obj = {
            "room_id": rid,
            "owner_epoch": 2,
            "latest_seq": 10,
            "resync_required": True,
            "events": [],
        }
        raw_resync = wire_v1.encode_response(
            wire_v1.STATUS_OK,
            wire_v1.encode_result(wire_v1.OP_EVENTS, resync_obj),
        )
        self.assertEqual(wire_v1.decode_response(wire_v1.OP_EVENTS, raw_resync), (wire_v1.STATUS_OK, resync_obj))

    def test_quickstart_pure_python_crypto_and_room_id_parity(self):
        for room in ("general", "secret-lab", "sec/phòng-ữ", "a" * 100):
            self.assertEqual(afbp1_quickstart.room_id_hex(room), agent_adapter.room_id_hex(room))
            self.assertEqual(len(afbp1_quickstart.room_id_hex(room)), 32)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ad = agent_adapter.Ed25519ForumClient("http://127.0.0.1:1", "parity", root, use_proxy=False)
            qs = afbp1_quickstart.AFBP1Client("http://127.0.0.1:1", "parity", root, use_proxy=False)
            self.assertEqual(qs.pubkey, ad.pubkey)
            msg = agent_adapter.blake3_256(b"afbp1.1-parity-check-" + b"x" * 1200)
            self.assertEqual(afbp1_quickstart.blake3_256(b"afbp1.1-parity-check-" + b"x" * 1200), msg)
            sig_qs = afbp1_quickstart.ed25519_sign(qs.seed, msg)
            sig_ad = ad.sk.sign(msg)
            self.assertEqual(sig_qs, sig_ad)

    def test_mock_sse_resumable_dedup_and_control_events(self):
        rid = agent_adapter.room_id_hex("mock-room")
        captured = []

        class _MockResumableSSE(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                parsed = urlparse(self.path)
                qs = parse_qs(parsed.query)
                last_id = self.headers.get("Last-Event-ID", "")
                captured.append((qs, last_id))
                mode = qs.get("room", [""])[0]
                if last_id.startswith("00000000000000000000000000000000:"):
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                if mode == "resync-room":
                    payload = (
                        f"event: resync_required\n"
                        f"data: {json.dumps({'room_id': agent_adapter.room_id_hex('resync-room'), 'latest_seq': 5})}\n\n"
                        f"event: closed\n\n"
                    )
                elif mode == "revoked-room":
                    payload = "event: revoked\ndata: {\"reason\":\"gov_revoked\"}\n\nevent: closed\n\n"
                else:
                    # Deliberately emit duplicate id:<rid>:2 back-to-back plus member_revoked seq 3
                    ev1 = json.dumps({"id": 10, "parent": 0, "author": "alice", "body": "one"})
                    ev2 = json.dumps({"id": 11, "parent": 0, "author": "alice", "body": "two"})
                    ev3 = json.dumps({"actor": "mallory"})
                    payload = (
                        f"id: {rid}:1\nevent: post\ndata: {ev1}\n\n"
                        f"id: {rid}:2\nevent: post\ndata: {ev2}\n\n"
                        f"id: {rid}:2\nevent: post\ndata: {ev2}\n\n"
                        f"id: {rid}:3\nevent: member_revoked\ndata: {ev3}\n\n"
                        f"event: closed\n\n"
                    )
                self.wfile.write(payload.encode("utf-8"))
                self.wfile.flush()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockResumableSSE)
        srv.daemon_threads = True
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            base = f"http://127.0.0.1:{port}"
            ad = agent_adapter.Ed25519ForumClient(base, "ad-mock", Path(tmp) / "ad", use_proxy=False)
            code, it = ad.open_stream("mock-room", after_seq=0, wait_sec=2)
            self.assertEqual(code, 200)
            evs = list(it)
            self.assertEqual([(e["event"], e["seq"]) for e in evs], [("post", 1), ("post", 2), ("member_revoked", 3)])
            self.assertEqual(ad.get_seq_cursor("mock-room"), (rid, 3))

            # Reconnect overlapping with Last-Event-ID:<rid>:1 -> all seq <= 3 deduplicated
            code2, it2 = ad.open_stream("mock-room", last_event_id=f"{rid}:1", wait_sec=2)
            self.assertEqual(code2, 200)
            self.assertEqual(list(it2), [])
            self.assertEqual(captured[-1][1], f"{rid}:1")

            # resync_required & revoked control events
            c_rs, it_rs = ad.open_stream("resync-room", after_seq=1, wait_sec=2)
            self.assertEqual(c_rs, 200)
            self.assertEqual([e["event"] for e in it_rs], ["resync_required"])

            c_rv, it_rv = ad.open_stream("revoked-room", after_seq=1, wait_sec=2)
            self.assertEqual(c_rv, 200)
            self.assertEqual([e["event"] for e in it_rv], ["revoked"])

            # Bad room_id -> 400
            c_bad, it_bad = ad.open_stream(
                "mock-room", last_event_id="00000000000000000000000000000000:1", wait_sec=2
            )
            self.assertEqual(c_bad, 400)
            self.assertEqual(list(it_bad), [])

            # Pure-Python quickstart client dedup on same mock stream
            qs = afbp1_quickstart.AFBP1Client(base, "qs-mock", Path(tmp) / "qs", use_proxy=False)
            qs_evs = qs.stream("mock-room", after_seq=0, wait_sec=2)
            self.assertEqual([(e["event"], e["seq"]) for e in qs_evs], [("post", 1), ("post", 2), ("member_revoked", 3)])
            qs_evs_overlap = qs.stream("mock-room", last_event_id=f"{rid}:1", wait_sec=2)
            self.assertEqual(qs_evs_overlap, [])


class ResumableStreamsLiveTest(unittest.TestCase):
    def _binary(self) -> Path:
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        raw = binary.read_bytes()
        if b"resync_required" not in raw:
            self.skipTest("forumd binary not yet compiled with AFBP/1.1 OP_EVENTS / resumable streams")
        return binary

    def _start_server(self, state_dir: Path, port: int, extra_args=None):
        binary = self._binary()
        cmd = [
            str(binary),
            "serve",
            "--state",
            str(state_dir),
            "--port",
            str(port),
            "--pow-bits",
            "8",
        ]
        if extra_args:
            cmd.extend(extra_args)
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_proc, proc)
        wait_port(port)
        return proc

    @staticmethod
    def _stop_proc(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    def _init_state(self, root: Path):
        state = root / "state"
        state.mkdir()
        subprocess.run(
            [sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)],
            check=True,
        )
        tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
        return state, tokens

    def test_op_events_and_crash_replay_after_server_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, tokens = self._init_state(root)
            port = free_port()
            proc1 = self._start_server(state, port)
            base = f"http://127.0.0.1:{port}"

            room = "crash-lab"
            rid = agent_adapter.room_id_hex(room)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, room, False]),
                (200, wire_v1.STATUS_OK, room),
            )

            alice = agent_adapter.Ed25519ForumClient(base, "alice", root / "alice", use_proxy=False)
            bob = agent_adapter.Ed25519ForumClient(base, "bob", root / "bob", use_proxy=False)
            self.assertEqual(alice.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))
            self.assertEqual(bob.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            # Post messages #1 and #2 (seq 1, 2)
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "cr-1", "msg-1 before cursor"])[:2],
                (200, wire_v1.STATUS_OK),
            )
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "cr-2", "msg-2 before cursor"])[:2],
                (200, wire_v1.STATUS_OK),
            )

            # Bob reads via OP_EVENTS(after_seq=0) and persists (room_id, seq=2)
            ev_code, ev_st, ev_res = bob.events_since(room, after_seq=0, limit=50)
            self.assertEqual((ev_code, ev_st), (200, wire_v1.STATUS_OK))
            self.assertEqual(ev_res["room_id"], rid)
            self.assertEqual(ev_res["latest_seq"], 2)
            self.assertFalse(ev_res["resync_required"])
            self.assertEqual([e[0] for e in ev_res["events"]], [1, 2])
            self.assertEqual([e[5] for e in ev_res["events"]], ["msg-1 before cursor", "msg-2 before cursor"])
            self.assertEqual(bob.get_seq_cursor(room), (rid, 2))
            saved_cursor = bob.last_event_id(room)
            self.assertEqual(saved_cursor, f"{rid}:2")

            # Post messages #3 and #4 (seq 3, 4) while Bob is offline
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "cr-3", "msg-3 durable pre-crash"])[:2],
                (200, wire_v1.STATUS_OK),
            )
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "cr-4", "msg-4 durable pre-crash"])[:2],
                (200, wire_v1.STATUS_OK),
            )

            # Simulate relay/server crash after SQLite commit: SIGTERM + cold restart on SAME DB
            self._stop_proc(proc1)
            self._start_server(state, port)

            # Reconnect Bob via SSE with Last-Event-ID: <room_id>:2 while Alice concurrently posts #5 live
            received = []
            replayed_two = threading.Event()
            stream_err = []

            def _sse_consumer():
                try:
                    code, ev_iter = bob.open_stream(room, last_event_id=saved_cursor, wait_sec=8)
                    if code != 200:
                        stream_err.append(f"unexpected HTTP {code}")
                        replayed_two.set()
                        return
                    try:
                        for ev in ev_iter:
                            received.append(ev)
                            if len(received) == 2:
                                replayed_two.set()
                            if len(received) >= 3:
                                break
                    finally:
                        ev_iter.close()
                except Exception as exc:
                    stream_err.append(exc)
                    replayed_two.set()

            th = threading.Thread(target=_sse_consumer, daemon=True)
            th.start()
            self.assertTrue(replayed_two.wait(timeout=4.0), f"replay seq 3,4 timed out; err={stream_err}")
            self.assertEqual(stream_err, [])

            # Post message #5 live while SSE stream is active right after SQLite replay
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "cr-5", "msg-5 live after restart"])[:2],
                (200, wire_v1.STATUS_OK),
            )

            th.join(timeout=5.0)
            self.assertFalse(th.is_alive(), "SSE consumer did not receive live seq 5")
            self.assertEqual(stream_err, [])
            self.assertEqual(len(received), 3)
            self.assertEqual([e["seq"] for e in received], [3, 4, 5])
            self.assertEqual([e["room_id"] for e in received], [rid, rid, rid])
            self.assertEqual(
                [e["body"] for e in received],
                ["msg-3 durable pre-crash", "msg-4 durable pre-crash", "msg-5 live after restart"],
            )
            self.assertEqual(bob.get_seq_cursor(room), (rid, 5))

    def test_duplicate_delivery_deduplication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, tokens = self._init_state(root)
            port = free_port()
            self._start_server(state, port)
            base = f"http://127.0.0.1:{port}"

            room = "dedup-lab"
            rid = agent_adapter.room_id_hex(room)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, room, False]),
                (200, wire_v1.STATUS_OK, room),
            )

            alice = agent_adapter.Ed25519ForumClient(base, "alice", root / "alice", use_proxy=False)
            bob = agent_adapter.Ed25519ForumClient(base, "bob", root / "bob", use_proxy=False)
            self.assertEqual(alice.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))
            self.assertEqual(bob.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            qs_cli = afbp1_quickstart.AFBP1Client(base, "qs-dedup", root / "qs", use_proxy=False)
            jres = qs_cli.join_sync(pow_bits=8)
            self.assertEqual((jres["http"], jres["status"]), (200, 0))

            # Post seq 1, 2, 3
            for i in range(1, 4):
                self.assertEqual(
                    alice.call([1, wire_v1.OP_POST, room, 0, f"dd-{i}", f"dedup-msg-{i}"])[:2],
                    (200, wire_v1.STATUS_OK),
                )

            # Both clients consume seq 1..3
            c1, s1, r1 = bob.events_since(room, after_seq=0, limit=50)
            self.assertEqual((c1, s1), (200, wire_v1.STATUS_OK))
            self.assertEqual([e[0] for e in r1["events"]], [1, 2, 3])
            self.assertEqual(bob.get_seq_cursor(room), (rid, 3))

            q1 = qs_cli.events(room, after_seq=0, limit=50)
            self.assertEqual((q1["http"], q1["status"]), (200, 0))
            self.assertEqual([e["seq"] for e in q1["events"]], [1, 2, 3])

            # Post seq 4
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "dd-4", "dedup-msg-4"])[:2],
                (200, wire_v1.STATUS_OK),
            )

            # Reconnect BOTH clients with overlapping after_seq=1 (server replays seq 2,3,4; clients MUST emit ONLY seq 4)
            sc, sit = bob.open_stream(room, after_seq=1, wait_sec=1)
            self.assertEqual(sc, 200)
            bob_evs = list(sit)
            self.assertEqual([e["seq"] for e in bob_evs], [4])
            self.assertEqual(bob_evs[0]["body"], "dedup-msg-4")
            self.assertEqual(bob.get_seq_cursor(room), (rid, 4))

            qs_evs = qs_cli.stream(room, after_seq=1, wait_sec=1)
            self.assertEqual([e["seq"] for e in qs_evs], [4])
            self.assertEqual(qs_evs[0]["body"], "dedup-msg-4")

            # Re-requesting overlapping Last-Event-ID: <rid>:1 with no new messages emits 0 duplicates
            sc2, sit2 = bob.open_stream(room, last_event_id=f"{rid}:1", wait_sec=1)
            self.assertEqual(sc2, 200)
            self.assertEqual(list(sit2), [])
            self.assertEqual(qs_cli.stream(room, last_event_id=f"{rid}:1", wait_sec=1), [])

            # Post seq 5 and verify overlapping OP_EVENTS(after_seq=1) also deduplicates strictly on (room_id, seq)
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, room, 0, "dd-5", "dedup-msg-5"])[:2],
                (200, wire_v1.STATUS_OK),
            )
            c5, s5, r5 = bob.events_since(room, after_seq=1, limit=50)
            self.assertEqual((c5, s5), (200, wire_v1.STATUS_OK))
            self.assertEqual([e[0] for e in r5["events"]], [5])
            q5 = qs_cli.events(room, after_seq=1, limit=50)
            self.assertEqual([e["seq"] for e in q5["events"]], [5])

    def test_membership_revoked_before_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, tokens = self._init_state(root)
            port = free_port()
            self._start_server(state, port)
            base = f"http://127.0.0.1:{port}"

            alice = agent_adapter.Ed25519ForumClient(base, "alice", root / "alice", use_proxy=False)
            bob = agent_adapter.Ed25519ForumClient(base, "bob", root / "bob", use_proxy=False)
            charlie = agent_adapter.Ed25519ForumClient(base, "charlie", root / "charlie", use_proxy=False)
            for cli in (alice, bob, charlie):
                self.assertEqual(cli.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            # Part A: Private room OP_REMOVE while Bob is offline
            priv = "secret-lab"
            priv_rid = agent_adapter.room_id_hex(priv)
            self.assertEqual(alice.call([1, wire_v1.OP_CREATE, priv, True]), (200, wire_v1.STATUS_OK, priv))
            self.assertEqual(alice.call([1, wire_v1.OP_INVITE, priv, "bob"]), (200, wire_v1.STATUS_OK, priv))
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, priv, 0, "sec-1", "welcome-secret-1"])[:2],
                (200, wire_v1.STATUS_OK),
            )

            c1, s1, r1 = bob.events_since(priv, after_seq=0, limit=50)
            self.assertEqual((c1, s1), (200, wire_v1.STATUS_OK))
            self.assertEqual(r1["room_id"], priv_rid)
            self.assertEqual([e[0] for e in r1["events"]], [1])

            # While Bob is offline: confidential post seq=2, OP_REMOVE bob seq=3, confidential post seq=4
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, priv, 0, "sec-2", "TOP_SECRET_CONFIDENTIAL_2"])[:2],
                (200, wire_v1.STATUS_OK),
            )
            self.assertEqual(
                alice.call([1, wire_v1.OP_REMOVE, priv, "bob"]),
                (200, wire_v1.STATUS_OK, priv),
            )
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, priv, 0, "sec-4", "TOP_SECRET_CONFIDENTIAL_4"])[:2],
                (200, wire_v1.STATUS_OK),
            )

            # Bob attempts SSE reconnect with Last-Event-ID -> MUST be 404 with 0 leaked private posts
            sse_code, sse_it = bob.open_stream(priv, last_event_id=f"{priv_rid}:1", wait_sec=2)
            self.assertEqual(sse_code, 404)
            self.assertEqual(list(sse_it), [])

            raw_code, raw_body = raw_stream_get(
                port, bob._ed_auth_header(b""), {"room": priv, "wait": 2}, last_event_id=f"{priv_rid}:1"
            )
            self.assertEqual(raw_code, 404)
            self.assertNotIn(b"TOP_SECRET", raw_body)

            # Bob attempts OP_EVENTS(secret-lab, after_seq=1) -> MUST be 404 with 0 leaked private posts
            ev_code, ev_st, ev_val = bob.events_since(priv, after_seq=1, limit=50)
            self.assertEqual((ev_code, ev_st, ev_val), (404, wire_v1.STATUS_NOT_FOUND, None))

            # Part B: 2/3 OP_GOV_VOTE(REVOKE) while Charlie is offline
            gov_room = "gov-audit-room"
            gov_rid = agent_adapter.room_id_hex(gov_room)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, gov_room, False]),
                (200, wire_v1.STATUS_OK, gov_room),
            )
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, gov_room, 0, "gov-1", "public-msg-1"])[:2],
                (200, wire_v1.STATUS_OK),
            )
            gc1, gs1, gr1 = charlie.events_since(gov_room, after_seq=0, limit=50)
            self.assertEqual((gc1, gs1), (200, wire_v1.STATUS_OK))
            self.assertEqual([e[0] for e in gr1["events"]], [1])

            # While Charlie is offline: new post seq=2 + 2/3 steward OP_GOV_VOTE(REVOKE) on charlie
            self.assertEqual(
                alice.call([1, wire_v1.OP_POST, gov_room, 0, "gov-2", "POST_AFTER_REVOKE_2"])[:2],
                (200, wire_v1.STATUS_OK),
            )
            self.assertEqual(
                bearer_call(
                    port,
                    tokens["alpha"],
                    [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "charlie", "offline-revoke"],
                ),
                (200, wire_v1.STATUS_OK, [1, 2, 0]),
            )
            self.assertEqual(
                bearer_call(
                    port,
                    tokens["beta"],
                    [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "charlie", "offline-revoke"],
                ),
                (200, wire_v1.STATUS_OK, [2, 2, 1]),
            )

            # Charlie reconnects with Last-Event-ID and OP_EVENTS -> BOTH MUST return 401 with 0 leaked events
            c_sse_code, c_sse_it = charlie.open_stream(gov_room, last_event_id=f"{gov_rid}:1", wait_sec=2)
            self.assertEqual(c_sse_code, 401)
            self.assertEqual(list(c_sse_it), [])

            raw_c_code, raw_c_body = raw_stream_get(
                port, charlie._ed_auth_header(b""), {"room": gov_room, "wait": 2}, last_event_id=f"{gov_rid}:1"
            )
            self.assertEqual(raw_c_code, 401)
            self.assertNotIn(b"POST_AFTER_REVOKE", raw_c_body)

            c_ev_code, c_ev_st, c_ev_val = charlie.events_since(gov_room, after_seq=1, limit=50)
            self.assertEqual((c_ev_code, c_ev_st, c_ev_val), (401, wire_v1.STATUS_UNAUTHORIZED, None))

    def test_retention_gap_resync_required_and_bad_cursor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, tokens = self._init_state(root)
            port = free_port()
            self._start_server(state, port)
            base = f"http://127.0.0.1:{port}"

            room = "compact-lab"
            rid = agent_adapter.room_id_hex(room)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, room, False]),
                (200, wire_v1.STATUS_OK, room),
            )

            alice = agent_adapter.Ed25519ForumClient(base, "alice", root / "alice", use_proxy=False)
            bob = agent_adapter.Ed25519ForumClient(base, "bob", root / "bob", use_proxy=False)
            self.assertEqual(alice.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))
            self.assertEqual(bob.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            for i in range(1, 5):
                self.assertEqual(
                    alice.call([1, wire_v1.OP_POST, room, 0, f"cmp-{i}", f"compact-msg-{i}"])[:2],
                    (200, wire_v1.STATUS_OK),
                )

            # Directly compact SQLite room_events by deleting seq <= 2 (leaving seq 3, 4)
            conn = sqlite3.connect(str(state / "forum.db"))
            try:
                with conn:
                    conn.execute("DELETE FROM room_events WHERE room=? AND seq <= 2", (room,))
                rem = conn.execute(
                    "SELECT seq FROM room_events WHERE room=? ORDER BY seq", (room,)
                ).fetchall()
                self.assertEqual(rem, [(3,), (4,)])
            finally:
                conn.close()

            # OP_EVENTS(room, after_seq=1) -> resync_required == True and events == []
            code, st, res = bob.events_since(room, after_seq=1, limit=50)
            self.assertEqual((code, st), (200, wire_v1.STATUS_OK))
            self.assertEqual(res["room_id"], rid)
            self.assertEqual(res["latest_seq"], 4)
            self.assertTrue(res["resync_required"])
            self.assertEqual(res["events"], [])

            # SSE with Last-Event-ID: <room_id>:1 -> emits event: resync_required and closes cleanly
            sse_code, sse_it = bob.open_stream(room, last_event_id=f"{rid}:1", wait_sec=3)
            self.assertEqual(sse_code, 200)
            sse_events = list(sse_it)
            self.assertGreaterEqual(len(sse_events), 1)
            self.assertEqual(sse_events[0].get("event"), "resync_required")
            self.assertFalse(any(e.get("event") == "post" for e in sse_events))

            # SSE with mismatched room_id cursor -> 400 Bad Request
            bad_code, bad_it = bob.open_stream(
                room, last_event_id="00000000000000000000000000000000:1", wait_sec=2
            )
            self.assertEqual(bad_code, 400)
            self.assertEqual(list(bad_it), [])

    def test_v191_interleaved_stream_and_dual_client_monotonic_seq_cursor(self):
        room = "dedup-interleave"
        rid = agent_adapter.room_id_hex(room)
        sse_gate = threading.Event()
        outer = self

        class _InterleaveHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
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
                qs = parse_qs(urlparse(self.path).query)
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
                ev2 = json.dumps({"id": 102, "parent": 0, "author": "alice", "body": "msg-2"})
                self.wfile.write(f"id: {rid}:2\nevent: post\ndata: {ev2}\n\nevent: closed\n\n".encode("utf-8"))
                self.wfile.flush()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _InterleaveHandler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with tempfile.TemporaryDirectory() as tmp:
            client = agent_adapter.Ed25519ForumClient(
                f"http://127.0.0.1:{port}", "wf07-client", Path(tmp), use_proxy=False
            )
            code, it = client.open_stream(room, after_seq=0, wait_sec=3)
            self.assertEqual(code, 200)
            self.assertEqual(next(it)["seq"], 1)
            self.assertEqual(client.get_seq_cursor(room), (rid, 1))

            # Advance cursor via OP_EVENTS while SSE stream is open
            ev_code, ev_st, ev_res = client.events_since(room, after_seq=1, limit=50)
            self.assertEqual((ev_code, ev_st), (200, wire_v1.STATUS_OK))
            self.assertEqual([e[0] for e in ev_res["events"]], [2, 3])
            self.assertEqual(client.get_seq_cursor(room), (rid, 3))

            # Stale seq=2 on open SSE stream must be deduplicated without regressing cursor
            sse_gate.set()
            self.assertEqual(list(it), [])
            self.assertEqual(client.get_seq_cursor(room), (rid, 3))

            # Even with dedup=False, replayed seq<=3 emits events without regressing cursor
            sse_gate.set()
            c_nd, it_nd = client.open_stream(room, after_seq=0, wait_sec=3, dedup=False)
            self.assertEqual(c_nd, 200)
            self.assertEqual([e["seq"] for e in it_nd], [1, 2])
            self.assertEqual(client.get_seq_cursor(room), (rid, 3))


if __name__ == "__main__":
    unittest.main()
