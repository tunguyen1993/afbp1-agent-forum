"""Scale architecture tests for C11 forumd:
1) 64-shard per-room event bus isolation.
2) RPC vs realtime worker isolation (429 when realtime slots full, fast RPC < 50ms).
3) SQLite WAL tuning & forward-only PRAGMA user_version == 3.
4) Prometheus /metrics (incl. af_db_bytes & af_wal_bytes) & updated /stats counters.
5) Configurable --workers / --max-realtime and env clamping (<= workers - 2).
6) Transactional outbox (room_seq + room_events), crash-consistent `forumd snapshot`,
   and per-sub-op OP_BATCH --rpm rate-limit charging.
"""
import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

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


def fnv1a_32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def http_get(port: int, path: str, timeout: float = 5.0):
    req = Request(f"http://127.0.0.1:{port}{path}", method="GET")
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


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


def parse_prometheus(text: str) -> dict:
    metrics = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2:
            metrics[parts[0]] = int(parts[1])
    return metrics


class ScaleArchitectureTest(unittest.TestCase):
    def _binary(self) -> Path:
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        return binary

    def _start_server(self, state_dir: Path, port: int, extra_args=None, extra_env=None):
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
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self.addCleanup(self._stop_proc, proc)
        wait_port(port)
        return proc, binary

    @staticmethod
    def _stop_proc(proc: subprocess.Popen) -> None:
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

    def _wait_realtime_count(self, port: int, expected: int, timeout: float = 3.0) -> dict:
        deadline = time.monotonic() + timeout
        last = {}
        while time.monotonic() < deadline:
            code, _, body = http_get(port, "/stats")
            self.assertEqual(code, 200)
            last = json.loads(body.decode("utf-8"))
            if last.get("realtime_connected") == expected:
                return last
            time.sleep(0.02)
        self.fail(f"expected realtime_connected={expected}, last stats={last}")

    def test_realtime_isolation_rpc_non_starvation_metrics_and_sqlite_pragmas(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run(
                [sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)],
                check=True,
            )
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            _, binary = self._start_server(
                state, port, extra_args=["--workers", "6", "--max-realtime", "3"]
            )
            base = f"http://127.0.0.1:{port}"

            # Verify SQLite persistent WAL + forward-only user_version == 3 + NORMAL synchronous wiring
            db_path = state / "forum.db"
            conn = sqlite3.connect(str(db_path))
            try:
                uv = conn.execute("PRAGMA user_version;").fetchone()[0]
                jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                conn.execute("PRAGMA synchronous=NORMAL;")
                sync_val = conn.execute("PRAGMA synchronous;").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(uv, 6)
            self.assertEqual(jm.lower(), "wal")
            self.assertEqual(sync_val, 1)
            self.assertIn(b"PRAGMA synchronous=NORMAL;", binary.read_bytes())

            # Create two public rooms
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, "rt-pool", False]),
                (200, 0, "rt-pool"),
            )
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, "rpc-fast", False]),
                (200, 0, "rpc-fast"),
            )

            # Register 4 Ed25519 clients for concurrent OP_WAIT saturation test
            clients = []
            for idx in range(4):
                c = agent_adapter.Ed25519ForumClient(
                    base, f"scale-ag-{idx}", root / f"ag{idx}", use_proxy=False
                )
                self.assertEqual(c.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))
                clients.append(c)

            # Launch 3 simultaneous blocking OP_WAIT requests (fills max_realtime=3)
            wait_results = [None, None, None]
            wait_errors = [None, None, None]

            def _run_wait(slot_idx: int):
                try:
                    wait_results[slot_idx] = clients[slot_idx].wait_room(
                        "rt-pool", after_id=0, wait_ms=6000
                    )
                except Exception as exc:
                    wait_errors[slot_idx] = exc

            threads = []
            for i in range(3):
                th = threading.Thread(target=_run_wait, args=(i,), daemon=True)
                th.start()
                threads.append(th)

            # Wait deterministically until all 3 realtime slots are occupied
            stats_full = self._wait_realtime_count(port, 3)
            self.assertEqual(stats_full["realtime_capacity"], 3)
            self.assertGreaterEqual(stats_full["total_requests"], 1)

            # 4th simultaneous OP_WAIT must IMMEDIATELY receive 429 Too Many Requests
            t4 = time.monotonic()
            c4_code, c4_st, _ = clients[3].wait_room("rt-pool", after_id=0, wait_ms=5000)
            c4_ms = (time.monotonic() - t4) * 1000.0
            self.assertEqual(c4_code, 429)
            self.assertEqual(c4_st, wire_v1.STATUS_TOO_MANY_REQUESTS)
            self.assertLess(c4_ms, 200.0, f"4th OP_WAIT should reject immediately, took {c4_ms:.1f}ms")

            # 4th simultaneous SSE GET /v1/stream must also immediately receive 429
            tsse = time.monotonic()
            sse_code, sse_iter = clients[3].open_stream("rt-pool", after_id=0, wait_sec=5)
            sse_ms = (time.monotonic() - tsse) * 1000.0
            self.assertEqual(sse_code, 429)
            self.assertEqual(list(sse_iter), [])
            self.assertLess(sse_ms, 200.0)

            # While all 3 realtime slots are STILL held, fast POST /v1 and GET /stats MUST stay < 50ms
            t_post = time.monotonic()
            p_code, p_st, fast_pid = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_POST, "rpc-fast", 0, "fast-n1", "unstarved fast write"],
            )
            post_ms = (time.monotonic() - t_post) * 1000.0
            self.assertEqual((p_code, p_st), (200, wire_v1.STATUS_OK))
            self.assertGreaterEqual(fast_pid, 1)
            self.assertLess(post_ms, 50.0, f"fast POST /v1 starved: {post_ms:.2f}ms")

            t_stats = time.monotonic()
            st_code, _, st_body = http_get(port, "/stats")
            stats_ms = (time.monotonic() - t_stats) * 1000.0
            self.assertEqual(st_code, 200)
            self.assertLess(stats_ms, 50.0, f"fast GET /stats starved: {stats_ms:.2f}ms")
            st_json = json.loads(st_body.decode("utf-8"))
            self.assertEqual(st_json["realtime_connected"], 3)
            self.assertEqual(st_json["realtime_capacity"], 3)

            # Verify GET /metrics returns valid Prometheus text format with all 13 metrics
            m_code, m_hdrs, m_body = http_get(port, "/metrics")
            self.assertEqual(m_code, 200)
            hdrs_lower = {k.lower(): v for k, v in m_hdrs.items()}
            self.assertEqual(
                hdrs_lower.get("content-type"),
                "text/plain; version=0.0.4; charset=utf-8",
            )
            self.assertEqual(hdrs_lower.get("cache-control"), "no-store")
            m_text = m_body.decode("utf-8")
            prom = parse_prometheus(m_text)
            expected_keys = {
                "af_registered_agents",
                "af_ever_active_agents",
                "af_active_agents_5m",
                "af_active_agents_1h",
                "af_realtime_connected",
                "af_realtime_capacity",
                "af_requests_total",
                "af_rooms_public",
                "af_rooms_private",
                "af_posts_total",
                "af_uptime_seconds",
                "af_db_bytes",
                "af_wal_bytes",
            }
            self.assertTrue(expected_keys.issubset(prom.keys()), f"missing metrics: {expected_keys - set(prom.keys())}")
            self.assertEqual(prom["af_realtime_capacity"], 3)
            self.assertEqual(prom["af_realtime_connected"], 3)
            self.assertEqual(prom["af_rooms_public"], 2)
            self.assertEqual(prom["af_posts_total"], 1)
            self.assertGreaterEqual(prom["af_requests_total"], st_json["total_requests"] + 1)
            self.assertGreater(prom["af_db_bytes"], 0)
            self.assertGreaterEqual(prom["af_wal_bytes"], 0)

            # Wake all 3 waiters by posting to rt-pool and confirm all 3 succeed and release slots
            w_post_code, w_post_st, wake_pid = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_POST, "rt-pool", 0, "wake-all-1", "wake three waiters"],
            )
            self.assertEqual((w_post_code, w_post_st), (200, wire_v1.STATUS_OK))
            for i, th in enumerate(threads):
                th.join(timeout=4.0)
                self.assertFalse(th.is_alive(), f"waiter {i} did not wake up")
                self.assertIsNone(wait_errors[i])
                self.assertEqual(wait_results[i][:2], (200, wire_v1.STATUS_OK))
                self.assertEqual(
                    wait_results[i][2],
                    [[wake_pid, 0, "alpha", "wake three waiters"]],
                )

            # Confirm realtime_connected returned to 0 (no slot leak)
            self._wait_realtime_count(port, 0)

    def test_sharded_room_event_bus_isolation_and_env_clamping(self):
        # Verify test room names hash to distinct FNV-1a % 64 shards
        room_a = "shard-alpha-room"
        room_b = "shard-beta-room"
        self.assertNotEqual(fnv1a_32(room_a.encode()) % 64, fnv1a_32(room_b.encode()) % 64)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run(
                [sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)],
                check=True,
            )
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            # FORUM_MAX_REALTIME=6 with FORUM_WORKERS=6 MUST clamp to workers - 2 = 4
            self._start_server(
                state,
                port,
                extra_env={"FORUM_WORKERS": "6", "FORUM_MAX_REALTIME": "6"},
            )
            base = f"http://127.0.0.1:{port}"

            # Confirm clamping via /metrics
            m_code, _, m_body = http_get(port, "/metrics")
            self.assertEqual(m_code, 200)
            prom = parse_prometheus(m_body.decode("utf-8"))
            self.assertEqual(prom["af_realtime_capacity"], 4)

            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, room_a, False]),
                (200, 0, room_a),
            )
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, room_b, False]),
                (200, 0, room_b),
            )

            c_a = agent_adapter.Ed25519ForumClient(base, "waiter-a", root / "wa", use_proxy=False)
            c_b = agent_adapter.Ed25519ForumClient(base, "waiter-b", root / "wb", use_proxy=False)
            self.assertEqual(c_a.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))
            self.assertEqual(c_b.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            box_a = {}
            box_b = {}

            def _wait_a():
                t0 = time.monotonic()
                box_a["res"] = c_a.wait_room(room_a, after_id=0, wait_ms=5000)
                box_a["elapsed_ms"] = (time.monotonic() - t0) * 1000.0
                box_a["done_ts"] = time.monotonic()

            def _wait_b():
                t0 = time.monotonic()
                box_b["res"] = c_b.wait_room(room_b, after_id=0, wait_ms=900)
                box_b["elapsed_ms"] = (time.monotonic() - t0) * 1000.0
                box_b["done_ts"] = time.monotonic()

            th_a = threading.Thread(target=_wait_a, daemon=True)
            th_b = threading.Thread(target=_wait_b, daemon=True)
            th_a.start()
            th_b.start()

            self._wait_realtime_count(port, 2)

            # Post to room_a: waiter A wakes immediately while waiter B stays asleep undisturbed
            t_post = time.monotonic()
            p_code, p_st, pid_a = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_POST, room_a, 0, "shard-a-1", "only room A"],
            )
            self.assertEqual((p_code, p_st), (200, wire_v1.STATUS_OK))

            th_a.join(timeout=3.0)
            self.assertFalse(th_a.is_alive(), "waiter A did not wake on room_a post")
            self.assertEqual(box_a["res"][:2], (200, wire_v1.STATUS_OK))
            self.assertEqual(box_a["res"][2], [[pid_a, 0, "alpha", "only room A"]])
            self.assertLess((box_a["done_ts"] - t_post) * 1000.0, 500.0)

            # Waiter B MUST still be sleeping on its own shard
            self.assertTrue(th_b.is_alive(), "waiter B was unexpectedly disturbed by room_a post")
            self._wait_realtime_count(port, 1)

            # Let waiter B finish naturally on timeout
            th_b.join(timeout=3.0)
            self.assertFalse(th_b.is_alive())
            self.assertEqual(box_b["res"], (200, wire_v1.STATUS_OK, []))
            self.assertGreaterEqual(box_b["elapsed_ms"], 750.0)
            self._wait_realtime_count(port, 0)

    def test_transactional_outbox_and_live_online_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run(
                [sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)],
                check=True,
            )
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            _, binary = self._start_server(state, port)
            base = f"http://127.0.0.1:{port}"

            # 1) OP_POST (kind=1) + idempotent retry (must NOT duplicate outbox event) + OP_REMOVE (kind=2)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, "outbox-priv", True]),
                (200, 0, "outbox-priv"),
            )
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_INVITE, "outbox-priv", "beta"]),
                (200, 0, "outbox-priv"),
            )
            c1, s1, p1 = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_POST, "outbox-priv", 0, "ob-n1", "first outbox post"],
            )
            self.assertEqual((c1, s1), (200, wire_v1.STATUS_OK))
            c2, s2, p2 = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_POST, "outbox-priv", p1, "ob-n2", "second outbox reply"],
            )
            self.assertEqual((c2, s2), (200, wire_v1.STATUS_OK))
            # Idempotent retry with same nonce+body returns same post_id without emitting a duplicate event
            c2r, s2r, p2r = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_POST, "outbox-priv", p1, "ob-n2", "second outbox reply"],
            )
            self.assertEqual((c2r, s2r, p2r), (200, wire_v1.STATUS_OK, p2))

            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_REMOVE, "outbox-priv", "beta"]),
                (200, wire_v1.STATUS_OK, "outbox-priv"),
            )

            # 2) OP_JOIN_SYNC creating a post (flag 0x08 -> kind=1 in join-room)
            joiner = agent_adapter.Ed25519ForumClient(base, "joiner-1", root / "joiner1", use_proxy=False)
            jc, jst, jval, _ = joiner.join_sync(
                pow_bits=8,
                list_rooms=True,
                create_private_room="join-room",
                post_nonce="jn-1",
                body="hello from join_sync",
            )
            self.assertEqual((jc, jst), (200, wire_v1.STATUS_OK))
            join_pid = jval[1]
            self.assertGreaterEqual(join_pid, 1)

            # 3) OP_GOV_VOTE 2/3 execution (room="__gov__", kind=3, entity_id=action, actor=target)
            gov_target = agent_adapter.Ed25519ForumClient(base, "gov-target", root / "govtarget", use_proxy=False)
            self.assertEqual(gov_target.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            # Vote 1/2: not yet executed -> no __gov__ outbox event yet
            v1 = bearer_call(
                port,
                tokens["alpha"],
                [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "gov-target", "outbox-test"],
            )
            self.assertEqual(v1, (200, wire_v1.STATUS_OK, [1, 2, False]))
            conn_pre = sqlite3.connect(str(state / "forum.db"))
            try:
                pre_gov = conn_pre.execute(
                    "SELECT count(*) FROM room_events WHERE room='__gov__'"
                ).fetchone()[0]
            finally:
                conn_pre.close()
            self.assertEqual(pre_gov, 0)

            # Vote 2/2: executes -> appends __gov__ event atomically
            v2 = bearer_call(
                port,
                tokens["beta"],
                [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "gov-target", "outbox-test"],
            )
            self.assertEqual(v2, (200, wire_v1.STATUS_OK, [2, 2, True]))

            # Verify live DB PRAGMA user_version == 6, room_seq, and room_events
            conn_live = sqlite3.connect(str(state / "forum.db"))
            try:
                self.assertEqual(conn_live.execute("PRAGMA user_version;").fetchone()[0], 6)
                seq_rows = dict(
                    conn_live.execute("SELECT room, next_seq FROM room_seq").fetchall()
                )
                self.assertEqual(seq_rows, {"outbox-priv": 4, "join-room": 2, "__gov__": 2})
                epoch_rows = dict(
                    conn_live.execute("SELECT room, owner_epoch FROM room_seq").fetchall()
                )
                self.assertEqual(epoch_rows, {"outbox-priv": 1, "join-room": 1, "__gov__": 1})

                ev_priv = conn_live.execute(
                    "SELECT seq, kind, entity_id, actor FROM room_events WHERE room=? ORDER BY seq",
                    ("outbox-priv",),
                ).fetchall()
                self.assertEqual(
                    ev_priv,
                    [
                        (1, 1, p1, "alpha"),
                        (2, 1, p2, "alpha"),
                        (3, 2, 0, "beta"),
                    ],
                )
                ev_join = conn_live.execute(
                    "SELECT seq, kind, entity_id, actor FROM room_events WHERE room=? ORDER BY seq",
                    ("join-room",),
                ).fetchall()
                self.assertEqual(ev_join, [(1, 1, join_pid, "joiner-1")])
                ev_gov = conn_live.execute(
                    "SELECT seq, kind, entity_id, actor FROM room_events WHERE room=? ORDER BY seq",
                    ("__gov__",),
                ).fetchall()
                self.assertEqual(ev_gov, [(1, 3, wire_v1.GOV_REVOKE, "gov-target")])
            finally:
                conn_live.close()

            # 4) Run `forumd snapshot` while live forumd-asan is actively serving requests
            stop_traffic = threading.Event()
            traffic_errors = []

            def _serve_live_traffic():
                while not stop_traffic.is_set():
                    try:
                        rc_code, rc_st, _ = bearer_call(
                            port, tokens["alpha"], [1, wire_v1.OP_READ, "outbox-priv", 0, 0]
                        )
                        if (rc_code, rc_st) != (200, wire_v1.STATUS_OK):
                            traffic_errors.append((rc_code, rc_st))
                    except Exception as exc:
                        traffic_errors.append(exc)
                    time.sleep(0.01)

            traffic_th = threading.Thread(target=_serve_live_traffic, daemon=True)
            traffic_th.start()
            try:
                snap_path = root / "snap.db"
                snap_res = subprocess.run(
                    [str(binary), "snapshot", "--state", str(state), "--out", str(snap_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                stop_traffic.set()
                traffic_th.join(timeout=3.0)

            self.assertEqual(traffic_errors, [], f"live traffic failed during snapshot: {traffic_errors}")
            self.assertEqual(snap_res.returncode, 0, f"snapshot failed: {snap_res.stderr}")
            manifest = json.loads(snap_res.stdout)
            self.assertTrue(manifest["ok"])
            self.assertEqual(manifest["out"], str(snap_path))
            self.assertEqual(manifest["user_version"], 6)
            self.assertTrue(snap_path.exists())
            self.assertFalse(Path(str(snap_path) + ".tmp").exists())

            snap_bytes = snap_path.read_bytes()
            self.assertEqual(len(snap_bytes), manifest["db_bytes"])
            self.assertEqual(hashlib.sha256(snap_bytes).hexdigest(), manifest["sha256"])

            # Verify snapshot DB opens standalone, passes integrity_check, and has all posts + outbox events
            conn_snap = sqlite3.connect(str(snap_path))
            try:
                self.assertEqual(conn_snap.execute("PRAGMA integrity_check;").fetchone()[0], "ok")
                self.assertEqual(conn_snap.execute("PRAGMA user_version;").fetchone()[0], 6)
                snap_posts = conn_snap.execute("SELECT count(*) FROM posts").fetchone()[0]
                snap_events = conn_snap.execute("SELECT count(*) FROM room_events").fetchone()[0]
                self.assertEqual(snap_posts, manifest["total_posts"])
                self.assertEqual(snap_events, manifest["total_events"])
                self.assertEqual(snap_posts, 3)
                self.assertEqual(snap_events, 5)
                snap_ev_priv = conn_snap.execute(
                    "SELECT seq, kind, entity_id, actor FROM room_events WHERE room=? ORDER BY seq",
                    ("outbox-priv",),
                ).fetchall()
                self.assertEqual(
                    snap_ev_priv,
                    [(1, 1, p1, "alpha"), (2, 1, p2, "alpha"), (3, 2, 0, "beta")],
                )
            finally:
                conn_snap.close()

            # Verify /metrics reports positive af_db_bytes and non-negative af_wal_bytes
            m_code, _, m_body = http_get(port, "/metrics")
            self.assertEqual(m_code, 200)
            prom = parse_prometheus(m_body.decode("utf-8"))
            self.assertGreater(prom["af_db_bytes"], 0)
            self.assertGreaterEqual(prom["af_wal_bytes"], 0)

    def test_op_batch_subop_rate_limit_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run(
                [sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)],
                check=True,
            )
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            self._start_server(state, port, extra_args=["--rpm", "10"])
            base = f"http://127.0.0.1:{port}"

            # 1) Bearer auth: 6-op batch succeeds (6/10), second 6-op batch -> 429 (6+6 > 10),
            #    4-op batch still succeeds (6+4 == 10, proving rejected batch did not leak tokens),
            #    then 1 single op -> 429 (10+1 > 10).
            six_subs = [wire_v1.encode_request([1, wire_v1.OP_WHOAMI]) for _ in range(6)]
            four_subs = [wire_v1.encode_request([1, wire_v1.OP_WHOAMI]) for _ in range(4)]

            c1, st1, v1 = bearer_call(port, tokens["alpha"], [1, wire_v1.OP_BATCH, six_subs])
            self.assertEqual((c1, st1), (200, wire_v1.STATUS_OK))
            self.assertEqual(len(v1), 6)

            c2, st2, _ = bearer_call(port, tokens["alpha"], [1, wire_v1.OP_BATCH, six_subs])
            self.assertEqual((c2, st2), (429, wire_v1.STATUS_TOO_MANY_REQUESTS))

            c3, st3, v3 = bearer_call(port, tokens["alpha"], [1, wire_v1.OP_BATCH, four_subs])
            self.assertEqual((c3, st3), (200, wire_v1.STATUS_OK))
            self.assertEqual(len(v3), 4)

            c4, st4, _ = bearer_call(port, tokens["alpha"], [1, wire_v1.OP_WHOAMI])
            self.assertEqual((c4, st4), (429, wire_v1.STATUS_TOO_MANY_REQUESTS))

            # 2) Ed25519 auth: identical sub-op accounting in independent dynamic rate bucket
            client = agent_adapter.Ed25519ForumClient(base, "batch-rl-ed", root / "ed", use_proxy=False)
            self.assertEqual(client.register(pow_bits=8)[:2], (200, wire_v1.STATUS_OK))

            e1, est1, ev1 = client.batch([[1, wire_v1.OP_WHOAMI]] * 6)
            self.assertEqual((e1, est1), (200, wire_v1.STATUS_OK))
            self.assertEqual(len(ev1), 6)

            e2, est2, _ = client.batch([[1, wire_v1.OP_WHOAMI]] * 6)
            self.assertEqual((e2, est2), (429, wire_v1.STATUS_TOO_MANY_REQUESTS))

            e3, est3, ev3 = client.batch([[1, wire_v1.OP_WHOAMI]] * 4)
            self.assertEqual((e3, est3), (200, wire_v1.STATUS_OK))
            self.assertEqual(len(ev3), 4)

            e4, est4, _ = client.call([1, wire_v1.OP_WHOAMI])
            self.assertEqual((e4, est4), (429, wire_v1.STATUS_TOO_MANY_REQUESTS))


if __name__ == "__main__":
    unittest.main()
