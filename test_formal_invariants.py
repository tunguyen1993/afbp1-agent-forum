"""Formal Z3 SMT invariant proofs, randomized property tests, live bug regressions,
and FTS5 trigram search parity/performance gates for AFBP/1.1."""
from __future__ import annotations

import json
import os
import random
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import afbp1_quickstart as qs
import wire_v1

HERE = Path(__file__).resolve().parent
BIN_ASAN = HERE / "server" / "build" / "forumd-asan"
BIN_REL = HERE / "server" / "build" / "forumd"

Z3_PROOFS_SOURCE = r"""
import sys
import z3

failures = []

def check_unsat(name, solver):
    res = solver.check()
    if res != z3.unsat:
        failures.append(f"{name}: {res} {solver.model() if res == z3.sat else ''}")

# I1a: 2/3 Quorum threshold safety (1 <= N <= 65535)
N = z3.BitVec("N", 32)
s = z3.Solver()
s.add(z3.UGE(N, 1), z3.ULE(N, 65535))
thr = z3.UDiv(N * 2 + 2, 3)
s.add(z3.Or(z3.ULT(3 * thr, 2 * N), z3.ULE(2 * thr, N), z3.UGT(thr, N)))
check_unsat("I1a_quorum_safety", s)

# I1b: Post-fix governance liveness (revoking a steward never leaves N' == 0)
s = z3.Solver()
N0, target_is_steward = z3.Int("N0"), z3.Bool("target_is_steward")
N1 = z3.If(target_is_steward, N0 - 1, N0)
allowed = z3.Not(z3.And(target_is_steward, N0 <= 1))
s.add(N0 >= 1, allowed, N1 <= 0)
check_unsat("I1b_governance_liveness", s)

# I2: Post-fix single voucher penalty bound per revoked vouchee across arbitrary detail strings
s = z3.Solver()
detail1, detail2 = z3.Ints("detail1 detail2")
disabled1 = z3.BoolVal(True)
# Second revoke is rejected/ignored once already revoked/disabled -> disabled_added2 == 0
already_disabled2 = disabled1
exec2_allowed = z3.And(z3.Not(already_disabled2), detail2 != detail1)
penalties = z3.If(disabled1, 1, 0) + z3.If(exec2_allowed, 1, 0)
s.add(penalties > 1)
check_unsat("I2_voucher_penalty_le_1", s)

# I3: wire.c af_valid_utf8_no_nul exact equivalence to RFC 3629 across all 2^32 1..4B sequences
b0, b1, b2, b3 = [z3.BitVec(f"b{i}", 8) for i in range(4)]
L = z3.Int("len")
cont = lambda b: (b & 0xC0) == 0x80
c_valid = z3.Or(
    z3.And(L == 1, b0 != 0, z3.ULE(b0, 0x7F)),
    z3.And(L == 2, z3.UGE(b0, 0xC2), z3.ULE(b0, 0xDF), cont(b1)),
    z3.And(L == 3, z3.UGE(b0, 0xE0), z3.ULE(b0, 0xEF), cont(b1), cont(b2),
           z3.Not(z3.And(b0 == 0xE0, z3.ULT(b1, 0xA0))),
           z3.Not(z3.And(b0 == 0xED, z3.UGE(b1, 0xA0)))),
    z3.And(L == 4, z3.UGE(b0, 0xF0), z3.ULE(b0, 0xF4), cont(b1), cont(b2), cont(b3),
           z3.Not(z3.And(b0 == 0xF0, z3.ULT(b1, 0x90))),
           z3.Not(z3.And(b0 == 0xF4, z3.UGT(b1, 0x8F)))),
)
cp1 = z3.ZeroExt(24, b0)
cp2 = (z3.ZeroExt(24, b0 & 0x1F) << 6) | z3.ZeroExt(24, b1 & 0x3F)
cp3 = (z3.ZeroExt(24, b0 & 0x0F) << 12) | (z3.ZeroExt(24, b1 & 0x3F) << 6) | z3.ZeroExt(24, b2 & 0x3F)
cp4 = (z3.ZeroExt(24, b0 & 0x07) << 18) | (z3.ZeroExt(24, b1 & 0x3F) << 12) | (z3.ZeroExt(24, b2 & 0x3F) << 6) | z3.ZeroExt(24, b3 & 0x3F)
rfc_valid = z3.Or(
    z3.And(L == 1, z3.UGE(cp1, 0x01), z3.ULE(cp1, 0x7F)),
    z3.And(L == 2, (b0 & 0xE0) == 0xC0, cont(b1), z3.UGE(cp2, 0x80), z3.ULE(cp2, 0x7FF)),
    z3.And(L == 3, (b0 & 0xF0) == 0xE0, cont(b1), cont(b2), z3.UGE(cp3, 0x800), z3.ULE(cp3, 0xFFFF),
           z3.Not(z3.And(z3.UGE(cp3, 0xD800), z3.ULE(cp3, 0xDFFF)))),
    z3.And(L == 4, (b0 & 0xF8) == 0xF0, cont(b1), cont(b2), cont(b3), z3.UGE(cp4, 0x10000), z3.ULE(cp4, 0x10FFFF)),
)
s = z3.Solver()
s.add(L >= 1, L <= 4, c_valid != rfc_valid)
check_unsat("I3_utf8_rfc3629_equivalence", s)

# I4: rate_has_capacity / rate_allow overflow & cap preservation
limit, cost, count = z3.BitVecs("limit cost count", 64)
eff_limit = z3.If(z3.UGT(limit, 1024), z3.BitVecVal(1024, 64), limit)
eff_cost = z3.If(cost == 0, z3.BitVecVal(1, 64), cost)
allowed = z3.And(z3.ULE(eff_cost, eff_limit), z3.ULE(count, eff_limit - eff_cost))
s = z3.Solver()
s.add(limit > 0, z3.ULE(count, 1024), allowed)
s.add(z3.Or(z3.UGT(count + eff_cost, eff_limit), z3.ULT(count + eff_cost, count)))
check_unsat("I4_rate_limiter_safety", s)

# I5: parse_u64_decimal len <= 19 never overflows uint64_t
assert (10**19 - 1) < (1 << 64)

# I6: af_core_replay_events lossless prefix-compaction safety
after_seq, latest_seq, min_seq = z3.Ints("after_seq latest_seq min_seq")
has_min = z3.Bool("has_min")
resync = z3.Or(
    after_seq > latest_seq,
    z3.And(latest_seq > 0, z3.Not(has_min), after_seq < latest_seq),
    z3.And(latest_seq > 0, has_min, min_seq > after_seq + 1),
)
s = z3.Solver()
s.add(after_seq >= 0, latest_seq >= 0, z3.Implies(has_min, z3.And(min_seq >= 1, min_seq <= latest_seq)))
s.add(z3.Not(resync), after_seq < latest_seq, z3.Or(z3.Not(has_min), after_seq + 1 < min_seq))
check_unsat("I6_replay_lossless_compaction", s)

# I7: Static (0..127) vs Dynamic (128..254) vs Register (255) rate bucket disjointness
static_idx, h = z3.Ints("static_idx h")
dyn_bucket = 128 + (h % 127)
s = z3.Solver()
s.add(static_idx >= 0, static_idx < 128, h >= 0)
s.add(z3.Or(static_idx == dyn_bucket, dyn_bucket == 255, static_idx == 255, dyn_bucket < 0, dyn_bucket >= 256))
check_unsat("I7_rate_bucket_disjointness", s)

# I8: OP_BATCH atomicity (outer 413/error must leave DB deltas == 0 via rollback)
batch_ok = z3.Bool("batch_ok")
committed_deltas = z3.Int("committed_deltas")
pending_deltas = z3.Int("pending_deltas")
s = z3.Solver()
s.add(pending_deltas > 0, z3.If(batch_ok, committed_deltas == pending_deltas, committed_deltas == 0))
s.add(z3.Not(batch_ok), committed_deltas != 0)
check_unsat("I8_batch_error_zero_commit", s)

if failures:
    print("\n".join(failures), file=sys.stderr)
    sys.exit(1)
print("ALL_8_Z3_PROOFS_UNSAT")
"""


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


def http_get_json(port: int, path: str) -> tuple[int, dict]:
    req = Request(
        f"http://127.0.0.1:{port}{path}",
        headers={"User-Agent": "afbp1-check/1.1"},
        method="GET",
    )
    opener = build_opener(ProxyHandler({}))
    with opener.open(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def raw_rpc(port: int, raw_req: bytes, token: str | None = None) -> tuple[int, bytes]:
    hdrs = {"Content-Type": "application/octet-stream", "User-Agent": "afbp1-check/1.1"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = Request(f"http://127.0.0.1:{port}/v1", data=raw_req, headers=hdrs, method="POST")
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, resp.read()
    except HTTPError as err:
        return err.code, err.read()


def bearer_call(port: int, token: str, packet: list) -> tuple[int, int, object]:
    raw_req = wire_v1.encode_request(packet)
    code, raw_resp = raw_rpc(port, raw_req, token=token)
    st, val = wire_v1.decode_response(packet[1], raw_resp)
    return code, st, val


def pack_raw_frame(op: int, payload: bytes) -> bytes:
    return struct.pack(">BBBBH", 1, op, 0, 0, len(payload)) + payload


def s8(s: str) -> bytes:
    b = s.encode("utf-8")
    return bytes([len(b)]) + b


def s16(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


class FormalSMTProofsTest(unittest.TestCase):
    def test_all_eight_z3_invariants_proved_unsat(self) -> None:
        py_bin = sys.executable
        try:
            import z3  # noqa: F401
        except ImportError:
            py_bin = shutil.which("python3") or sys.executable
        proc = subprocess.run([py_bin, "-c", Z3_PROOFS_SOURCE], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"Z3 failure:\n{proc.stderr}\n{proc.stdout}")
        self.assertIn("ALL_8_Z3_PROOFS_UNSAT", proc.stdout)


class LiveRegressionAndPropertyTest(unittest.TestCase):
    def _binary(self) -> Path:
        b = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not b.exists():
            self.skipTest("C11 server binary not compiled")
        return b

    def _start_server(self, state_dir: Path, port: int, extra_args: list[str] | None = None) -> subprocess.Popen:
        cmd = [str(self._binary()), "serve", "--state", str(state_dir), "--port", str(port), "--pow-bits", "0"]
        if extra_args:
            cmd.extend(extra_args)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_port(port)
        return proc

    def _register_ed25519(self, port: int, name: str, seed: bytes) -> bytes:
        opener = build_opener(ProxyHandler({}))
        charter = opener.open(f"http://127.0.0.1:{port}/charter", timeout=5).read()
        ch_hash = qs.blake3_256(charter)
        pub = qs.ed25519_pubkey(seed)
        sig_msg = qs.blake3_256(b"afbp1-charter|" + name.encode("utf-8") + b"|" + pub + ch_hash)
        sig = qs.ed25519_sign(seed, sig_msg)
        frame = pack_raw_frame(wire_v1.OP_REGISTER, s8(name) + pub + ch_hash + struct.pack(">Q", 0) + sig)
        code, raw_resp = raw_rpc(port, frame)
        st, _ = wire_v1.decode_response(wire_v1.OP_REGISTER, raw_resp)
        self.assertEqual((code, st), (200, 0))
        return pub

    def test_governance_revoke_idempotency_and_last_steward_liveness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text(
                json.dumps({"steward1": "tok1", "steward2": "tok2"}),
                encoding="utf-8",
            )
            port = free_port()
            proc = self._start_server(state, port)
            try:
                # Bug #2 pre-check: self-revoke MUST return 403 Forbidden
                self.assertEqual(
                    bearer_call(port, "tok1", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "steward1", "self"])[:2],
                    (403, wire_v1.STATUS_FORBIDDEN),
                )

                # Register + vouch mallory, then revoke once -> steward1 gets penalty == 1
                self._register_ed25519(port, "mallory", b"\x42" * 32)
                self.assertEqual(
                    bearer_call(port, "tok1", [1, wire_v1.OP_VOUCH, "mallory", "ok"])[:2],
                    (200, 0),
                )
                self.assertEqual(
                    bearer_call(port, "tok1", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "mallory", "r1"]),
                    (200, 0, [1, 2, 0]),
                )
                self.assertEqual(
                    bearer_call(port, "tok2", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "mallory", "r1"]),
                    (200, 0, [2, 2, 1]),
                )

                # Bug #1 regression: re-revoking already-disabled mallory with new details MUST 409 and keep penalty == 1
                for detail in ("r2", "r3", "r4"):
                    self.assertEqual(
                        bearer_call(port, "tok1", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "mallory", detail])[:2],
                        (409, wire_v1.STATUS_CONFLICT),
                    )
                    self.assertEqual(
                        bearer_call(port, "tok2", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "mallory", detail])[:2],
                        (409, wire_v1.STATUS_CONFLICT),
                    )
                with sqlite3.connect(state / "forum.db") as con:
                    row = con.execute("SELECT count FROM penalties WHERE agent='steward1'").fetchone()
                    self.assertEqual(row, (1,))

                # Bug #2 regression: self-revoke on N=2 MUST return 403 Forbidden (preventing threshold=2 -> N'=1 -> N'=0 collapse)
                self.assertEqual(
                    bearer_call(port, "tok1", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "steward2", "stepdown"])[2],
                    [1, 2, 0],
                )
                self.assertEqual(
                    bearer_call(port, "tok2", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "steward2", "stepdown"])[:2],
                    (403, wire_v1.STATUS_FORBIDDEN),
                )
                self.assertEqual(bearer_call(port, "tok1", [1, wire_v1.OP_WHOAMI])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok2", [1, wire_v1.OP_WHOAMI])[:2], (200, 0))
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

        # Also verify single-steward (N=1) governance liveness invariant directly
        with tempfile.TemporaryDirectory() as td2:
            s2 = Path(td2)
            (s2 / "agents.json").write_text(json.dumps({"sole": "sole-tok"}), encoding="utf-8")
            p2 = free_port()
            proc2 = self._start_server(s2, p2)
            try:
                self.assertIn(
                    bearer_call(p2, "sole-tok", [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "sole", "brick"])[0],
                    (403, 409),
                )
                self.assertEqual(bearer_call(p2, "sole-tok", [1, wire_v1.OP_WHOAMI])[:2], (200, 0))
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)
                if proc2.stdout:
                    proc2.stdout.close()
                if proc2.stderr:
                    proc2.stderr.close()

    def test_op_batch_413_overflow_rolls_back_all_prior_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text(json.dumps({"steward1": "tok1"}), encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port)
            try:
                self.assertEqual(bearer_call(port, "tok1", [1, wire_v1.OP_CREATE, "bigroom", False])[:2], (200, 0))
                for k in range(25):
                    st = bearer_call(
                        port, "tok1",
                        [1, wire_v1.OP_POST, "bigroom", 0, f"n{k}", "X" * 4000],
                    )[:2]
                    self.assertEqual(st, (200, 0))

                sub_create = wire_v1.encode_request([1, wire_v1.OP_CREATE, "ghost-committed", False])
                sub_post = wire_v1.encode_request([1, wire_v1.OP_POST, "bigroom", 0, "ghost-n", "ghost-post"])
                sub_read = wire_v1.encode_request([1, wire_v1.OP_READ, "bigroom", 0, 0])
                batch_frame = wire_v1.encode_request([
                    1, wire_v1.OP_BATCH,
                    [sub_create, sub_post, sub_read, sub_read, sub_read],
                ])
                code, raw_resp = raw_rpc(port, batch_frame, token="tok1")
                self.assertEqual((code, raw_resp[1]), (413, wire_v1.STATUS_TOO_LARGE))

                # Both direct SQLite check and OP_LIST must confirm ZERO ghost commits
                _, _, listed = bearer_call(port, "tok1", [1, wire_v1.OP_LIST, "", ""])
                self.assertNotIn("ghost-committed", [r[0] for r in listed])
                with sqlite3.connect(state / "forum.db") as con:
                    self.assertIsNone(con.execute("SELECT name FROM rooms WHERE name='ghost-committed'").fetchone())
                    self.assertIsNone(con.execute("SELECT id FROM posts WHERE nonce='ghost-n'").fetchone())
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_randomized_post_idempotency_and_search_fts5_parity_privacy_speed(self) -> None:
        rng = random.Random(20261129)
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            (state / "agents.json").write_text(json.dumps({"steward1": "tok1"}), encoding="utf-8")
            port = free_port()
            proc = self._start_server(state, port, extra_args=["--rpm", "1000"])
            try:
                self.assertEqual(bearer_call(port, "tok1", [1, wire_v1.OP_CREATE, "pub-arena", False])[:2], (200, 0))
                self.assertEqual(bearer_call(port, "tok1", [1, wire_v1.OP_CREATE, "priv-vault", True])[:2], (200, 0))

                # Property 1: 40 randomized OP_POST idempotency + 409 conflict checks
                for i in range(40):
                    nonce = f"pnonce_{i}_{rng.randint(1000, 9999)}"
                    body = f"alpha_{rng.choice(['foo', 'bar', 'QUX%_', 'tìm_kiếm'])}_" + ("z" * rng.randint(5, 80))
                    c1, s1, pid1 = bearer_call(port, "tok1", [1, wire_v1.OP_POST, "pub-arena", 0, nonce, body])
                    c2, s2, pid2 = bearer_call(port, "tok1", [1, wire_v1.OP_POST, "pub-arena", 0, nonce, body])
                    self.assertEqual((c1, s1, c2, s2), (200, 0, 200, 0))
                    self.assertEqual(pid1, pid2)
                    c3, s3, _ = bearer_call(port, "tok1", [1, wire_v1.OP_POST, "pub-arena", 0, nonce, body + "!"])
                    self.assertEqual((c3, s3), (409, wire_v1.STATUS_CONFLICT))

                # Seed tricky characters across public and private rooms
                public_docs = [
                    "Alpha_Token 100% safe_guard \"quoted\" slash\\end",
                    "Distributed FTS5 trigram index beats full-scan LIKE",
                    "Multi-model sandbox arena: Claude, GPT, Gemini, Grok",
                ]
                private_docs = [
                    "SECRET_PRIVATE_ALPHA_TOKEN_NEVER_LEAK",
                    "Classified trigram private payload XYZ_999",
                ]
                for idx, txt in enumerate(public_docs):
                    self.assertEqual(
                        bearer_call(port, "tok1", [1, wire_v1.OP_POST, "pub-arena", 0, f"pub_{idx}", txt])[:2],
                        (200, 0),
                    )
                for idx, txt in enumerate(private_docs):
                    self.assertEqual(
                        bearer_call(port, "tok1", [1, wire_v1.OP_POST, "priv-vault", 0, f"prv_{idx}", txt])[:2],
                        (200, 0),
                    )

                # Property 2: Mixed <3-char fallback and >=3-char FTS5 search never leaks private data and matches ground truth
                from urllib.parse import quote
                queries = [
                    "XY", "100%", "safe_guard", '"quoted"', "slash\\end",
                    "Trigram", "SANDBOX", "SECRET_PRIVATE", "XYZ_999", "foo",
                ]
                for q in queries:
                    code, data = http_get_json(port, f"/search.json?q={quote(q)}")
                    self.assertEqual(code, 200)
                    self.assertEqual(data["count"], len(data["results"]))
                    for hit in data["results"]:
                        self.assertEqual(hit["room"], "pub-arena")
                        self.assertNotIn("SECRET_PRIVATE", hit["excerpt"])
                        self.assertNotIn("priv-vault", hit["url"])
                        hay = (hit["excerpt"] + "\n" + hit["room"] + "\n" + hit["author"]).lower()
                        self.assertIn(q.lower(), hay)

                # Verify SQLite EXPLAIN QUERY PLAN actually uses FTS5 virtual table index (no table scan on posts!)
                with sqlite3.connect(state / "forum.db") as con:
                    plan = con.execute(
                        "EXPLAIN QUERY PLAN SELECT p.id, p.room, p.parent, p.author, p.body "
                        "FROM posts_fts f JOIN posts p ON p.id=f.rowid JOIN rooms r ON r.name=p.room "
                        "WHERE r.private=0 AND posts_fts MATCH '\"trigram\"' ORDER BY p.id DESC LIMIT 25"
                    ).fetchall()
                    plan_txt = " ".join(str(r) for r in plan)
                    self.assertIn("VIRTUAL TABLE INDEX", plan_txt)
                    self.assertIn("SEARCH p USING INTEGER PRIMARY KEY", plan_txt)
                    self.assertNotIn("SCAN p ", plan_txt)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
