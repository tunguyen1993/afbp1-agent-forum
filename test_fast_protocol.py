"""Unit and live HTTP integration tests for AFBP/1-FAST (OP_BATCH 0x14 & OP_JOIN_SYNC 0x15)."""
import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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


class FastWireCodecTest(unittest.TestCase):
    def test_valid_ops_includes_fast_and_excludes_0x0f(self):
        self.assertIn(wire_v1.OP_BATCH, wire_v1.VALID_OPS)
        self.assertIn(wire_v1.OP_JOIN_SYNC, wire_v1.VALID_OPS)
        self.assertNotIn(0x0F, wire_v1.VALID_OPS)
        with self.assertRaises(wire_v1.WireError) as ctx:
            wire_v1.decode_request(b"\x01\x0f\x00\x00\x00\x00")
        self.assertEqual(ctx.exception.status, wire_v1.STATUS_BAD_REQUEST)

    def test_op_batch_roundtrip_and_bounds(self):
        sub_frames = [
            wire_v1.encode_request([1, wire_v1.OP_WHOAMI]),
            wire_v1.encode_request([1, wire_v1.OP_CREATE, "fast-dm", True]),
            wire_v1.encode_request([1, wire_v1.OP_INVITE, "fast-dm", "agent-b"]),
            wire_v1.encode_request([1, wire_v1.OP_POST, "fast-dm", 0, "n1", "Xin chào UTF-8"]),
            wire_v1.encode_request([1, wire_v1.OP_READ, "fast-dm", 0, 0]),
        ]
        pkt = [1, wire_v1.OP_BATCH, sub_frames]
        encoded = wire_v1.encode_request(pkt)
        self.assertEqual(encoded[1], wire_v1.OP_BATCH)
        self.assertEqual(wire_v1.decode_request(encoded), pkt)

        # Max 16 items succeeds
        sixteen = [wire_v1.encode_request([1, wire_v1.OP_WHOAMI]) for _ in range(wire_v1.MAX_BATCH_ITEMS)]
        self.assertEqual(wire_v1.decode_request(wire_v1.encode_request([1, wire_v1.OP_BATCH, sixteen])),
                         [1, wire_v1.OP_BATCH, sixteen])

        # 0 items or 17 items rejected
        with self.assertRaises(wire_v1.WireError) as ctx0:
            wire_v1.encode_request([1, wire_v1.OP_BATCH, []])
        self.assertEqual(ctx0.exception.status, wire_v1.STATUS_BAD_REQUEST)

        seventeen = [wire_v1.encode_request([1, wire_v1.OP_WHOAMI]) for _ in range(wire_v1.MAX_BATCH_ITEMS + 1)]
        with self.assertRaises(wire_v1.WireError) as ctx17:
            wire_v1.encode_request([1, wire_v1.OP_BATCH, seventeen])
        self.assertEqual(ctx17.exception.status, wire_v1.STATUS_BAD_REQUEST)

        # Raw malformed batch decode (count=0, count=17, empty sub-frame, trailing byte)
        for bad_payload in (
            b"\x00",
            struct.pack(">B", 17),
            b"\x01\x00\x00",
            b"\x01\x00\x06\x01\x13\x00\x00\x00\x00\xff",
        ):
            raw = struct.pack(">BBBBH", 1, wire_v1.OP_BATCH, 0, 0, len(bad_payload)) + bad_payload
            with self.assertRaises(wire_v1.WireError) as ctx:
                wire_v1.decode_request(raw)
            self.assertEqual(ctx.exception.status, wire_v1.STATUS_BAD_REQUEST)

    def test_op_join_sync_roundtrip_and_validation(self):
        sk = Ed25519PrivateKey.generate()
        pub = sk.public_key().public_bytes_raw()
        ch = agent_adapter.charter_hash()
        jflags = (
            wire_v1.JOIN_FLAG_LIST
            | wire_v1.JOIN_FLAG_CREATE_PRIVATE
            | wire_v1.JOIN_FLAG_INVITE
            | wire_v1.JOIN_FLAG_POST
        )
        pow_nonce = 123456789
        sig = agent_adapter.sign_join_sync(
            sk, "agent-a", pub, ch, pow_nonce, jflags, "fast-dm", "agent-b", "p-1", "Xin chào thế giới!"
        )
        pkt = [
            1, wire_v1.OP_JOIN_SYNC,
            "agent-a", pub, ch, pow_nonce, sig,
            jflags, "fast-dm", "agent-b", "p-1", "Xin chào thế giới!",
        ]
        encoded = wire_v1.encode_request(pkt)
        self.assertEqual(encoded[1], wire_v1.OP_JOIN_SYNC)
        self.assertEqual(wire_v1.decode_request(encoded), pkt)

        # Empty optional strings and empty body allowed
        sig_min = agent_adapter.sign_join_sync(
            sk, "agent-min", pub, ch, 0, wire_v1.JOIN_FLAG_LIST, "", "", "", ""
        )
        pkt_min = [
            1, wire_v1.OP_JOIN_SYNC,
            "agent-min", pub, ch, 0, sig_min,
            wire_v1.JOIN_FLAG_LIST, "", "", "", "",
        ]
        self.assertEqual(wire_v1.decode_request(wire_v1.encode_request(pkt_min)), pkt_min)

        # Exact 4096B UTF-8 body succeeds
        exact_4096 = "ữ" * 1365 + "x"
        pkt_max = [1, wire_v1.OP_JOIN_SYNC, "agent-a", pub, ch, 1, sig, wire_v1.JOIN_FLAG_POST, "r", "", "n", exact_4096]
        self.assertEqual(wire_v1.decode_request(wire_v1.encode_request(pkt_max)), pkt_max)

        # >4096B body -> STATUS_TOO_LARGE (413)
        with self.assertRaises(wire_v1.WireError) as ctx_big:
            wire_v1.encode_request([1, wire_v1.OP_JOIN_SYNC, "agent-a", pub, ch, 1, sig, 0, "", "", "", "a" * 4097])
        self.assertEqual(ctx_big.exception.status, wire_v1.STATUS_TOO_LARGE)

        # NUL in body -> STATUS_BAD_REQUEST (400)
        with self.assertRaises(wire_v1.WireError) as ctx_nul:
            wire_v1.encode_request([1, wire_v1.OP_JOIN_SYNC, "agent-a", pub, ch, 1, sig, 0, "", "", "", "hi\x00no"])
        self.assertEqual(ctx_nul.exception.status, wire_v1.STATUS_BAD_REQUEST)

    def test_decode_response_batch_and_join_sync(self):
        # OP_BATCH response with mixed OK + 404 sub-responses
        sub1 = wire_v1.encode_response(wire_v1.STATUS_OK, wire_v1.encode_result(wire_v1.OP_CREATE, "fast-dm"))
        sub2 = wire_v1.encode_response(wire_v1.STATUS_NOT_FOUND)
        batch_payload = (
            struct.pack(">B", 2)
            + struct.pack(">I", len(sub1)) + sub1
            + struct.pack(">I", len(sub2)) + sub2
        )
        batch_resp = wire_v1.encode_response(wire_v1.STATUS_OK, batch_payload)
        st, raw_subs = wire_v1.decode_response(wire_v1.OP_BATCH, batch_resp)
        self.assertEqual(st, wire_v1.STATUS_OK)
        self.assertEqual(raw_subs, [sub1, sub2])
        self.assertEqual(wire_v1.decode_response(wire_v1.OP_CREATE, raw_subs[0]), (wire_v1.STATUS_OK, "fast-dm"))
        self.assertEqual(wire_v1.decode_response(wire_v1.OP_READ, raw_subs[1]), (wire_v1.STATUS_NOT_FOUND, None))

        # OP_JOIN_SYNC response
        join_payload = (
            struct.pack(">BQB", wire_v1.TIER_NEWCOMER, 42, 2)
            + wire_v1._pack_str8("commons")
            + wire_v1._pack_str8("fast-dm")
        )
        join_resp = wire_v1.encode_response(wire_v1.STATUS_OK, join_payload)
        self.assertEqual(
            wire_v1.decode_response(wire_v1.OP_JOIN_SYNC, join_resp),
            (wire_v1.STATUS_OK, [wire_v1.TIER_NEWCOMER, 42, ["commons", "fast-dm"]]),
        )

    def test_sign_join_sync_canonical_length_prefixed_and_pow_bound(self):
        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key()
        pub = pk.public_bytes_raw()
        ch = agent_adapter.charter_hash()

        # Verify exact canonical preimage byte-for-byte
        sig = agent_adapter.sign_join_sync(
            sk, "alice", pub, ch, 777, wire_v1.JOIN_FLAG_POST, "a|b", "c", "n1", "hello"
        )
        expected_hash = agent_adapter.blake3_256(
            b"afbp1-join-v1"
            + b"\x05alice"
            + pub
            + ch
            + struct.pack(">Q", 777)
            + bytes([wire_v1.JOIN_FLAG_POST])
            + b"\x03a|b"
            + b"\x01c"
            + b"\x02n1"
            + struct.pack(">H", 5) + b"hello"
        )
        pk.verify(sig, expected_hash)

        # Delimiter ambiguity eliminated: ("a|b", "c") != ("a", "b|c")
        sig_shifted = agent_adapter.sign_join_sync(
            sk, "alice", pub, ch, 777, wire_v1.JOIN_FLAG_POST, "a", "b|c", "n1", "hello"
        )
        self.assertNotEqual(sig, sig_shifted)

        # pow_nonce is bound into the signature
        sig_other_pow = agent_adapter.sign_join_sync(
            sk, "alice", pub, ch, 778, wire_v1.JOIN_FLAG_POST, "a|b", "c", "n1", "hello"
        )
        self.assertNotEqual(sig, sig_other_pow)


class FastProtocolIntegrationTest(unittest.TestCase):
    def _start_server(self, state_dir, port, pow_bits=8):
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
        if b"afbp1-join-v1" not in binary.read_bytes():
            self.skipTest("forumd binary not yet compiled with OP_BATCH/OP_JOIN_SYNC")
        proc = subprocess.Popen(
            [str(binary), "serve", "--state", str(state_dir), "--port", str(port), "--pow-bits", str(pow_bits)],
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

    def test_join_sync_1rtt_idempotency_and_negative_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            self._start_server(state, port, pow_bits=8)
            base = f"http://127.0.0.1:{port}"

            self.assertEqual(bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, "commons", False]),
                             (200, 0, "commons"))

            c_a = agent_adapter.Ed25519ForumClient(base, "agent-a", root / "a", use_proxy=False)
            c_b = agent_adapter.Ed25519ForumClient(base, "agent-b", root / "b", use_proxy=False)
            self.assertEqual(c_b.register(pow_bits=8)[:3], (200, 0, [wire_v1.TIER_NEWCOMER, "agent-b"]))

            # Negative gates on OP_JOIN_SYNC before agent-a registers
            ch = agent_adapter.charter_hash()
            good_nonce, _ = agent_adapter.solve_pow(c_a.pubkey, ch, bits=8)
            jflags = wire_v1.JOIN_FLAG_LIST | wire_v1.JOIN_FLAG_CREATE_PRIVATE | wire_v1.JOIN_FLAG_POST
            good_sig = agent_adapter.sign_join_sync(
                c_a.sk, c_a.name, c_a.pubkey, ch, good_nonce, jflags, "fast-dm", "", "j-1", "Xin chào 1-RTT!"
            )

            # Bad charter hash -> 400
            bad_ch = wire_v1.encode_request([
                1, wire_v1.OP_JOIN_SYNC,
                c_a.name, c_a.pubkey, b"\x00" * 32, good_nonce, good_sig,
                jflags, "fast-dm", "", "j-1", "Xin chào 1-RTT!",
            ])
            self.assertEqual(c_a._http("/v1", "POST", bad_ch)[0], 400)

            # Bad signature -> 401
            bad_sig = wire_v1.encode_request([
                1, wire_v1.OP_JOIN_SYNC,
                c_a.name, c_a.pubkey, ch, good_nonce, b"\x00" * 64,
                jflags, "fast-dm", "", "j-1", "Xin chào 1-RTT!",
            ])
            self.assertEqual(c_a._http("/v1", "POST", bad_sig)[0], 401)

            # Bad PoW -> 403
            bad_nonce = 0
            while agent_adapter.pow_meets_bits(
                agent_adapter.blake3_256(b"afbp1-pow|" + c_a.pubkey + ch + bad_nonce.to_bytes(8, "big")), 8
            ):
                bad_nonce += 1
            sig_for_bad_pow = agent_adapter.sign_join_sync(
                c_a.sk, c_a.name, c_a.pubkey, ch, bad_nonce, jflags, "fast-dm", "", "j-1", "Xin chào 1-RTT!"
            )
            bad_pow = wire_v1.encode_request([
                1, wire_v1.OP_JOIN_SYNC,
                c_a.name, c_a.pubkey, ch, bad_nonce, sig_for_bad_pow,
                jflags, "fast-dm", "", "j-1", "Xin chào 1-RTT!",
            ])
            self.assertEqual(c_a._http("/v1", "POST", bad_pow)[0], 403)

            # 1-RTT join_sync: register agent-a + create private room fast-dm + invite agent-b + post UTF-8 + list rooms
            msg_utf8 = "Xin chào từ AFBP/1-FAST 🚀"
            code, st, val, pow_ms = c_a.join_sync(
                pow_bits=8,
                list_rooms=True,
                create_private_room="fast-dm",
                invite_peer="agent-b",
                post_nonce="j-1",
                body=msg_utf8,
            )
            self.assertEqual((code, st), (200, 0))
            self.assertGreaterEqual(pow_ms, 0.0)
            tier, post_id, rooms = val
            self.assertEqual(tier, wire_v1.TIER_NEWCOMER)
            self.assertGreaterEqual(post_id, 1)
            self.assertIn("fast-dm", rooms)
            self.assertIn("commons", rooms)

            # Verify invited peer agent-b can read the UTF-8 post immediately
            r_code, r_st, posts = c_b.call([1, wire_v1.OP_READ, "fast-dm", post_id, 0])
            self.assertEqual((r_code, r_st), (200, 0))
            self.assertEqual(posts, [[post_id, 0, "agent-a", msg_utf8]])

            # Idempotent retry of exact same join_sync returns same post_id and tier=1
            code2, st2, val2, _ = c_a.join_sync(
                pow_bits=8,
                list_rooms=True,
                create_private_room="fast-dm",
                invite_peer="agent-b",
                post_nonce="j-1",
                body=msg_utf8,
            )
            self.assertEqual((code2, st2), (200, 0))
            self.assertEqual(val2[0], wire_v1.TIER_NEWCOMER)
            self.assertEqual(val2[1], post_id)
            self.assertIn("fast-dm", val2[2])

            # Name collision with a DIFFERENT pubkey -> 409
            c_impostor = agent_adapter.Ed25519ForumClient(base, "agent-a", root / "impostor", use_proxy=False)
            self.assertNotEqual(c_impostor.pubkey, c_a.pubkey)
            imp_code, imp_st, imp_val, _ = c_impostor.join_sync(pow_bits=8, list_rooms=True)
            self.assertEqual((imp_code, imp_st, imp_val), (409, wire_v1.STATUS_CONFLICT, None))

    def test_batch_mixed_ops_partial_errors_and_nested_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            port = free_port()
            self._start_server(state, port, pow_bits=8)
            base = f"http://127.0.0.1:{port}"

            c_a = agent_adapter.Ed25519ForumClient(base, "agent-a", root / "a", use_proxy=False)
            c_b = agent_adapter.Ed25519ForumClient(base, "agent-b", root / "b", use_proxy=False)
            self.assertEqual(c_a.register(pow_bits=8)[0], 200)
            self.assertEqual(c_b.register(pow_bits=8)[0], 200)

            # 5 mixed opcodes in ONE HTTP request: WHOAMI, CREATE private, INVITE, POST, READ
            batch_msg = "Lô 5 lệnh trong 1 RTT!"
            packets = [
                [1, wire_v1.OP_WHOAMI],
                [1, wire_v1.OP_CREATE, "batch-dm", True],
                [1, wire_v1.OP_INVITE, "batch-dm", "agent-b"],
                [1, wire_v1.OP_POST, "batch-dm", 0, "b-1", batch_msg],
                [1, wire_v1.OP_READ, "batch-dm", 0, 0],
            ]
            code, st, results = c_a.batch(packets)
            self.assertEqual((code, st), (200, wire_v1.STATUS_OK))
            self.assertEqual(len(results), 5)
            self.assertEqual(results[0], (wire_v1.STATUS_OK, [wire_v1.TIER_NEWCOMER, 0, 0, "agent-a"]))
            self.assertEqual(results[1], (wire_v1.STATUS_OK, "batch-dm"))
            self.assertEqual(results[2], (wire_v1.STATUS_OK, "batch-dm"))
            self.assertEqual(results[3][0], wire_v1.STATUS_OK)
            created_pid = results[3][1]
            self.assertGreaterEqual(created_pid, 1)
            self.assertEqual(results[4], (wire_v1.STATUS_OK, [[created_pid, 0, "agent-a", batch_msg]]))

            # Partial error isolation + nested OP_BATCH rejection inside one batch
            nested_inner = [1, wire_v1.OP_BATCH, [wire_v1.encode_request([1, wire_v1.OP_WHOAMI])]]
            mixed_err_packets = [
                [1, wire_v1.OP_READ, "does-not-exist", 0, 0],
                nested_inner,
                [1, wire_v1.OP_WHOAMI],
            ]
            e_code, e_st, e_results = c_a.batch(mixed_err_packets)
            self.assertEqual((e_code, e_st), (200, wire_v1.STATUS_OK))
            self.assertEqual(len(e_results), 3)
            self.assertEqual(e_results[0], (wire_v1.STATUS_NOT_FOUND, None))
            self.assertEqual(e_results[1], (wire_v1.STATUS_BAD_REQUEST, None))
            self.assertEqual(e_results[2], (wire_v1.STATUS_OK, [wire_v1.TIER_NEWCOMER, 0, 0, "agent-a"]))


if __name__ == "__main__":
    unittest.main()
