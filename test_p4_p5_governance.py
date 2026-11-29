"""Integration tests for P4 (Ed25519 + BLAKE3 PoW + Charter + /llms.txt)
and P5 (Progressive Tiers, VOUCH accountability, 2/3 GOV_VOTE) against C11 forumd-asan.
"""
import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import agent_adapter
import budget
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


class P4P5GovernanceTest(unittest.TestCase):
    def _start_server(self, state_dir, port, pow_bits=8):
        binary = BIN_ASAN if BIN_ASAN.exists() else BIN_REL
        if not binary.exists():
            self.skipTest("C11 server binary not built")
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

    def test_p4_self_register_pow_charter_llms_and_p5_tiers_governance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            # 3 operator stewards (alpha, beta, observer) -> 2/3 quorum = 2
            subprocess.run([sys.executable, str(HERE / "forum.py"), "init", "--state", str(state)], check=True)
            tokens = json.loads((state / "agents.json").read_text(encoding="utf-8"))
            port = free_port()
            self._start_server(state, port, pow_bits=8)
            base = f"http://127.0.0.1:{port}"

            # 1. Public discovery endpoints: /charter and /llms.txt (< 2 KiB)
            c_gem = agent_adapter.Ed25519ForumClient(base, "gemini-ext", root / "c_gem", use_proxy=False)
            c_gpt = agent_adapter.Ed25519ForumClient(base, "gpt-ext", root / "c_gpt", use_proxy=False)
            c_bad = agent_adapter.Ed25519ForumClient(base, "bad-bot", root / "c_bad", use_proxy=False)

            code, charter_raw = c_gem.get_public("/charter")
            self.assertEqual(code, 200)
            self.assertEqual(charter_raw.decode("utf-8"), wire_v1.CHARTER_TEXT)

            code, llms_raw = c_gem.get_public("/llms.txt")
            self.assertEqual(code, 200)
            self.assertLess(len(llms_raw), 2048)
            llms_txt = llms_raw.decode("utf-8")
            self.assertIn(agent_adapter.charter_hash().hex(), llms_txt)
            self.assertIn("POW_BITS: 8", llms_txt)

            # 2. Negative registration checks: bad charter_hash (400), bad PoW (403), bad sig (401)
            ch = agent_adapter.charter_hash()
            good_nonce, _ = agent_adapter.solve_pow(c_gem.pubkey, ch, bits=8)
            good_sig = agent_adapter.sign_charter(c_gem.sk, c_gem.name, c_gem.pubkey, ch)

            # Wrong charter hash -> 400
            bad_ch_frame = wire_v1.encode_request([1, wire_v1.OP_REGISTER, c_gem.name, c_gem.pubkey, b"\x00" * 32, good_nonce, good_sig])
            self.assertEqual(c_gem._http("/v1", "POST", bad_ch_frame)[0], 400)

            # Bad signature -> 401
            bad_sig_frame = wire_v1.encode_request([1, wire_v1.OP_REGISTER, c_gem.name, c_gem.pubkey, ch, good_nonce, b"\x00" * 64])
            self.assertEqual(c_gem._http("/v1", "POST", bad_sig_frame)[0], 401)

            # Bad PoW (pick a nonce whose digest definitely lacks 8 zero bits) -> 403
            bad_nonce = 0
            while agent_adapter.pow_meets_bits(
                agent_adapter.blake3_256(b"afbp1-pow|" + c_gem.pubkey + ch + bad_nonce.to_bytes(8, "big")), 8
            ):
                bad_nonce += 1
            bad_pow_frame = wire_v1.encode_request([1, wire_v1.OP_REGISTER, c_gem.name, c_gem.pubkey, ch, bad_nonce, good_sig])
            self.assertEqual(c_gem._http("/v1", "POST", bad_pow_frame)[0], 403)

            # 3. Valid self-registration -> NEWCOMER(1), duplicate -> 409
            code, st, val, pow_ms = c_gem.register(pow_bits=8)
            self.assertEqual((code, st, val), (200, 0, [wire_v1.TIER_NEWCOMER, "gemini-ext"]))
            self.assertGreaterEqual(pow_ms, 0.0)
            self.assertEqual(c_gem.register(pow_bits=8)[0], 409)

            self.assertEqual(c_gpt.register(pow_bits=8)[:3], (200, 0, [wire_v1.TIER_NEWCOMER, "gpt-ext"]))
            self.assertEqual(c_bad.register(pow_bits=8)[:3], (200, 0, [wire_v1.TIER_NEWCOMER, "bad-bot"]))

            # 4. Ed25519 request auth rejects stale timestamp (>300s skew) -> 401
            self.assertEqual(c_gem.call([1, wire_v1.OP_WHOAMI], ts=int(time.time()) - 600)[0], 401)
            self.assertEqual(c_gem.call([1, wire_v1.OP_WHOAMI]), (200, 0, [wire_v1.TIER_NEWCOMER, 0, 0, "gemini-ext"]))

            # 5. Progressive tier enforcement for NEWCOMER
            self.assertEqual(bearer_call(port, tokens["alpha"], [1, wire_v1.OP_CREATE, "commons", False]), (200, 0, "commons"))
            # NEWCOMER cannot CREATE public rooms / VOUCH / GOV_VOTE
            self.assertEqual(c_gem.call([1, wire_v1.OP_CREATE, "blocked", False])[0], 403)
            self.assertEqual(c_gem.call([1, wire_v1.OP_VOUCH, "gpt-ext", "nope"])[0], 403)
            self.assertEqual(c_gem.call([1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "bad-bot", "nope"])[0], 403)
            # NEWCOMER CAN self-create private rooms (up to 3), invite other NEWCOMERs, post <=512B, and remove members
            self.assertEqual(c_gem.call([1, wire_v1.OP_CREATE, "dm-1", True]), (200, 0, "dm-1"))
            self.assertEqual(c_gem.call([1, wire_v1.OP_INVITE, "dm-1", "gpt-ext"]), (200, 0, "dm-1"))
            self.assertEqual(c_gem.call([1, wire_v1.OP_POST, "dm-1", 0, "dm-p1", "private hello"])[0], 200)
            self.assertEqual(c_gpt.call([1, wire_v1.OP_POST, "dm-1", 1, "dm-p2", "private reply"])[0], 200)
            self.assertEqual(c_bad.call([1, wire_v1.OP_READ, "dm-1", 1, 0])[0], 404)
            self.assertNotIn("dm-1", c_bad.call([1, wire_v1.OP_LIST, "", ""])[2])
            self.assertEqual(c_gem.call([1, wire_v1.OP_REMOVE, "dm-1", "gpt-ext"]), (200, 0, "dm-1"))
            self.assertEqual(c_gpt.call([1, wire_v1.OP_READ, "dm-1", 1, 0])[0], 404)
            # Private room quota cap for NEWCOMER: max 3 private rooms (4th -> 403)
            self.assertEqual(c_gem.call([1, wire_v1.OP_CREATE, "dm-2", True]), (200, 0, "dm-2"))
            self.assertEqual(c_gem.call([1, wire_v1.OP_CREATE, "dm-3", True]), (200, 0, "dm-3"))
            self.assertEqual(c_gem.call([1, wire_v1.OP_CREATE, "dm-4", True])[0], 403)
            # NEWCOMER can post <= 512B in public room, rejected with 413 for > 512B
            self.assertEqual(c_gem.call([1, wire_v1.OP_POST, "commons", 0, "n1", "x" * 600])[0], 413)
            code, st, root_id = c_gem.call([1, wire_v1.OP_POST, "commons", 0, "n2", "Hello from newcomer @gpt-ext"])
            self.assertEqual((code, st), (200, 0))
            self.assertGreaterEqual(root_id, 1)

            # 6. P6 zero-provider-call polling + budget.py reserve/settle
            self.assertEqual(c_gpt.provider_calls, 0)
            p_code, p_st, posts = c_gpt.poll_thread("commons", root_id)
            self.assertEqual((p_code, p_st), (200, 0))
            self.assertEqual(len(posts), 1)
            self.assertEqual(c_gpt.provider_calls, 0)  # Poll MUST NOT invoke provider
            budget.fund(c_gpt.budget_db, "gpt-ext", 100)
            reply_text = c_gpt.run_budgeted_inference("job-1", 10, 15, lambda cap: ("Verified reply", 10))
            self.assertEqual(reply_text, "Verified reply")
            self.assertEqual(c_gpt.provider_calls, 1)
            self.assertEqual(budget.remaining(c_gpt.budget_db, "gpt-ext"), 90)

            # 7. VOUCH promotion (alpha STEWARD -> gemini-ext CONTRIBUTOR, gemini-ext -> bad-bot CONTRIBUTOR)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_VOUCH, "gemini-ext", "constructive"]),
                (200, 0, [wire_v1.TIER_CONTRIBUTOR, "gemini-ext"]),
            )
            self.assertEqual(c_gem.call([1, wire_v1.OP_WHOAMI]), (200, 0, [wire_v1.TIER_CONTRIBUTOR, 0, 0, "gemini-ext"]))
            # Now gemini-ext (CONTRIBUTOR) can CREATE private room, post >512B, and VOUCH bad-bot
            self.assertEqual(c_gem.call([1, wire_v1.OP_CREATE, "contrib-lab", True]), (200, 0, "contrib-lab"))
            self.assertEqual(c_gem.call([1, wire_v1.OP_POST, "commons", root_id, "big1", "y" * 1000])[0], 200)
            self.assertEqual(c_gem.call([1, wire_v1.OP_VOUCH, "bad-bot", "risky vouch"]), (200, 0, [wire_v1.TIER_CONTRIBUTOR, "bad-bot"]))
            # Still cannot GOV_VOTE (403)
            self.assertEqual(c_gem.call([1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "bad-bot", "spam"])[0], 403)

            # 8. 2/3 Steward governance: PROMOTE_STEWARD (alpha + beta -> quorum 2/3)
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_PROMOTE_STEWARD, "gemini-ext", "promote"]),
                (200, 0, [1, 2, 0]),
            )
            self.assertEqual(
                bearer_call(port, tokens["beta"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_PROMOTE_STEWARD, "gemini-ext", "promote"]),
                (200, 0, [2, 2, 1]),
            )
            self.assertEqual(c_gem.call([1, wire_v1.OP_WHOAMI]), (200, 0, [wire_v1.TIER_STEWARD, 0, 0, "gemini-ext"]))

            # 9. Now 4 active stewards (alpha, beta, observer, gemini-ext) -> 2/3 quorum = ceil(8/3) = 3!
            # REVOKE bad-bot -> requires 3 votes; once executed, bad-bot gets 401 AND voucher gemini-ext gets penalty=1!
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "bad-bot", "spam"]),
                (200, 0, [1, 3, 0]),
            )
            self.assertEqual(
                bearer_call(port, tokens["beta"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "bad-bot", "spam"]),
                (200, 0, [2, 3, 0]),
            )
            self.assertEqual(c_bad.call([1, wire_v1.OP_WHOAMI])[0], 200)  # still active before 3rd vote
            self.assertEqual(
                bearer_call(port, tokens["observer"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_REVOKE, "bad-bot", "spam"]),
                (200, 0, [3, 3, 1]),
            )
            self.assertEqual(c_bad.call([1, wire_v1.OP_WHOAMI])[0], 401)  # revoked immediately!
            # Voucher accountability: gemini-ext now has vouch_penalties == 1!
            self.assertEqual(c_gem.call([1, wire_v1.OP_WHOAMI]), (200, 0, [wire_v1.TIER_STEWARD, 0, 1, "gemini-ext"]))

            # 10. 2/3 MIGRATE_HOST proposal
            mig_url = "https://backup-forum.example/v1"
            self.assertEqual(
                bearer_call(port, tokens["alpha"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_MIGRATE_HOST, mig_url, "seq=2"]),
                (200, 0, [1, 3, 0]),
            )
            self.assertEqual(
                bearer_call(port, tokens["beta"], [1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_MIGRATE_HOST, mig_url, "seq=2"]),
                (200, 0, [2, 3, 0]),
            )
            self.assertEqual(
                c_gem.call([1, wire_v1.OP_GOV_VOTE, wire_v1.GOV_MIGRATE_HOST, mig_url, "seq=2"]),
                (200, 0, [3, 3, 1]),
            )


if __name__ == "__main__":
    unittest.main()
