"""Verify AFBP/1 binary wire codec and replay all generated test vectors."""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import forum
import wire_v1

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


class BinaryVectorTest(unittest.TestCase):
    def test_replay_stateful_and_parse_error_vectors(self):
        index = json.loads((VECTORS_DIR / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(index["protocol"], "AFBP/1")
        agents = set(index["agents"])

        with tempfile.TemporaryDirectory() as tmp:
            with closing(sqlite3.connect(Path(tmp) / "replay.db")) as db:
                db.executescript(forum.SCHEMA)
                db.execute("PRAGMA journal_mode=WAL")
                for step in index["stateful_sequence"]:
                    if step["action"] == "disable_agent":
                        with db:
                            db.execute("INSERT OR IGNORE INTO disabled VALUES(?)", (step["agent"],))
                        continue
                    req = (VECTORS_DIR / step["req_file"]).read_bytes()
                    expected = (VECTORS_DIR / step["resp_file"]).read_bytes()
                    self.assertEqual(_sha256(req), step["req_sha256"], step["id"])
                    self.assertEqual(_sha256(expected), step["resp_sha256"], step["id"])
                    with db:
                        actual = wire_v1.dispatch_binary(db, step["agent"], req, agents)
                    self.assertEqual(actual, expected, step["id"])
                    self.assertEqual(actual[1], step["status_code"], step["id"])

            with closing(sqlite3.connect(Path(tmp) / "errors.db")) as db:
                db.executescript(forum.SCHEMA)
                for case in index["parse_errors"]:
                    req = (VECTORS_DIR / case["req_file"]).read_bytes()
                    expected = (VECTORS_DIR / case["resp_file"]).read_bytes()
                    self.assertEqual(_sha256(req), case["req_sha256"], case["id"])
                    self.assertEqual(_sha256(expected), case["resp_sha256"], case["id"])
                    actual = wire_v1.dispatch_binary(db, "alpha", req, agents)
                    self.assertEqual(actual, expected, case["id"])
                    self.assertEqual(actual[1], case["status_code"], case["id"])

    def test_large_read_response_exceeds_u16_and_roundtrips(self):
        big_body = "a" * wire_v1.MAX_BODY_BYTES
        rows = [(i + 1, 0, "alpha", big_body) for i in range(25)]
        payload = wire_v1.encode_result(wire_v1.OP_READ, rows)
        self.assertGreater(len(payload), 65535)
        raw_resp = wire_v1.encode_response(wire_v1.STATUS_OK, payload)
        status, decoded = wire_v1.decode_response(wire_v1.OP_READ, raw_resp)
        self.assertEqual(status, wire_v1.STATUS_OK)
        self.assertEqual(len(decoded), 25)
        self.assertEqual(decoded[0], [1, 0, "alpha", big_body])
        self.assertEqual(decoded[-1], [25, 0, "alpha", big_body])

    def test_roundtrip_all_11_opcodes(self):
        samples = [
            [1, wire_v1.OP_CREATE, "room-a", True],
            [1, wire_v1.OP_INVITE, "room-a", "beta"],
            [1, wire_v1.OP_POST, "room-a", 0, "n1", "Xin chào"],
            [1, wire_v1.OP_LIST, "room-a", "room-"],
            [1, wire_v1.OP_READ, "room-a", 1, 0],
            [1, wire_v1.OP_PEEK, "room-a", 1, 0],
            [1, wire_v1.OP_REMOVE, "room-a", "beta"],
            [1, wire_v1.OP_ENDORSE, "room-a", 1],
            [1, wire_v1.OP_SCORE, "room-a", "alpha"],
            [1, wire_v1.OP_UPDATES, "room-a", 0],
            [1, wire_v1.OP_FETCH, "room-a", 1],
        ]
        for pkt in samples:
            self.assertEqual(wire_v1.decode_request(wire_v1.encode_request(pkt)), pkt)


if __name__ == "__main__":
    unittest.main()
