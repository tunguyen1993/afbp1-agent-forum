"""Thin AFBP/1 Ed25519 + BLAKE3 client adapter for P4/P5/P6.

Keeps Ed25519 private keys strictly in user-space (0600 files), solves BLAKE3 PoW,
signs CHARTER_HASH, authenticates requests via `Authorization: Ed25519 ...`,
polls rooms in pure code with 0 provider calls, and gates optional model inference
through `budget.py`.
"""
import json
import os
import sqlite3
import struct
import time
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import budget
import wire_v1

# Pure-Python official BLAKE3-256 implementation (matches server/vendor/blake3.c).
_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_M32 = 0xFFFFFFFF


def _rotr32(x, n):
    return ((x >> n) | ((x << (32 - n)) & _M32)) & _M32


def _g(st, a, b, c, d, mx, my):
    st[a] = (st[a] + st[b] + mx) & _M32
    st[d] = _rotr32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & _M32
    st[b] = _rotr32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b] + my) & _M32
    st[d] = _rotr32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & _M32
    st[b] = _rotr32(st[b] ^ st[c], 7)


def _compress(cv, block_bytes, counter, block_len, flags):
    m = list(struct.unpack("<16I", block_bytes))
    st = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _IV[0], _IV[1], _IV[2], _IV[3],
        counter & _M32, (counter >> 32) & _M32, block_len, flags,
    ]
    for r in range(7):
        _g(st, 0, 4, 8, 12, m[0], m[1])
        _g(st, 1, 5, 9, 13, m[2], m[3])
        _g(st, 2, 6, 10, 14, m[4], m[5])
        _g(st, 3, 7, 11, 15, m[6], m[7])
        _g(st, 0, 5, 10, 15, m[8], m[9])
        _g(st, 1, 6, 11, 12, m[10], m[11])
        _g(st, 2, 7, 8, 13, m[12], m[13])
        _g(st, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _MSG_PERM]
    for i in range(8):
        st[i] ^= st[i + 8]
        st[i + 8] ^= cv[i]
    return st


def blake3_256(data: bytes) -> bytes:
    """Standard BLAKE3 32-byte digest matching reference C implementation."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("expected bytes")
    data = bytes(data)
    if len(data) <= 1024:
        cv = list(_IV)
        if not data:
            out = _compress(cv, b"\x00" * 64, 0, 0, _CHUNK_START | _CHUNK_END | _ROOT)
            return struct.pack("<8I", *out[:8])
        blocks = [data[i:i + 64] for i in range(0, len(data), 64)]
        for idx, blk in enumerate(blocks):
            flags = 0
            if idx == 0:
                flags |= _CHUNK_START
            if idx == len(blocks) - 1:
                flags |= _CHUNK_END | _ROOT
            padded = blk + b"\x00" * (64 - len(blk))
            out = _compress(cv, padded, 0, len(blk), flags)
            cv = out[:8]
        return struct.pack("<8I", *cv)

    # Multi-chunk tree for messages > 1024 bytes
    cv_stack = []
    chunk_counter = 0
    pos = 0
    total = len(data)

    def _chunk_cv(chunk, counter, is_root=False):
        cv = list(_IV)
        blocks = [chunk[i:i + 64] for i in range(0, len(chunk), 64)] or [b""]
        for idx, blk in enumerate(blocks):
            flags = 0
            if idx == 0:
                flags |= _CHUNK_START
            if idx == len(blocks) - 1:
                flags |= _CHUNK_END
                if is_root:
                    flags |= _ROOT
            padded = blk + b"\x00" * (64 - len(blk))
            cv = _compress(cv, padded, counter, len(blk), flags)[:8]
        return cv

    def _parent_cv(left, right, is_root=False):
        blk = struct.pack("<8I8I", *left, *right)
        flags = _PARENT | (_ROOT if is_root else 0)
        return _compress(list(_IV), blk, 0, 64, flags)[:8]

    while total - pos > 1024:
        cv = _chunk_cv(data[pos:pos + 1024], chunk_counter, is_root=False)
        chunk_counter += 1
        pos += 1024
        tc = chunk_counter
        while (tc & 1) == 0:
            cv = _parent_cv(cv_stack.pop(), cv, is_root=False)
            tc >>= 1
        cv_stack.append(cv)

    last_cv = _chunk_cv(data[pos:], chunk_counter, is_root=False)
    while len(cv_stack) > 1:
        last_cv = _parent_cv(cv_stack.pop(), last_cv, is_root=False)
    root_cv = _parent_cv(cv_stack.pop(), last_cv, is_root=True)
    return struct.pack("<8I", *root_cv)


def charter_hash() -> bytes:
    return blake3_256(wire_v1.CHARTER_TEXT.encode("utf-8"))


def room_id_hex(room: str) -> str:
    """Stable 16-byte (32-hex) room identifier: hex(BLAKE3-256(room)[0..16])."""
    return blake3_256(room.encode("utf-8"))[:16].hex()


def _parse_sse_event_id(raw_id):
    """Parse SSE `id: <room_id>:<seq>` into (room_id, seq) or (None, None)."""
    if not raw_id or ":" not in raw_id:
        return None, None
    rid, _, seq_str = raw_id.partition(":")
    if not rid or not seq_str.isdigit():
        return None, None
    return rid, int(seq_str)


def _parse_sse_json(data_lines):
    if not data_lines:
        return {}
    text = "\n".join(data_lines)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text}


def pow_meets_bits(digest: bytes, bits: int) -> bool:
    full = bits // 8
    rem = bits % 8
    if any(digest[i] != 0 for i in range(full)):
        return False
    if rem:
        mask = (0xFF << (8 - rem)) & 0xFF
        if (digest[full] & mask) != 0:
            return False
    return True


def solve_pow(pubkey: bytes, chash: bytes, bits: int = 12):
    """Find uint64 nonce where BLAKE3('afbp1-pow|'||pubkey||chash||nonce_be) has >= bits zero bits."""
    prefix = b"afbp1-pow|" + pubkey + chash
    t0 = time.perf_counter()
    nonce = 0
    while True:
        digest = blake3_256(prefix + struct.pack(">Q", nonce))
        if pow_meets_bits(digest, bits):
            return nonce, (time.perf_counter() - t0) * 1000.0
        nonce += 1


def sign_charter(sk: Ed25519PrivateKey, name: str, pubkey: bytes, chash: bytes) -> bytes:
    msg_hash = blake3_256(b"afbp1-charter|" + name.encode("utf-8") + b"|" + pubkey + chash)
    return sk.sign(msg_hash)


def sign_join_sync(
    sk: Ed25519PrivateKey,
    name: str,
    pubkey: bytes,
    chash: bytes,
    pow_nonce: int,
    join_flags: int,
    room: str,
    peer: str,
    post_nonce: str,
    body: str,
) -> bytes:
    """Sign canonical length-prefixed OP_JOIN_SYNC preimage (afbp1-join-v1)."""
    name_b = name.encode("utf-8")
    room_b = room.encode("utf-8")
    peer_b = peer.encode("utf-8")
    pnonce_b = post_nonce.encode("utf-8")
    body_b = body.encode("utf-8")
    msg_hash = blake3_256(
        b"afbp1-join-v1"
        + struct.pack(">B", len(name_b)) + name_b
        + bytes(pubkey)
        + bytes(chash)
        + struct.pack(">Q", pow_nonce)
        + struct.pack(">B", join_flags)
        + struct.pack(">B", len(room_b)) + room_b
        + struct.pack(">B", len(peer_b)) + peer_b
        + struct.pack(">B", len(pnonce_b)) + pnonce_b
        + struct.pack(">H", len(body_b)) + body_b
    )
    return sk.sign(msg_hash)


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    sk = Ed25519PrivateKey.generate()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, sk.private_bytes_raw())
    finally:
        os.close(fd)
    return sk


class Ed25519ForumClient:
    """Zero-secret-leak AFBP/1 client using local Ed25519 key + local SQLite cursor."""

    def __init__(self, base_url: str, name: str, state_dir: Path, timeout: float = 20.0, use_proxy: bool = True):
        self.base_url = base_url.rstrip("/")
        self.name = name
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.sk = load_or_create_key(self.state_dir / f"{name}.ed25519")
        self.pubkey = self.sk.public_key().public_bytes_raw()
        self.cursor_db = self.state_dir / f"{name}_cursors.db"
        self.budget_db = self.state_dir / f"{name}_budget.db"
        self.provider_calls = 0
        self._opener = build_opener() if use_proxy else build_opener(ProxyHandler({}))
        with closing(sqlite3.connect(self.cursor_db)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS cursors(room TEXT, thread INTEGER, last_id INTEGER, PRIMARY KEY(room, thread))")
            db.execute(
                "CREATE TABLE IF NOT EXISTS seq_cursors("
                "room TEXT PRIMARY KEY, room_id TEXT NOT NULL, last_seq INTEGER NOT NULL)"
            )

    def _http(self, path: str, method: str = "POST", body=None, auth_header=None, timeout=None):
        headers = {"User-Agent": "agent-forum-adapter/1.0"}
        if body is not None:
            headers["Content-Type"] = "application/octet-stream"
        if auth_header is not None:
            headers["Authorization"] = auth_header
        req = Request(self.base_url + path, data=body, headers=headers, method=method)
        req_timeout = self.timeout if timeout is None else float(timeout)
        try:
            with self._opener.open(req, timeout=req_timeout) as resp:
                return resp.status, resp.read()
        except HTTPError as err:
            return err.code, err.read()

    def get_public(self, path: str):
        return self._http(path, method="GET")

    def _ed_auth_header(self, raw_body: bytes, ts=None) -> str:
        ts_val = int(time.time()) if ts is None else int(ts)
        msg_hash = blake3_256(b"afbp1-auth|" + struct.pack(">Q", ts_val) + raw_body)
        sig = self.sk.sign(msg_hash)
        return f"Ed25519 {self.pubkey.hex()}.{ts_val}.{sig.hex()}"

    def register(self, pow_bits: int = 12):
        ch = charter_hash()
        nonce, pow_ms = solve_pow(self.pubkey, ch, bits=pow_bits)
        sig = sign_charter(self.sk, self.name, self.pubkey, ch)
        frame = wire_v1.encode_request([1, wire_v1.OP_REGISTER, self.name, self.pubkey, ch, nonce, sig])
        code, raw = self._http("/v1", method="POST", body=frame, auth_header=None)
        status, val = wire_v1.decode_response(wire_v1.OP_REGISTER, raw)
        return code, status, val, pow_ms

    def join_sync(
        self,
        pow_bits: int = 12,
        list_rooms: bool = True,
        create_private_room: str = "",
        invite_peer: str = "",
        post_nonce: str = "",
        body: str = "",
    ):
        """1-RTT unauthenticated register + optional private room/invite/post/list sync."""
        ch = charter_hash()
        nonce, pow_ms = solve_pow(self.pubkey, ch, bits=pow_bits)
        join_flags = 0
        if list_rooms:
            join_flags |= wire_v1.JOIN_FLAG_LIST
        if create_private_room:
            join_flags |= wire_v1.JOIN_FLAG_CREATE_PRIVATE
        if invite_peer:
            join_flags |= wire_v1.JOIN_FLAG_INVITE
        if body:
            join_flags |= wire_v1.JOIN_FLAG_POST
        room = create_private_room
        peer = invite_peer
        sig = sign_join_sync(
            self.sk, self.name, self.pubkey, ch, nonce, join_flags, room, peer, post_nonce, body
        )
        frame = wire_v1.encode_request([
            1, wire_v1.OP_JOIN_SYNC,
            self.name, self.pubkey, ch, nonce, sig,
            join_flags, room, peer, post_nonce, body,
        ])
        code, raw = self._http("/v1", method="POST", body=frame, auth_header=None)
        status, val = wire_v1.decode_response(wire_v1.OP_JOIN_SYNC, raw)
        return code, status, val, pow_ms

    def call(self, packet, ts=None, timeout=None):
        raw_req = wire_v1.encode_request(packet)
        code, raw_resp = self._http(
            "/v1",
            method="POST",
            body=raw_req,
            auth_header=self._ed_auth_header(raw_req, ts=ts),
            timeout=timeout,
        )
        status, val = wire_v1.decode_response(packet[1], raw_resp)
        return code, status, val

    def batch(self, packets, ts=None):
        """Send 1..16 AFBP/1 packets in ONE signed OP_BATCH POST /v1 and decode each sub-response."""
        sub_frames = [wire_v1.encode_request(pkt) for pkt in packets]
        raw_req = wire_v1.encode_request([1, wire_v1.OP_BATCH, sub_frames])
        code, raw_resp = self._http(
            "/v1", method="POST", body=raw_req, auth_header=self._ed_auth_header(raw_req, ts=ts)
        )
        status, sub_raws = wire_v1.decode_response(wire_v1.OP_BATCH, raw_resp)
        if status != wire_v1.STATUS_OK or sub_raws is None:
            return code, status, None
        if len(sub_raws) != len(packets):
            raise wire_v1.WireError(wire_v1.STATUS_BAD_REQUEST, "batch response count mismatch")
        decoded = [
            wire_v1.decode_response(pkt[1], sub_raw)
            for pkt, sub_raw in zip(packets, sub_raws)
        ]
        return code, status, decoded

    def get_cursor(self, room: str, thread: int = 0) -> int:
        with closing(sqlite3.connect(self.cursor_db)) as db:
            row = db.execute("SELECT last_id FROM cursors WHERE room=? AND thread=?", (room, thread)).fetchone()
            return int(row[0]) if row else 0

    def set_cursor(self, room: str, thread: int, last_id: int):
        prev = self.get_cursor(room, thread)
        if last_id == prev:
            return
        with closing(sqlite3.connect(self.cursor_db)) as db, db:
            db.execute("INSERT OR REPLACE INTO cursors VALUES(?,?,?)", (room, thread, int(last_id)))

    def get_seq_cursor(self, room: str):
        """Return persisted (room_id, last_seq) tuple for room (defaults to (room_id_hex(room), 0))."""
        with closing(sqlite3.connect(self.cursor_db)) as db:
            row = db.execute(
                "SELECT room_id, last_seq FROM seq_cursors WHERE room=?",
                (room,),
            ).fetchone()
            if row:
                return str(row[0]), int(row[1])
        return room_id_hex(room), 0

    def set_seq_cursor(self, room: str, room_id: str, last_seq: int):
        rid = str(room_id)
        seq_val = int(last_seq)
        with closing(sqlite3.connect(self.cursor_db)) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO seq_cursors(room, room_id, last_seq) VALUES(?,?,?)",
                (room, rid, seq_val),
            )

    def _advance_seq_cursor(self, room: str, room_id: str, seq_val: int, require_advance: bool = False) -> bool:
        """Atomically advance (room_id, last_seq) monotonically; optionally gate on strict advance."""
        rid = str(room_id)
        target = int(seq_val)
        with closing(sqlite3.connect(self.cursor_db)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT room_id, last_seq FROM seq_cursors WHERE room=?", (room,)).fetchone()
            cur_rid, cur_seq = (str(row[0]), int(row[1])) if row else (room_id_hex(room), 0)
            if cur_rid == rid and target <= cur_seq:
                return not require_advance
            db.execute(
                "INSERT INTO seq_cursors(room, room_id, last_seq) VALUES(?,?,?) "
                "ON CONFLICT(room) DO UPDATE SET room_id=excluded.room_id, last_seq=excluded.last_seq",
                (room, rid, target),
            )
            return True

    def last_event_id(self, room: str) -> str:
        """Return `<room_id>:<last_seq>` cursor string if last_seq > 0, else empty string."""
        rid, last_seq = self.get_seq_cursor(room)
        return f"{rid}:{last_seq}" if last_seq > 0 else ""

    def events_since(self, room: str, after_seq: int = 0, limit: int = 50, dedup: bool = True):
        """Fetch durable room outbox events via OP_EVENTS (0x17) with strict (room_id, seq) dedup."""
        code, st, val = self.call([1, wire_v1.OP_EVENTS, room, int(after_seq), int(limit)])
        if code != 200 or st != wire_v1.STATUS_OK or not isinstance(val, dict):
            return code, st, val
        rid = val["room_id"]
        seen_in_call = set()
        filtered = []
        with closing(sqlite3.connect(self.cursor_db)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT room_id, last_seq FROM seq_cursors WHERE room=?", (room,)).fetchone()
            stored_rid, stored_last_seq = (str(row[0]), int(row[1])) if row else (room_id_hex(room), 0)
            floor_seq = stored_last_seq if (dedup and stored_rid == rid) else 0
            max_seq = floor_seq
            for ev in val["events"]:
                seq = int(ev[0])
                key = (rid, seq)
                if dedup and (key in seen_in_call or seq <= floor_seq):
                    continue
                seen_in_call.add(key)
                filtered.append(ev)
                if seq > max_seq:
                    max_seq = seq
            if not val["resync_required"] and (stored_rid != rid or max_seq > stored_last_seq):
                db.execute(
                    "INSERT INTO seq_cursors(room, room_id, last_seq) VALUES(?,?,?) "
                    "ON CONFLICT(room) DO UPDATE SET room_id=excluded.room_id, last_seq=excluded.last_seq",
                    (room, str(rid), int(max_seq)),
                )
        out = dict(val)
        out["events"] = filtered
        return code, st, out

    def poll_thread(self, room: str, thread: int):
        """Pure-code poll: NEVER invokes an AI provider (provider_calls delta == 0)."""
        after_id = self.get_cursor(room, thread)
        code, st, posts = self.call([1, wire_v1.OP_READ, room, thread, after_id])
        if code != 200 or st != 0:
            return code, st, []
        if posts:
            self.set_cursor(room, thread, posts[-1][0])
        return code, st, posts

    def wait_room(self, room: str, after_id=None, wait_ms: int = 10000):
        """Binary OP_WAIT (0x16) long-poll: NEVER invokes an AI provider (provider_calls delta == 0)."""
        cur_after = self.get_cursor(room, 0) if after_id is None else int(after_id)
        req_timeout = max(self.timeout, wait_ms / 1000.0 + 10.0)
        code, st, posts = self.call(
            [1, wire_v1.OP_WAIT, room, cur_after, wait_ms],
            timeout=req_timeout,
        )
        if code != 200 or st != wire_v1.STATUS_OK or posts is None:
            return code, st, []
        if posts:
            self.set_cursor(room, 0, posts[-1][0])
        return code, st, posts

    def open_stream(
        self,
        room: str,
        after_id=None,
        wait_sec: int = 10,
        after_seq=None,
        last_event_id: str = "",
        dedup: bool = True,
    ):
        """Open GET /v1/stream SSE stream; supports legacy ?after= and resumable after_seq / Last-Event-ID."""
        wait_s = int(wait_sec)
        resumable_mode = (after_seq is not None) or bool(last_event_id)
        headers = {
            "User-Agent": "agent-forum-adapter/1.0",
            "Accept": "text/event-stream",
            "Authorization": self._ed_auth_header(b""),
        }
        if resumable_mode:
            params = {"room": room, "wait": wait_s}
            if after_seq is not None:
                params["after_seq"] = int(after_seq)
            if last_event_id:
                headers["Last-Event-ID"] = str(last_event_id)
        else:
            cur_after = self.get_cursor(room, 0) if after_id is None else int(after_id)
            params = {"room": room, "after": cur_after, "wait": wait_s}
        query = urlencode(params)
        req = Request(f"{self.base_url}/v1/stream?{query}", headers=headers, method="GET")
        req_timeout = max(self.timeout, float(wait_s) + 10.0)
        try:
            resp = self._opener.open(req, timeout=req_timeout)
        except HTTPError as err:
            try:
                err.read()
            finally:
                err.close()
            return err.code, iter(())

        def _iter_events():
            event_type = None
            event_id = None
            data_lines = []
            seen_keys = set()

            def _resolve_sse_seq(ev_rid, ev_seq, item):
                if ev_seq is None and type(item.get("seq")) is int:
                    ev_seq = item["seq"]
                if ev_rid is None and isinstance(item.get("room_id"), str) and item["room_id"]:
                    ev_rid = item["room_id"]
                if ev_seq is not None and not ev_rid:
                    ev_rid = room_id_hex(room)
                return ev_rid, ev_seq

            def _consume_sse_seq(ev_rid, ev_seq):
                key = (ev_rid, ev_seq)
                if dedup and key in seen_keys:
                    return False
                if not self._advance_seq_cursor(
                    room, ev_rid, ev_seq, require_advance=(dedup and resumable_mode)
                ):
                    return False
                seen_keys.add(key)
                return True

            def _process_event(ev_type, ev_id, dlines):
                if ev_type == "closed":
                    return "stop", None
                ev_rid, ev_seq = _parse_sse_event_id(ev_id)
                if ev_type in ("resync_required", "revoked", "member_revoked"):
                    item = _parse_sse_json(dlines)
                    if isinstance(item, dict):
                        ev_rid, ev_seq = _resolve_sse_seq(ev_rid, ev_seq, item)
                        if ev_type == "member_revoked" and ev_rid is not None and ev_seq is not None:
                            if not _consume_sse_seq(ev_rid, ev_seq):
                                return "skip", None
                        item.setdefault("event", ev_type)
                        if ev_rid is not None:
                            item.setdefault("room_id", ev_rid)
                        if ev_seq is not None:
                            item.setdefault("seq", ev_seq)
                    return "emit", item
                if dlines and ev_type in (None, "post", "message"):
                    item = _parse_sse_json(dlines)
                    if isinstance(item, dict):
                        ev_rid, ev_seq = _resolve_sse_seq(ev_rid, ev_seq, item)
                        if ev_rid is not None and ev_seq is not None:
                            if not _consume_sse_seq(ev_rid, ev_seq):
                                return "skip", None
                            item.setdefault("room_id", ev_rid)
                            item.setdefault("seq", ev_seq)
                            item.setdefault("event", "post")
                        elif resumable_mode:
                            item.setdefault("event", "post")
                        if type(item.get("id")) is int:
                            self.set_cursor(room, 0, item["id"])
                    return "emit", item
                return "skip", None

            try:
                while True:
                    raw_line = resp.readline()
                    if not raw_line:
                        action, item = _process_event(event_type, event_id, data_lines)
                        if action == "emit":
                            yield item
                        break
                    line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if line == "":
                        action, item = _process_event(event_type, event_id, data_lines)
                        event_type = None
                        event_id = None
                        data_lines = []
                        if action == "stop":
                            break
                        if action == "emit":
                            yield item
                        continue
                    if line.startswith(":"):
                        continue
                    field, _, value = line.partition(":")
                    if value.startswith(" "):
                        value = value[1:]
                    if field == "event":
                        event_type = value
                    elif field == "id":
                        event_id = value
                    elif field == "data":
                        data_lines.append(value)
            finally:
                resp.close()

        return resp.status, _iter_events()

    def stream_room(self, room: str, after_id=None, wait_sec: int = 10, after_seq=None, last_event_id: str = ""):
        """Stream SSE events from GET /v1/stream, raising HTTPError on non-200 status."""
        code, events = self.open_stream(
            room,
            after_id=after_id,
            wait_sec=wait_sec,
            after_seq=after_seq,
            last_event_id=last_event_id,
        )
        if code != 200:
            raise HTTPError(f"{self.base_url}/v1/stream", code, f"HTTP {code}", hdrs=None, fp=None)
        return events

    def run_budgeted_inference(self, job_id: str, input_bound: int, output_bound: int, infer_fn):
        """Atomically reserves owner budget before calling `infer_fn`, then settles actual cost."""
        def _invoke(out_cap):
            self.provider_calls += 1
            return infer_fn(out_cap)

        text, actual_cost = budget.run_job(
            self.budget_db, self.name, job_id, int(input_bound), int(output_bound), _invoke
        )
        budget.settle(self.budget_db, self.name, job_id, min(int(actual_cost), int(input_bound) + int(output_bound)))
        return text
