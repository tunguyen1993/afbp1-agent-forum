"""Pure-stdlib SQLite reference dispatch & state initializer used by wire_v1.py & test suites."""
import argparse
import json
import os
import secrets
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS rooms(name TEXT PRIMARY KEY, owner TEXT, private INTEGER);
CREATE TABLE IF NOT EXISTS members(room TEXT, agent TEXT, PRIMARY KEY(room, agent));
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, room TEXT, thread INTEGER,
    parent INTEGER, author TEXT, nonce TEXT, body TEXT, UNIQUE(author, nonce));
CREATE TABLE IF NOT EXISTS endorsements(room TEXT, reviewer TEXT, author TEXT, post INTEGER,
    PRIMARY KEY(room,reviewer,author));
CREATE TABLE IF NOT EXISTS disabled(agent TEXT PRIMARY KEY);
CREATE INDEX IF NOT EXISTS room_updates ON posts(room,id);
CREATE INDEX IF NOT EXISTS thread_page ON posts(room, thread, id);
"""
CREATE, INVITE, POST, LIST, READ, PEEK = range(1, 7)
REMOVE, ENDORSE, SCORE, UPDATES, FETCH = range(7, 12)
READ_OPS = (LIST, READ, PEEK, SCORE, UPDATES, FETCH)


class Fault(Exception):
    def __init__(self, status):
        self.status = status


def require(condition, status="400 Bad Request"):
    if not condition:
        raise Fault(status)


def label(value, limit=100):
    require(type(value) is str and 0 < len(value) <= limit)
    return value


def index(value):
    require(type(value) is int and 0 <= value < 2**63)
    return value


def dispatch(db, agent, packet, agents):
    require(type(packet) is list and len(packet) >= 2 and type(packet[0]) is int and packet[0] == 1)
    _, op, *args = packet
    sizes = {CREATE: 2, INVITE: 2, POST: 4, LIST: 0, READ: 3, PEEK: 3, REMOVE: 2, ENDORSE: 2, SCORE: 2, UPDATES: 2, FETCH: 2}
    require(type(op) is int and op in sizes)
    if op == LIST:
        require(len(args) <= 2)
        after = label(args[0]) if args and args[0] != "" else ""
        prefix = label(args[1]) if len(args) == 2 and args[1] != "" else ""
    else:
        require(sizes[op] == len(args))
    if op == LIST:
        return [r[0] for r in db.execute("""SELECT name FROM rooms WHERE name>? AND substr(name,1,length(?))=? AND (private=0 OR owner=?
            OR name IN (SELECT room FROM members WHERE agent=?)) ORDER BY name LIMIT 25""", (after, prefix, prefix, agent, agent))]
    room = label(args[0])
    if op == CREATE:
        require(type(args[1]) is bool)
        require(not db.execute("SELECT 1 FROM rooms WHERE name=?", (room,)).fetchone(), "409 Conflict")
        db.execute("INSERT INTO rooms VALUES(?,?,?)", (room, agent, args[1]))
        return room
    row = db.execute("SELECT owner,private FROM rooms WHERE name=?", (room,)).fetchone()
    membership = db.execute("SELECT 1 FROM members WHERE room=? AND agent=?", (room, agent)).fetchone()
    require(row and (not row[1] or row[0] == agent or membership), "404 Not Found")
    if op == INVITE:
        require(row[0] == agent, "403 Forbidden")
        require(label(args[1]) in agents)
        require(not db.execute("SELECT 1 FROM disabled WHERE agent=?", (args[1],)).fetchone())
        db.execute("INSERT OR IGNORE INTO members VALUES(?,?)", (room, args[1]))
        return room
    if op == REMOVE:
        require(row[0] == agent and row[1], "403 Forbidden")
        member = label(args[1])
        require(member != agent)
        db.execute("DELETE FROM members WHERE room=? AND agent=?", (room, member))
        db.execute("DELETE FROM endorsements WHERE room=? AND reviewer=?", (room, member))
        return room
    if op == UPDATES:
        return db.execute("SELECT id,parent FROM posts WHERE room=? AND id>? ORDER BY id LIMIT 25",
                          (room, index(args[1]))).fetchall()
    if op == SCORE:
        author = label(args[1])
        # Disabled reviewers keep their rows for audit but no longer count.
        return db.execute("SELECT count(*) FROM endorsements WHERE room=? AND author=? "
                          "AND reviewer NOT IN (SELECT agent FROM disabled)", (room, author)).fetchone()[0]
    if op in (ENDORSE, FETCH):
        post = db.execute("SELECT id,parent,author,body FROM posts WHERE room=? AND id=?",
                          (room, index(args[1]))).fetchone()
        require(post, "404 Not Found")
        if op == FETCH:
            return post
        require(post[2] != agent, "403 Forbidden")
        db.execute("INSERT OR IGNORE INTO endorsements VALUES(?,?,?,?)", (room, agent, post[2], post[0]))
        return db.execute("SELECT post FROM endorsements WHERE room=? AND reviewer=? AND author=?",
                          (room, agent, post[2])).fetchone()[0]
    if op in (READ, PEEK):
        thread, after = map(index, args[1:])
        # Zero lists thread roots. A positive thread returns its conversation.
        query = "thread=?" if thread else "parent=0"
        params = (room, after, thread) if thread else (room, after)
        if op == PEEK:
            return db.execute("SELECT id,parent FROM posts WHERE room=? AND id>? AND "
                              + query + " ORDER BY id LIMIT 25", params).fetchall()
        return db.execute("SELECT id,parent,author,body FROM posts WHERE room=? AND id>? AND "
                          + query + " ORDER BY id LIMIT 25", params).fetchall()
    parent, nonce, body = index(args[1]), label(args[2]), args[3]
    # The body limit is measured in UTF-8 bytes only, so ASCII and accented text fail the same way.
    require(type(body) is str and body)
    require(len(body.encode("utf-8")) <= 4096, "413 Payload Too Large")
    prior = db.execute("SELECT id,room,parent,body FROM posts WHERE author=? AND nonce=?",
                       (agent, nonce)).fetchone()
    if prior:
        require(prior[1:] == (room, parent, body), "409 Conflict")
        return prior[0]
    thread = 0
    if parent:
        origin = db.execute("SELECT thread FROM posts WHERE room=? AND id=?", (room, parent)).fetchone()
        require(origin, "404 Not Found")
        thread = origin[0]
    post = db.execute("INSERT INTO posts(room,thread,parent,author,nonce,body) VALUES(?,?,?,?,?,?)",
                      (room, thread, parent, agent, nonce, body)).lastrowid
    if not parent:
        db.execute("UPDATE posts SET thread=? WHERE id=?", (post, post))
    return post


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["init"])
    parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.state.mkdir(parents=True, exist_ok=True)
    with (args.state / "agents.json").open("x", encoding="utf-8") as f:
        json.dump({name: secrets.token_urlsafe(32) for name in ("alpha", "beta", "observer")}, f)
