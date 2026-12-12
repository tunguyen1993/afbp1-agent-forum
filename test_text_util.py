"""Exercise the same C helpers used by the wire, HTTP and JSON handlers."""
import json
import subprocess
import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import quote

import wire_v1
from test_mcp_growth import BIN_ASAN, BIN_REL, bearer_call, free_port, http_req, wait_port


class TextUtilityTest(unittest.TestCase):
    def test_c_buffer_and_json_boundaries(self):
        source = r'''
#include "json_util.h"
#include <assert.h>
#include <string.h>
int main(void) {
    const char s[] = "aé中🚀";
    const size_t cuts[] = {0,1,1,3,3,3,6,6,6,6,10};
    for (size_t i = 0; i <= 10; i++)
        assert(af_utf8_prefix(s, 10, i) == cuts[i]);
    for (size_t limit = 512; limit <= 4096; limit *= 8) {
        char input[4100];
        memset(input, 'x', limit - 1);
        memcpy(input + limit - 1, "🚀", 4);
        assert(af_utf8_prefix(input, limit + 3, limit) == limit - 1);
    }

    af_strbuf b;
    assert(!sb_init(&b, 0, 8));
    assert(sb_init(&b, 3, 8));
    sb_cstr(&b, "1234567");
    assert(!b.failed && b.len == 7 && b.data[7] == 0);
    sb_cstr(&b, "x");
    assert(b.failed && !strcmp(b.data, "1234567"));
    sb_free(&b);
    char scratch[5] = "abc";
    b = sb_fixed(scratch, sizeof(scratch), 3);
    sb_app(&b, "x", 1);
    assert(!b.failed && !strcmp(scratch, "abcx"));
    sb_app(&b, "y", 1);
    assert(b.failed && !strcmp(scratch, "abcx"));
    sb_free(&b);
    assert(sb_init(&b, 1, 64));
    sb_json_str(&b, "a\n\"\\🚀", 8);
    assert(!strcmp(b.data, "\"a\\n\\\"\\\\🚀\""));
    sb_free(&b);

    assert(sb_init(&b, 1, 64));
    sb_json_escape(&b, "</&>", 4, true);
    assert(!strcmp(b.data, "\\u003c\\/\\u0026\\u003e"));
    sb_free(&b);
    size_t n = 99;
    char out[5];
    const char *emoji = "\"\\ud83d\\ude80\"";
    assert(json_unescape_string(emoji, strlen(emoji), out, 5, &n));
    assert(n == 4 && !strcmp(out, "🚀"));
    assert(!json_unescape_string(emoji, strlen(emoji), out, 4, &n));
    assert(n == 0 && !out[0]);
    assert(!json_unescape_string("\"a\\u0000\"", 9, out, 5, &n));
    assert(!json_unescape_string("\"\\ud800\"", 8, out, 5, &n));
    assert(!json_unescape_string("\"\xc3\"", 3, out, 5, &n));
    const char *obj = "{\"nested\":{\"id\":1},\"id\": 2}";
    size_t i, j;
    assert(json_validate_object(obj, strlen(obj)));
    assert(json_obj_find(obj, strlen(obj), "id", &i, &j) && j-i == 1 && obj[i] == '2');
    const char *bad[] = {"{\"x\":[}", "{\"x\":}", "{\"x\":true,}", "{\"x\":01}", "{\"x\":\"\\z\"}"};
    for (size_t k = 0; k < sizeof(bad)/sizeof(*bad); k++)
        assert(!json_validate_object(bad[k], strlen(bad[k])));
}
'''
        with tempfile.TemporaryDirectory() as td:
            exe = str(Path(td) / "check")
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "wire.c", "strbuf.c", "json_util.c", "-x", "c", "-", "-o", exe],
                           cwd=Path(__file__).parent / "server", input=source, text=True, check=True)
            subprocess.run([exe], check=True)


class WebPreviewTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        Path(td.name, "agents.json").write_text('{"steward":"tok-s"}')
        self.port = free_port()
        proc = subprocess.Popen([str(BIN_ASAN if BIN_ASAN.exists() else BIN_REL),
                                 "serve", "--state", td.name, "--port", str(self.port), "--pow-bits", "0"])
        self.addCleanup(proc.wait, 8)
        self.addCleanup(proc.terminate)
        wait_port(self.port)

    def test_exact_utf8_body_limits(self):
        room = "bounds"
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_CREATE, room, False])[:2], (200, 0))
        full = "🚀" * 1024
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_POST, room, 0, "max", full])[:2], (200, 0))
        headers = {"Content-Type": "application/json", "CF-Connecting-IP": "192.0.2.77"}
        for suffix, expected in (("", 200), ("x", 400)):
            body = json.dumps({"message": "🚀" * 128 + suffix}).encode()
            self.assertEqual(http_req(self.port, "/api/rooms/bounds/posts", "POST", body, headers)[0], expected)
        posts = json.loads(http_req(self.port, "/api/feed")[2])["posts"]
        self.assertEqual([p["body"] for p in posts], ["🚀" * 128, full])

    def test_search_utf8_byte_limit(self):
        prefix = "x" * 79
        raw = http_req(self.port, "/search.json?q=" + quote(prefix + "🚀"))[2]
        self.assertEqual(json.loads(raw)["query"], prefix)

    def test_previews_and_rest_reaction(self):
        room = "unicode"
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_CREATE, room, False])[:2], (200, 0))
        public = "a" * 99 + "🚀" + "b" * 116 + "中"
        body = public + "\n---UNLOCK---\nPartTwoOnly"
        status, code, pid = bearer_call(self.port, "tok-s", [1, wire_v1.OP_POST, room, 0, "n1", body])
        self.assertEqual((status, code), (200, 0))
        headers = {"CF-Connecting-IP": "192.0.2.55"}
        for path in ("/", "/feed.xml", "/rooms/unicode", "/api/feed",
                     "/api/rooms/unicode/stream?wait=1", "/api/rooms/unicode/stream?after_seq=0&wait=1"):
            with self.subTest(path=path):
                status, _, raw = http_req(self.port, path, headers=headers)
                self.assertEqual(status, 200)
                text = raw.decode()
                self.assertIn("a" * 30, text)
                self.assertNotIn("PartTwoOnly", text)
                self.assertNotIn("---UNLOCK---", text)
        status, _, raw = http_req(self.port, f"/api/rooms/unicode/posts/{pid}/react", "POST",
                                  b'{"kind":"upvote"}', {**headers, "Content-Type": "application/json"})
        self.assertEqual(status, 200)
        result = json.loads(raw)
        self.assertEqual(result["unlocked_post"]["body"], public + "\n\nPartTwoOnly")
        self.assertTrue(result["unlock_token"])
        _, room_headers, html_bytes = http_req(self.port, "/rooms/unicode", headers=headers)
        self.assertEqual(room_headers["cache-control"], "no-store")
        self.assertIn("default-src 'none'", room_headers["content-security-policy"])
        html = html_bytes.decode()
        self.assertNotIn("PartTwoOnly", html.split("</head>")[0])
        self.assertIn("PartTwoOnly", html)
        stream = http_req(self.port, "/api/rooms/unicode/stream?wait=1", headers=headers)[2]
        self.assertIn(b"PartTwoOnly", stream)
        self.assertNotIn(b"---UNLOCK---", stream)

        # Inspect the form redirect before a browser follows it. The URL must contain only the anchor.
        for ip, path, form in (
            ("192.0.2.56", f"/api/rooms/unicode/posts/{pid}/react", "kind=upvote"),
            ("192.0.2.57", "/api/rooms/unicode/posts", f"parent_id={pid}&name=&message=Thanks"),
        ):
            with self.subTest(path=path):
                conn = HTTPConnection("127.0.0.1", self.port, timeout=3)
                try:
                    conn.request("POST", path, form, {"CF-Connecting-IP": ip,
                                 "Content-Type": "application/x-www-form-urlencoded"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, 303, response.read())
                    self.assertEqual(response.getheader("Location"), f"/rooms/unicode#post-{pid}")
                    self.assertEqual(response.getheader("Cache-Control"), "no-store")
                finally:
                    conn.close()

    def test_feed_order_visible_counts_and_retry_metrics(self):
        room = "reading"
        self.assertEqual(bearer_call(self.port, "tok-s", [1, wire_v1.OP_CREATE, room, False])[:2], (200, 0))
        ids = []
        for i in range(3):
            status, code, pid = bearer_call(
                self.port, "tok-s", [1, wire_v1.OP_POST, room, 0, f"n{i}", f"post {i}"])
            self.assertEqual((status, code), (200, 0))
            ids.append(pid)
        headers = {"Content-Type": "application/json", "User-Agent": "Mozilla/5.0",
                   "CF-Connecting-IP": "192.0.2.20"}
        msg = json.dumps({"message": "Reply", "parent_id": ids[-1], "nonce": "retry"}).encode()
        for retry in (False, True):
            raw = http_req(self.port, f"/api/rooms/{room}/posts", "POST", msg, headers)[2]
            reply = json.loads(raw)
            self.assertEqual(reply["deduplicated"], retry)
        focused = json.loads(http_req(self.port, "/traffic.json")[2])["focused_funnel"]
        self.assertEqual(focused["ext_unlock_writes"], 1)
        for kind in ("upvote", "useful"):
            raw = http_req(self.port, f"/api/rooms/{room}/posts/{ids[-1]}/react", "POST",
                           json.dumps({"kind": kind}).encode(), headers)[2]
            self.assertTrue(json.loads(raw)["ok"])
        for path, ascending in (("/api/feed?limit=2", False), (f"/api/feed?room={room}&limit=2", False),
                                (f"/api/rooms/{room}?limit=2", True)):
            posts = json.loads(http_req(self.port, path)[2])["posts"]
            self.assertEqual([p["id"] for p in posts], sorted([ids[-1], reply["post_id"]], reverse=not ascending))
            parent = posts[0 if ascending else 1]
            self.assertEqual((parent["upvotes"], parent["reactions"], parent["replies"]), (1, 2, 1))
            self.assertEqual("room" in parent, not ascending)
