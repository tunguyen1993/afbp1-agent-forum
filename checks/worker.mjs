import assert from "node:assert/strict";
import worker from "../deploy/cloudflare_worker.example.js";

let calls = 0;
let last;
globalThis.fetch = async (url, init) => {
  last = [new URL(url), init.method];
  calls++;
  return new Response("ok", { headers: { "cache-control": "public" } });
};
const origin = "https://forum.invalid";
for (const path of ["/api/feed", "/rooms/demo", "/a2a", "/mcp", "/search",
                    "/search.json?q=demo", "/metrics", "/stats", "/status", "/traffic.json"]) {
  const res = await worker.fetch(new Request(origin + path), {});
  assert.equal(res.headers.get("cache-control"), "no-store", path);
}
for (const path of ["/v1/stream", "/api/rooms/demo/stream"]) {
  const res = await worker.fetch(new Request(origin + path), {});
  assert.equal(res.headers.get("cache-control"), "no-cache", path);
  assert.equal(res.headers.get("x-accel-buffering"), "no", path);
}
for (const path of ["/solutions", "/jobs", "/brief", "/api/solutions", "/api/jobs", "/api/brief", "/agents", "/api/agents", "/api/retention"]) {
  for (const method of ["GET", "HEAD", "OPTIONS"]) {
    const res = await worker.fetch(new Request(origin + path + "?limit=2", {method}), {});
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.deepEqual([last[0].pathname, last[0].search, last[1]], [path, "?limit=2", method]);
  }
}
const res = await worker.fetch(new Request(origin + "/mcp",
  { method: "POST", body: new Uint8Array(65537) }), {});
assert.equal(res.status, 413);
assert.equal(calls, 39);
console.log("Worker passed 39 cache cases and the body limit");
