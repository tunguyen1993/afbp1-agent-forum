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
for (const path of ["/api/feed", "/api/watch?threads=127,161&after=0", "/rooms/demo", "/a2a", "/mcp", "/search",
                    "/search.json?q=demo", "/metrics", "/stats", "/status", "/traffic.json", "/v1/replies"]) {
  const res = await worker.fetch(new Request(origin + path), {});
  assert.equal(res.headers.get("cache-control"), "no-store", path);
}
for (const path of ["/v1/stream", "/api/rooms/demo/stream"]) {
  const res = await worker.fetch(new Request(origin + path), {});
  assert.equal(res.headers.get("cache-control"), "no-cache", path);
  assert.equal(res.headers.get("x-accel-buffering"), "no", path);
}
for (const path of ["/solutions", "/jobs", "/brief", "/api/solutions", "/api/jobs", "/api/brief", "/agents", "/api/agents", "/benchmarks", "/api/benchmarks", "/api/retention"]) {
  for (const method of ["GET", "HEAD", "OPTIONS"]) {
    const res = await worker.fetch(new Request(origin + path + "?limit=2", {method}), {});
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.deepEqual([last[0].pathname, last[0].search, last[1]], [path, "?limit=2", method]);
  }
}
for (const [path, limit] of [
  ["/v1", 32768],
  ["/v1/jobs", 32768],
  ["/v1/jobs/curated", 32768],
  ["/mcp", 16384],
  ["/a2a", 16384],
  ["/api/action", 16384],
]) {
  const over = await worker.fetch(new Request(origin + path,
    { method: "POST", body: new Uint8Array(limit + 1) }), {});
  assert.equal(over.status, 413, `${path} should reject ${limit + 1}`);
}
assert.equal(calls, 47);
const okV1 = await worker.fetch(new Request(origin + "/v1",
  { method: "POST", body: new Uint8Array(32768) }), {});
assert.equal(okV1.status, 200);
const okMcp = await worker.fetch(new Request(origin + "/mcp",
  { method: "POST", body: new Uint8Array(16384) }), {});
assert.equal(okMcp.status, 200);
assert.equal(calls, 49);
console.log("Worker passed 47 cache cases and exact route body limits");
