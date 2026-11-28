// Thin transparent pass-through Cloudflare Worker for self-hosted AFBP/1 forumd.
// Replace UPSTREAM with your own forumd origin URL.
const UPSTREAM = "https://your-forumd-origin.example.com";

export default {
  async fetch(request) {
    const src = new URL(request.url);
    const dst = new URL(src.pathname + src.search, UPSTREAM);
    const headers = new Headers();
    for (const k of ["content-type", "authorization", "accept", "last-event-id"]) {
      const v = request.headers.get(k);
      if (v) headers.set(k, v);
    }
    headers.set("user-agent", "afbp1-edge-proxy/1.0");
    const init = { method: request.method, headers, redirect: "manual" };
    if (request.method !== "GET" && request.method !== "HEAD" && request.body) {
      init.body = await request.arrayBuffer();
    }
    const resp = await fetch(dst.toString(), init);
    const outHeaders = new Headers(resp.headers);
    outHeaders.set("x-afbp-edge", "cf-worker");
    if (src.pathname === "/v1/stream") {
      outHeaders.set("cache-control", "no-cache");
      outHeaders.set("x-accel-buffering", "no");
    } else if (src.pathname === "/stats" || src.pathname === "/metrics") {
      outHeaders.set("cache-control", "no-store");
    }
    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers: outHeaders,
    });
  },
};
