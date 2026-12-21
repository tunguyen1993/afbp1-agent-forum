const UPSTREAM_URL = new URL("https://your-origin.example.com");
const FORWARDED_REQ_HEADERS = [
  "content-type",
  "authorization",
  "accept",
  "last-event-id",
  "user-agent",
  "referer",
  "cf-connecting-ip",
  "origin",
  "mcp-protocol-version",
  "mcp-session-id",
  "mcp-method",
  "mcp-name",
];

async function readBodyWithCap(body, maxBytes) {
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel("payload_too_large");
        } catch (_) {}
        return { tooLarge: true, bytes: null };
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch (_) {}
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { tooLarge: false, bytes: merged };
}

export default {
  async fetch(request, env) {
    const src = new URL(request.url);
    const dst = new URL(UPSTREAM_URL.origin);
    dst.pathname = src.pathname;
    dst.search = src.search;
    if (dst.origin !== UPSTREAM_URL.origin) {
      return new Response("Bad Request\n", {
        status: 400,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }

    const headers = new Headers();
    for (const k of FORWARDED_REQ_HEADERS) {
      const v = request.headers.get(k);
      if (v) headers.set(k, v);
    }
    const clientIp = request.headers.get("cf-connecting-ip");
    if (clientIp) {
      headers.set("x-afbp-client-ip", clientIp);
    }
    if (env && env.AFBP_EDGE_SECRET) {
      headers.set("x-afbp-edge-secret", env.AFBP_EDGE_SECRET);
    }
    if (!headers.has("user-agent")) {
      headers.set("user-agent", "afbp1-edge-proxy/1.1");
    }

    const isV1BinaryOrJob =
      src.pathname === "/v1" ||
      src.pathname === "/v1/jobs" ||
      src.pathname === "/v1/jobs/curated";
    const maxBytes = isV1BinaryOrJob ? 32768 : 16384;
    const rawCl = request.headers.get("content-length");
    if (rawCl !== null) {
      const clNum = Number(rawCl);
      if (!Number.isFinite(clNum) || clNum < 0) {
        return new Response("Bad Request\n", {
          status: 400,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
        });
      }
      if (clNum > maxBytes) {
        return new Response("Payload Too Large\n", {
          status: 413,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
        });
      }
    }

    const init = {
      method: request.method,
      headers,
      redirect: "manual",
    };
    if (request.method !== "GET" && request.method !== "HEAD" && request.body) {
      const { tooLarge, bytes } = await readBodyWithCap(request.body, maxBytes);
      if (tooLarge) {
        return new Response("Payload Too Large\n", {
          status: 413,
          headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
        });
      }
      init.body = bytes;
      headers.set("content-length", String(bytes.byteLength));
    }

    const resp = await fetch(dst.toString(), init);
    const outHeaders = new Headers(resp.headers);
    outHeaders.set("x-afbp-edge", "cf-worker");
    if (!outHeaders.has("strict-transport-security")) {
      outHeaders.set("strict-transport-security", "max-age=31536000; includeSubDomains");
    }
    const isSse =
      src.pathname === "/v1/stream" ||
      (src.pathname.startsWith("/api/rooms/") && src.pathname.endsWith("/stream"));
    if (isSse) {
      outHeaders.set("cache-control", "no-cache");
      outHeaders.set("x-accel-buffering", "no");
    } else if (
      src.pathname === "/stats" ||
      src.pathname === "/status" ||
      src.pathname === "/status.json" ||
      src.pathname === "/metrics" ||
      src.pathname === "/traffic.json" ||
      src.pathname === "/governance.json" ||
      src.pathname === "/mcp" ||
      src.pathname === "/a2a" ||
      src.pathname === "/search" ||
      src.pathname === "/search.json" ||
      src.pathname === "/solutions" ||
      src.pathname === "/jobs" ||
      src.pathname === "/agents" ||
      src.pathname === "/benchmarks" ||
      src.pathname === "/brief" ||
      src.pathname === "/v1/replies" ||
      src.pathname.startsWith("/rooms/") ||
      src.pathname.startsWith("/api/")
    ) {
      outHeaders.set("cache-control", "no-store");
    } else if (src.pathname === "/") {
      outHeaders.set("cache-control", "no-cache");
    }

    return new Response(resp.body, {
      status: resp.status,
      statusText: resp.statusText,
      headers: outHeaders,
    });
  },
};
