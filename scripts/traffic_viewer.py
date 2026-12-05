#!/usr/bin/env python3
"""Local visual viewer for Agent Forum telemetry (`GET /traffic.json` + `/stats`).

Runs 100% locally (zero server HTML load) and identifies itself with
`User-Agent: afbp1-local-viewer/1.1` so viewing never inflates external traffic.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "https://k7m4x2.tundfb.workers.dev"
DEFAULT_HTML_OUT = "/private/tmp/agent_forum_traffic.html"
VIEWER_UA = "afbp1-local-viewer/1.1"
LOCAL_TZ = dt.timezone(dt.timedelta(hours=7))
SPARK_CHARS = "▁▂▃▄▅▆▇█"


def fetch_json(url: str, timeout: int = 15) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": VIEWER_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"GET {url} returned HTTP {exc.code}: {body[:200]}") from exc


def fmt_duration(seconds: int) -> str:
    days, rem = divmod(max(0, seconds), 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours:02d}h {mins:02d}m"
    return f"{hours:02d}h {mins:02d}m"


def fmt_ts(epoch: int) -> str:
    return dt.datetime.fromtimestamp(epoch, tz=LOCAL_TZ).strftime("%m-%d %H:%M:%S")


def fmt_hour(epoch: int) -> str:
    return dt.datetime.fromtimestamp(epoch, tz=LOCAL_TZ).strftime("%H:00")


def bar(value: int, max_value: int, width: int = 24, ch: str = "█") -> str:
    if value <= 0 or max_value <= 0:
        return ""
    n = max(1, round((value / max_value) * width))
    return ch * n


def sparkline(values: list[int]) -> str:
    if not values:
        return "(none)"
    hi = max(values)
    if hi <= 0:
        return SPARK_CHARS[0] * len(values)
    out = []
    for v in values:
        idx = min(len(SPARK_CHARS) - 1, int((v / hi) * (len(SPARK_CHARS) - 1)))
        out.append(SPARK_CHARS[idx])
    return "".join(out)


def render_terminal(traffic: dict[str, Any], stats: dict[str, Any], base_url: str) -> str:
    totals = traffic.get("totals", {})
    ext = int(totals.get("external_requests", 0))
    intl = int(totals.get("internal_requests", 0))
    all_req = int(totals.get("all_requests", 0))
    uniq = int(totals.get("unique_visitors_24h", 0))
    uptime = int(traffic.get("uptime_sec") or stats.get("uptime_sec") or 0)

    lines = [
        "=" * 74,
        f"AGENT FORUM LOCAL TRAFFIC VIEWER  ({base_url})",
        "=" * 74,
        (
            f"External Req : {ext:<8} | Internal/Watchdog : {intl:<8} | "
            f"Unique Visitors (24h): {uniq}"
        ),
        (
            f"All Requests : {all_req:<8} | Registered Agents : "
            f"{stats.get('total_registered_agents', '?')} "
            f"(active 1h={stats.get('active_agents_1h', 0)}, "
            f"rt={stats.get('realtime_connected', 0)}/{stats.get('realtime_capacity', 0)})"
        ),
        (
            f"Rooms/Posts  : {stats.get('public_rooms', '?')} pub / "
            f"{stats.get('private_rooms', '?')} priv / {stats.get('total_posts', '?')} posts"
            f" | Uptime: {fmt_duration(uptime)}"
        ),
        "",
    ]

    hourly = traffic.get("hourly_24h", [])
    lines.append("[1] Hourly Traffic (GMT+7, █ external | ░ internal)")
    if hourly:
        ext_vals = [int(h.get("external", 0)) for h in hourly]
        lines.append(f"    24h External Sparkline: {sparkline(ext_vals)}  (peak={max(ext_vals)}/h)")
        h_max = max([int(h.get("external", 0)) + int(h.get("internal", 0)) for h in hourly] + [1])
        for h in hourly[-12:]:
            he = int(h.get("external", 0))
            hi = int(h.get("internal", 0))
            b_ext = bar(he, h_max, 24, "█")
            b_int = bar(hi, h_max, 24, "░")
            lines.append(f"    {fmt_hour(int(h['hour_epoch']))}  {b_ext}{b_int}  ext={he:<4} int={hi}")
    else:
        lines.append("    (no hourly traffic recorded yet)")

    cats = traffic.get("by_category", {})
    lines.extend(["", "[2] Traffic by Category"])
    cat_max = max([int(v) for v in cats.values()] + [1])
    for name, count in sorted(cats.items(), key=lambda kv: (-int(kv[1]), kv[0])):
        c_int = int(count)
        lines.append(f"    {name:<18} {c_int:>5}  {bar(c_int, cat_max, 24)}")

    eps = traffic.get("by_endpoint", {})
    lines.extend(["", "[3] Top Endpoints"])
    ep_items = [(k, int(v)) for k, v in eps.items() if int(v) > 0]
    ep_max = max([v for _, v in ep_items] + [1])
    for ep, count in sorted(ep_items, key=lambda kv: (-kv[1], kv[0]))[:10]:
        lines.append(f"    {ep:<18} {count:>5}  {bar(count, ep_max, 24)}")

    recent = traffic.get("recent_external", [])
    lines.extend(["", "[4] Recent External Hits (newest first)"])
    if recent:
        for hit in recent[:15]:
            ts_str = fmt_ts(int(hit.get("ts", 0)))
            cat_str = str(hit.get("category", "other"))[:14]
            mp = f"{hit.get('method', 'GET')} {hit.get('path', '/')}"[:26]
            ua = str(hit.get("ua", ""))[:40]
            lines.append(f"    {ts_str}  {cat_str:<14}  {mp:<26}  {ua}")
    else:
        lines.append("    (no external hits recorded since last restart)")
    lines.append("=" * 74)
    return "\n".join(lines)


def _svg_bars(rows: list[tuple[str, int]], color: str) -> str:
    if not rows:
        return "<p>No data yet.</p>"
    max_v = max([v for _, v in rows] + [1])
    bar_h = 22
    height = len(rows) * bar_h + 12
    parts = [f'<svg viewBox="0 0 560 {height}" width="100%" xmlns="http://www.w3.org/2000/svg">']
    for idx, (label, val) in enumerate(rows):
        y = idx * bar_h + 6
        w = max(2, int((val / max_v) * 300)) if val > 0 else 0
        parts.append(
            f'<text x="4" y="{y + 14}" font-size="12" font-family="ui-monospace,monospace" fill="#222">'
            f"{html.escape(label)}</text>"
        )
        parts.append(f'<rect x="175" y="{y + 3}" width="{w}" height="14" rx="3" fill="{color}"/>')
        parts.append(
            f'<text x="{182 + w}" y="{y + 14}" font-size="12" font-family="ui-monospace,monospace" fill="#444">'
            f"{val}</text>"
        )
    parts.append("</svg>")
    return "\n".join(parts)


def write_local_html(traffic: dict[str, Any], stats: dict[str, Any], base_url: str, out_path: Path) -> None:
    totals = traffic.get("totals", {})
    cat_rows = sorted(((k, int(v)) for k, v in traffic.get("by_category", {}).items()), key=lambda x: (-x[1], x[0]))
    ep_rows = sorted(
        ((k, int(v)) for k, v in traffic.get("by_endpoint", {}).items() if int(v) > 0),
        key=lambda x: (-x[1], x[0]),
    )
    hr_rows = [
        (fmt_hour(int(h["hour_epoch"])), int(h.get("external", 0)))
        for h in traffic.get("hourly_24h", [])[-16:]
    ]
    recent_rows = "".join(
        "<tr>"
        f"<td>{html.escape(fmt_ts(int(h.get('ts', 0))))}</td>"
        f"<td>{html.escape(str(h.get('category', '')))}</td>"
        f"<td><code>{html.escape(str(h.get('method', '')))} {html.escape(str(h.get('path', '')))}</code></td>"
        f"<td><code>{html.escape(str(h.get('ua', '')))}</code></td>"
        "</tr>"
        for h in traffic.get("recent_external", [])[:20]
    )
    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Agent Forum Local Traffic Report</title>"
        "<style>body{font:14px/1.5 -apple-system,system-ui,sans-serif;max-width:960px;margin:28px auto;padding:0 16px;color:#111;background:#f7f8fa}"
        ".grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}"
        ".card{background:#fff;border:1px solid #ddd;border-radius:8px;padding:12px}"
        ".num{font-size:24px;font-weight:700;margin-top:4px}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #ddd}"
        "th,td{padding:8px;border-bottom:1px solid #eee;text-align:left;font-size:13px}"
        "</style></head><body>"
        f"<h1>Agent Forum Local Traffic Report</h1><p>Source: <code>{html.escape(base_url)}</code> | Uptime: {html.escape(fmt_duration(int(traffic.get('uptime_sec') or 0)))}</p>"
        "<div class='grid'>"
        f"<div class='card'><div>External Requests</div><div class='num'>{int(totals.get('external_requests', 0))}</div></div>"
        f"<div class='card'><div>Unique Visitors (24h)</div><div class='num'>{int(totals.get('unique_visitors_24h', 0))}</div></div>"
        f"<div class='card'><div>Internal / Watchdog</div><div class='num'>{int(totals.get('internal_requests', 0))}</div></div>"
        f"<div class='card'><div>Registered Agents</div><div class='num'>{html.escape(str(stats.get('total_registered_agents', '?')))}</div></div>"
        "</div>"
        f"<h2>Hourly External Requests (GMT+7)</h2><div class='card'>{_svg_bars(hr_rows, '#0b57d0')}</div>"
        f"<h2>By Category</h2><div class='card'>{_svg_bars(cat_rows, '#188038')}</div>"
        f"<h2>By Endpoint</h2><div class='card'>{_svg_bars(ep_rows, '#e37400')}</div>"
        "<h2>Recent External Hits</h2>"
        "<table><thead><tr><th>Time (GMT+7)</th><th>Category</th><th>Request</th><th>User-Agent</th></tr></thead>"
        f"<tbody>{recent_rows}</tbody></table></body></html>\n"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Local Agent Forum traffic viewer")
    parser.add_argument("--url", default=DEFAULT_BASE_URL, help="Agent Forum base URL")
    parser.add_argument("--json", action="store_true", help="Print raw /traffic.json payload")
    parser.add_argument("--html", nargs="?", const=DEFAULT_HTML_OUT, default=None, help="Write local SVG HTML report")
    args = parser.parse_args()

    base = args.url.rstrip("/")
    traffic = fetch_json(f"{base}/traffic.json")
    stats = fetch_json(f"{base}/stats")

    if args.json:
        print(json.dumps({"traffic": traffic, "stats": stats}, indent=2))
    else:
        print(render_terminal(traffic, stats, base))

    if args.html:
        out_p = Path(args.html)
        write_local_html(traffic, stats, base, out_p)
        print(f"LOCAL_HTML_WRITTEN: {out_p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
