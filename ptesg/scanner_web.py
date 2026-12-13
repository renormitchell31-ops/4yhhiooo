"""PTESG v1.5 public scanner: hardened local web UI + JSON API (stdlib http.server only).

Exposes ONLY the public, read-only safety layer:
  GET  /                  single-page UI (hero "Universal Check" tab + 4 specialist tabs) (dark mode, no external scripts/CDNs)
  GET  /api/health        {"status": "ok", "version": "1.5", "mode": "read-only-non-custodial"}
  POST /api/universal-scan universal.universal_scan (auto-detects URL / token / explorer link / calldata; read-only)
  POST /api/scan-url      security.scan_url        (static; the URL is NEVER fetched)
  POST /api/scan-calldata security.scan_calldata   (static ABI decoding; never sent or simulated)
  POST /api/token-risk    defi_risk.analyze_token  (validated chain + address -> allowlisted public GETs only)
  POST /api/pretrade      pretrade.evaluate_pretrade (public Kraken depth + optional Chainlink read)

It deliberately does NOT import the private paper-trading ledger or the strategy backtester, and never
returns filesystem paths, environment variables or tracebacks. Binds to 127.0.0.1 by default.
Hardening: per-IP sliding-window rate limit, 32 KB body cap, strict JSON + field schemas, Host/Origin
checks (DNS-rebinding / cross-site POST protection), strict security headers with a nonce CSP,
optional HSTS (PTESG_ENABLE_HSTS=1), optional trusted-proxy client IPs (PTESG_TRUST_PROXY_HEADERS=1
plus PTESG_TRUSTED_PROXY_HEADER selecting exactly one of Fly-Client-IP / CF-Connecting-IP /
X-Forwarded-For), and a short-TTL in-memory cache for read-only upstream lookups.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import os
import secrets
import signal
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import defi_risk
import pretrade
import security
import universal

VERSION = "1.5"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_RATE_LIMIT = 60          # requests per window per client IP
DEFAULT_WINDOW_S = 60.0
DEFAULT_CACHE_TTL_S = 60.0
DEFAULT_CACHE_MAX_ENTRIES = 256
HSTS_VALUE = "max-age=31536000; includeSubDomains"
DEFAULT_TRUSTED_PROXY_HEADER = "Fly-Client-IP"
# One header per deploy: unused headers are attacker-controlled (Cloudflare does not overwrite Fly-Client-IP).
TRUSTED_PROXY_HEADERS = {
    "fly-client-ip": "Fly-Client-IP",
    "cf-connecting-ip": "CF-Connecting-IP",
    "x-forwarded-for": "X-Forwarded-For",
}
MAX_BODY_BYTES = 32 * 1024
MAX_TRACKED_CLIENTS = 10_000
HEALTH = {"status": "ok", "version": VERSION, "mode": "read-only-non-custodial"}
FOOTER = "Informational only \u2014 strictly read-only, non-custodial, zero keys, not financial advice."

GET_ROUTES = {"/", "/api/health"}
POST_ROUTES = {"/api/universal-scan", "/api/scan-url", "/api/scan-calldata", "/api/token-risk", "/api/pretrade"}

# field -> (types, required, max string length)
SCHEMAS = {
    "/api/universal-scan": {"input": ((str,), True, universal.MAX_INPUT_CHARS), "chain": ((str,), False, 16)},
    "/api/scan-url": {"url": ((str,), True, 2048)},
    "/api/scan-calldata": {"calldata": ((str,), True, 16_386), "to": ((str,), False, 64)},
    "/api/token-risk": {"chain": ((str,), True, 16), "address": ((str,), True, 64)},
    "/api/pretrade": {"pair": ((str,), True, 24), "side": ((str,), True, 8), "usd": ((int, float), True, None),
                      "feed": ((str,), False, 16)},
}


def _flag_enabled(name: str) -> bool:
    return os.getenv(name, "").strip() == "1"


def _single_ip(raw: str) -> str | None:
    """Return a single IP literal, or None if missing/ambiguous/invalid (never hostnames)."""
    if not raw or "," in raw:
        return None
    s = raw.strip().strip("[]")
    if not s:
        return None
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        pass
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        if port.isdigit():
            try:
                ipaddress.ip_address(host)
                return host
            except ValueError:
                return None
    return None


def normalize_trusted_proxy_header(name: str | None) -> str:
    """Canonical header name, or ValueError. Only one header is trusted per process."""
    raw = (name or DEFAULT_TRUSTED_PROXY_HEADER).strip()
    canonical = TRUSTED_PROXY_HEADERS.get(raw.lower())
    if canonical is None:
        raise ValueError("trusted proxy header must be Fly-Client-IP, CF-Connecting-IP, or X-Forwarded-For")
    return canonical


def extract_client_ip(headers, peer_ip: str, trust: bool, trusted_header: str | None = None) -> str:
    """Client IP for rate limiting. Proxy headers are ignored unless trust is explicitly True.

    When trusted, exactly one header is read (default Fly-Client-IP). There is no fallback onto
    CF-Connecting-IP or X-Forwarded-For: Cloudflare does not overwrite Fly-Client-IP, so a
    preference chain would let a Cloudflare client spoof Fly-Client-IP and bypass per-IP limits.
    X-Forwarded-For uses the right-most valid hop (the address the nearest proxy observed).
    A missing or invalid trusted header fails closed to the TCP peer.
    """
    peer = str(peer_ip or "")
    if not trust:
        return peer
    try:
        name = normalize_trusted_proxy_header(trusted_header)
    except ValueError:
        return peer

    def hdr(key: str) -> str:
        try:
            val = headers.get(key)
        except (AttributeError, TypeError, ValueError):
            return ""
        return (val or "").strip()

    if name == "X-Forwarded-For":
        xff = hdr(name)
        if xff:
            for hop in reversed([p.strip() for p in xff.split(",") if p.strip()]):
                ip = _single_ip(hop)
                if ip:
                    return ip
        return peer
    return _single_ip(hdr(name)) or peer


class TtlCache:
    """Thread-safe in-memory TTL cache with a hard entry cap (LRU eviction of live entries)."""

    def __init__(self, ttl_s: float = DEFAULT_CACHE_TTL_S, max_entries: int = DEFAULT_CACHE_MAX_ENTRIES,
                 clock=time.monotonic):
        if float(ttl_s) <= 0 or int(max_entries) < 1:
            raise ValueError("ttl must be > 0 and max_entries >= 1")
        self.ttl_s, self.max_entries, self.clock = float(ttl_s), int(max_entries), clock
        self._lock = threading.Lock()
        self._data: collections.OrderedDict = collections.OrderedDict()

    def _purge_expired(self, now: float) -> None:
        dead = [k for k, (exp, _v) in self._data.items() if now >= exp]
        for k in dead:
            del self._data[k]

    def get(self, key):
        now = self.clock()
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            exp, val = item
            if now >= exp:
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return val

    def set(self, key, value) -> None:
        now = self.clock()
        with self._lock:
            self._purge_expired(now)
            if key in self._data:
                del self._data[key]
            while len(self._data) >= self.max_entries:
                self._data.popitem(last=False)
            self._data[key] = (now + self.ttl_s, value)


def _cache_key_part(value):
    """Cache keys must not fold Solana base58 (case-sensitive). EVM 0x+40 hex is case-insensitive."""
    if not isinstance(value, str):
        return value
    if len(value) == 42 and value[:2] in ("0x", "0X"):
        return value.lower()
    return value


def _cached_fn(fn, cache: TtlCache | None, prefix: str):
    if cache is None:
        return fn

    def wrapped(*args):
        key = (prefix,) + tuple(_cache_key_part(a) for a in args)
        hit = cache.get(key)
        if hit is not None:
            return hit
        val = fn(*args)
        cache.set(key, val)
        return val

    return wrapped


class RateLimiter:
    """Thread-safe per-key sliding-window limiter (in memory)."""

    def __init__(self, limit: int = DEFAULT_RATE_LIMIT, window_s: float = DEFAULT_WINDOW_S, clock=time.monotonic):
        if int(limit) < 1 or float(window_s) <= 0:
            raise ValueError("rate limit must be >= 1 and window > 0")
        self.limit, self.window, self.clock = int(limit), float(window_s), clock
        self._hits: dict = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        """(allowed, retry_after_seconds)."""
        now = self.clock()
        with self._lock:
            if len(self._hits) > MAX_TRACKED_CLIENTS:
                for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                    del self._hits[k]
            q = self._hits.setdefault(key, collections.deque())
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, max(1, int(self.window - (now - q[0])) + 1)
            q.append(now)
            return True, 0


class RequestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _reject_constant(name):
    raise ValueError(f"invalid JSON constant {name}")


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k[:40]!r}")
        out[k] = v
    return out


def parse_json_body(raw: bytes, schema: dict) -> dict:
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError) as e:
        raise RequestError(400, "invalid JSON body" if not str(e).startswith(("duplicate", "invalid JSON constant"))
                           else str(e))
    if not isinstance(obj, dict):
        raise RequestError(400, "JSON body must be an object")
    unknown = sorted(set(obj) - set(schema))
    if unknown:
        raise RequestError(400, "unknown field(s): " + ", ".join(k[:40] for k in unknown[:5]))
    for name, (types, required, max_len) in schema.items():
        if name not in obj or obj[name] is None:
            if required:
                raise RequestError(400, f"missing required field '{name}'")
            obj.pop(name, None)
            continue
        v = obj[name]
        if isinstance(v, bool) or not isinstance(v, types):
            raise RequestError(400, f"field '{name}' has the wrong type")
        if isinstance(v, str):
            if max_len is not None and len(v) > max_len:
                raise RequestError(400, f"field '{name}' is too long")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
                raise RequestError(400, f"field '{name}' contains control characters")
    return obj


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


# ---------------------------------------------------------------- UI (self-contained; nonce CSP)
INDEX_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PTESG Scanner - read-only safety layer</title>
<style nonce="{{NONCE}}">
:root{--bg:#0b0f17;--panel:#121826;--line:#232c3d;--text:#e6ebf5;--muted:#8b97ad;--acc:#5b8cff;--pass:#1fbf75;--warn:#f2b33d;--block:#ff4d5e}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:22px 28px;border-bottom:1px solid var(--line)}h1{margin:0;font-size:20px}header p{margin:4px 0 0;color:var(--muted);font-size:13px}
main{max-width:980px;margin:0 auto;padding:20px}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.tab{background:var(--panel);color:var(--muted);border:1px solid var(--line);border-radius:8px;padding:9px 14px;cursor:pointer;font:inherit}
.tab.active{color:var(--text);border-color:var(--acc);box-shadow:0 0 0 1px var(--acc) inset}
.panel{display:none;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}.panel.active{display:block}
label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}
input,select,textarea{width:100%;background:#0d1320;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:9px 10px;font:inherit}
textarea{min-height:90px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
button.go{margin-top:14px;background:var(--acc);color:#fff;border:0;border-radius:8px;padding:10px 18px;font:inherit;font-weight:600;cursor:pointer}
.out{margin-top:16px}.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;letter-spacing:.5px}
.v-pass{background:rgba(31,191,117,.15);color:var(--pass)}.v-warn{background:rgba(242,179,61,.15);color:var(--warn)}
.v-block{background:rgba(255,77,94,.15);color:var(--block)}.v-unk{background:#222b3b;color:var(--muted)}
.score{margin-left:10px;color:var(--muted)}ul.f{list-style:none;padding:0;margin:12px 0}
ul.f li{border-left:3px solid var(--line);padding:6px 10px;margin:6px 0;background:#0d1320;border-radius:0 6px 6px 0}
li.s-BLOCK{border-color:var(--block)}li.s-WARN{border-color:var(--warn)}li.s-INFO{border-color:var(--acc)}
.code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:var(--muted);margin-right:6px}
table{width:100%;border-collapse:collapse;margin:8px 0;font-size:13px}td{border-bottom:1px solid var(--line);padding:5px 6px;vertical-align:top;word-break:break-all}
td.k{color:var(--muted);width:38%}h3{margin:16px 0 4px;font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
details summary{cursor:pointer;color:var(--muted);margin-top:10px}pre{white-space:pre-wrap;word-break:break-all;background:#0d1320;padding:10px;border-radius:8px;font-size:12px}
textarea.hero{min-height:84px;font-size:15px;border-color:var(--acc)}
.rcard{border:1px solid var(--line);border-radius:12px;overflow:hidden;background:#0d1320}
.banner{padding:14px 16px;font-size:20px;font-weight:800;letter-spacing:.8px;display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.banner.v-pass{background:rgba(31,191,117,.22)}.banner.v-warn{background:rgba(242,179,61,.22)}.banner.v-block{background:rgba(255,77,94,.24)}
.chip{font-size:12px;font-weight:600;letter-spacing:.3px;padding:3px 10px;border-radius:999px;background:#222b3b;color:var(--text)}
.rbody{padding:14px 16px}.headline{font-size:16px;font-weight:600;margin:0 0 10px}
.bar{height:10px;background:#1a2233;border-radius:999px;overflow:hidden;margin:6px 0 12px}
.fill{height:100%;border-radius:999px;background:var(--pass)}.fill.f-warn{background:var(--warn)}.fill.f-block{background:var(--block)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:12px 0}
.metric{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.metric .mk{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}.metric .mv{font-size:15px;font-weight:600;word-break:break-all}
button.copy{background:#222b3b;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 14px;font:inherit;font-weight:600;cursor:pointer}
button.copy.done{border-color:var(--pass);color:var(--pass)}
.err{color:var(--block)}.muted{color:var(--muted)}
footer{max-width:980px;margin:10px auto 30px;padding:0 20px;color:var(--muted);font-size:12px;text-align:center}
</style></head>
<body>
<header><h1>PTESG Scanner <span class="muted">v1.5</span></h1>
<p>Public pre-trade &amp; DeFi risk guard &mdash; static and read-only checks on this machine.</p></header>
<main>
<nav class="tabs" role="tablist">
<button class="tab active" type="button" data-tab="universal">Universal Check</button>
<button class="tab" type="button" data-tab="url">URL Guard</button>
<button class="tab" type="button" data-tab="calldata">Calldata Guard</button>
<button class="tab" type="button" data-tab="token">Token &amp; Pool Risk</button>
<button class="tab" type="button" data-tab="pretrade">Pre-Trade Execution Check</button>
</nav>
<section class="panel active" id="panel-universal">
<form id="f-universal"><label for="i-universal">One paste &mdash; we detect what it is</label>
<textarea id="i-universal" class="hero" maxlength="8192" rows="3" placeholder="Paste any URL, token address, explorer link, or hex calldata..." required autocomplete="off" spellcheck="false"></textarea>
<div class="row"><div><label for="i-uchain">Chain (for bare 0x token addresses)</label><select id="i-uchain">
<option>ethereum</option><option>base</option><option>arbitrum</option><option>optimism</option>
<option>polygon</option><option>bsc</option><option>avalanche</option><option>solana</option></select></div></div>
<button class="go" type="submit">Scan</button></form><div class="out" id="o-universal"></div></section>
<section class="panel" id="panel-url">
<form id="f-url"><label for="i-url">dApp / link URL (analysed statically &mdash; never opened)</label>
<input id="i-url" maxlength="2048" placeholder="https://app.uniswap.org/" required autocomplete="off">
<button class="go" type="submit">Scan URL</button></form><div class="out" id="o-url"></div></section>
<section class="panel" id="panel-calldata">
<form id="f-calldata"><label for="i-calldata">Transaction calldata (hex)</label>
<textarea id="i-calldata" maxlength="16386" placeholder="0x095ea7b3..." required></textarea>
<label for="i-to">Target contract (optional)</label><input id="i-to" maxlength="64" placeholder="0x..." autocomplete="off">
<button class="go" type="submit">Decode &amp; check</button></form><div class="out" id="o-calldata"></div></section>
<section class="panel" id="panel-token">
<form id="f-token"><div class="row"><div><label for="i-chain">Chain</label><select id="i-chain">
<option>ethereum</option><option>base</option><option>arbitrum</option><option>optimism</option>
<option>polygon</option><option>bsc</option><option>avalanche</option><option>solana</option></select></div>
<div><label for="i-address">Token address</label><input id="i-address" maxlength="64" placeholder="0x1f98...F984" required autocomplete="off"></div></div>
<button class="go" type="submit">Assess token</button></form><div class="out" id="o-token"></div></section>
<section class="panel" id="panel-pretrade">
<form id="f-pretrade"><div class="row">
<div><label for="i-pair">Kraken pair</label><input id="i-pair" maxlength="24" value="ETHUSD" required autocomplete="off"></div>
<div><label for="i-side">Side</label><select id="i-side"><option>buy</option><option>sell</option></select></div>
<div><label for="i-usd">Size (USD)</label><input id="i-usd" type="number" min="1" step="any" value="10000" required></div>
<div><label for="i-feed">Chainlink feed (optional)</label><select id="i-feed"><option value="">none</option><option>ETH/USD</option><option>BTC/USD</option></select></div>
</div><button class="go" type="submit">Check execution</button></form><div class="out" id="o-pretrade"></div></section>
</main>
<footer>{{FOOTER}}</footer>
<script nonce="{{NONCE}}">
(function () {
  "use strict";
  var VERB = "POST";
  var VERDICT_CLASS = {PASS: "v-pass", WARN: "v-warn", BLOCK: "v-block"};
  var SEVERITIES = {BLOCK: 1, WARN: 1, INFO: 1};
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    return e;
  }
  function fmt(v) {
    if (v === null || v === undefined) { return "n/a"; }
    if (typeof v === "boolean") { return v ? "yes" : "no"; }
    if (typeof v === "object") { return JSON.stringify(v); }
    return String(v);
  }
  function table(title, obj) {
    var frag = document.createDocumentFragment();
    if (!obj || typeof obj !== "object") { return frag; }
    var keys = Object.keys(obj);
    if (!keys.length) { return frag; }
    frag.appendChild(el("h3", null, title));
    var t = el("table");
    keys.forEach(function (k) {
      var tr = el("tr");
      tr.appendChild(el("td", "k", k));
      tr.appendChild(el("td", null, fmt(obj[k])));
      t.appendChild(tr);
    });
    frag.appendChild(t);
    return frag;
  }
  function render(out, status, body) {
    out.replaceChildren();
    if (status !== 200 || !body || typeof body !== "object") {
      out.appendChild(el("div", "err", "Error " + status + ": " + fmt(body && body.error)));
      return;
    }
    var head = el("div");
    var v = typeof body.verdict === "string" ? body.verdict : "UNKNOWN";
    head.appendChild(el("span", "badge " + (VERDICT_CLASS[v] || "v-unk"), v));
    if (typeof body.risk_score === "number") { head.appendChild(el("span", "score", "risk score " + body.risk_score + "/100")); }
    out.appendChild(head);
    var items = Array.isArray(body.findings) ? body.findings : [];
    if (Array.isArray(body.reasons)) {
      body.reasons.forEach(function (r) { items.push({severity: "INFO", code: "", message: r}); });
    }
    var ul = el("ul", "f");
    items.forEach(function (f) {
      var sev = SEVERITIES[f.severity] ? f.severity : "INFO";
      var li = el("li", "s-" + sev);
      li.appendChild(el("span", "code", sev + (f.code ? " " + f.code : "")));
      li.appendChild(document.createTextNode(fmt(f.message || f.detail)));
      ul.appendChild(li);
    });
    out.appendChild(ul);
    out.appendChild(table("Market", body.market_summary));
    out.appendChild(table("Contract", body.contract_summary));
    out.appendChild(table("Execution", body.execution));
    out.appendChild(table("Oracle", body.oracle));
    out.appendChild(table("Details", body.details));
    var det = el("details");
    det.appendChild(el("summary", null, "Raw JSON"));
    det.appendChild(el("pre", null, JSON.stringify(body, null, 2)));
    out.appendChild(det);
  }
  function money(v) {
    if (typeof v !== "number" || !isFinite(v)) { return "n/a"; }
    var d = Math.abs(v) >= 1000 ? 0 : (Math.abs(v) >= 1 ? 2 : 6);
    return "$" + v.toLocaleString("en-US", {maximumFractionDigits: d});
  }
  function pctText(v) { return typeof v === "number" && isFinite(v) ? v + "%" : "n/a"; }
  var TYPE_LABELS = {calldata: "Calldata", evm_token: "Token", solana_token: "Token", explorer_url: "Explorer link", url: "URL"};
  function copyText(text, done, fail) {
    function fallback() {
      try {
        var ta = el("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "readonly");
        document.body.appendChild(ta);
        ta.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) { done(); } else { fail(); }
      } catch (e) { fail(); }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else { fallback(); }
  }
  function metricsGrid(token) {
    var m = token && token.market_summary ? token.market_summary : {};
    var c = token && token.contract_summary ? token.contract_summary : {};
    var tax = (typeof c.buy_tax_pct === "number" || typeof c.sell_tax_pct === "number")
      ? "buy " + pctText(c.buy_tax_pct) + " / sell " + pctText(c.sell_tax_pct) : "n/a";
    var items = [["Price", money(m.price_usd)], ["Liquidity", money(m.total_liquidity_usd)],
                 ["24h volume", money(m.volume_24h_usd)], ["Tax", tax],
                 ["Honeypot", fmt(c.honeypot)], ["Open source", fmt(c.open_source)]];
    var g = el("div", "grid");
    items.forEach(function (it) {
      var d = el("div", "metric");
      d.appendChild(el("div", "mk", it[0]));
      d.appendChild(el("div", "mv", it[1]));
      g.appendChild(d);
    });
    return g;
  }
  function renderUniversal(out, status, body) {
    out.replaceChildren();
    if (status !== 200 || !body || typeof body !== "object") {
      out.appendChild(el("div", "err", "Error " + status + ": " + fmt(body && body.error)));
      return;
    }
    var v = typeof body.verdict === "string" && VERDICT_CLASS[body.verdict] ? body.verdict : "UNKNOWN";
    var vc = VERDICT_CLASS[v] || "v-unk";
    var card = el("div", "rcard");
    var banner = el("div", "banner " + vc);
    banner.appendChild(el("span", null, v));
    banner.appendChild(el("span", "chip", TYPE_LABELS[body.input_type] || "Input"));
    if (typeof body.chain === "string") { banner.appendChild(el("span", "chip", body.chain)); }
    card.appendChild(banner);
    var rb = el("div", "rbody");
    rb.appendChild(el("p", "headline", body.headline));
    if (typeof body.target === "string") { rb.appendChild(el("div", "muted", body.target)); }
    var score = typeof body.risk_score === "number" ? Math.max(0, Math.min(100, body.risk_score)) : 0;
    rb.appendChild(el("div", "muted", "Risk score " + score + "/100"));
    var bar = el("div", "bar");
    var fill = el("div", "fill " + (v === "BLOCK" ? "f-block" : (v === "WARN" ? "f-warn" : "")));
    fill.style.width = score + "%";
    bar.appendChild(fill);
    rb.appendChild(bar);
    var ul = el("ul", "f");
    (Array.isArray(body.findings) ? body.findings : []).forEach(function (f) {
      var sev = SEVERITIES[f.severity] ? f.severity : "INFO";
      var li = el("li", "s-" + sev);
      li.appendChild(el("span", "code", sev + (f.code ? " " + f.code : "")));
      li.appendChild(document.createTextNode(fmt(f.message)));
      ul.appendChild(li);
    });
    rb.appendChild(ul);
    if (body.details && body.details.token && body.details.token.market_summary) {
      rb.appendChild(metricsGrid(body.details.token));
    }
    var btn = el("button", "copy", "Copy Risk Card");
    btn.type = "button";
    btn.addEventListener("click", function () {
      copyText(String(body.share_card || ""), function () {
        btn.textContent = "Copied!";
        btn.classList.add("done");
        setTimeout(function () { btn.textContent = "Copy Risk Card"; btn.classList.remove("done"); }, 1800);
      }, function () {
        btn.textContent = "Copy failed - select the card text below";
      });
    });
    rb.appendChild(btn);
    var det = el("details");
    det.appendChild(el("summary", null, "Shareable card text"));
    det.appendChild(el("pre", null, body.share_card));
    rb.appendChild(det);
    var raw = el("details");
    raw.appendChild(el("summary", null, "Raw JSON"));
    raw.appendChild(el("pre", null, JSON.stringify(body, null, 2)));
    rb.appendChild(raw);
    card.appendChild(rb);
    out.appendChild(card);
  }
  function post(path, payload, out, renderer) {
    out.replaceChildren(el("div", "muted", "Checking..."));
    fetch(path, {method: VERB, headers: {"Content-Type": "application/json"}, body: JSON.stringify(payload),
                 credentials: "same-origin", cache: "no-store", redirect: "error"})
      .then(function (r) { return r.json().then(function (j) { return [r.status, j]; }, function () { return [r.status, null]; }); })
      .then(function (res) { (renderer || render)(out, res[0], res[1]); })
      .catch(function () { out.replaceChildren(el("div", "err", "Request failed")); });
  }
  function val(id) { return document.getElementById(id).value; }
  function bind(form, fn) {
    document.getElementById(form).addEventListener("submit", function (e) { e.preventDefault(); fn(); });
  }
  document.querySelectorAll(".tab").forEach(function (b) {
    b.addEventListener("click", function () {
      document.querySelectorAll(".tab").forEach(function (x) { x.classList.toggle("active", x === b); });
      document.querySelectorAll(".panel").forEach(function (p) { p.classList.toggle("active", p.id === "panel-" + b.dataset.tab); });
    });
  });
  bind("f-universal", function () {
    post("/api/universal-scan", {input: val("i-universal").trim(), chain: val("i-uchain")}, document.getElementById("o-universal"), renderUniversal);
  });
  bind("f-url", function () { post("/api/scan-url", {url: val("i-url")}, document.getElementById("o-url")); });
  bind("f-calldata", function () {
    var p = {calldata: val("i-calldata").trim()};
    if (val("i-to").trim()) { p.to = val("i-to").trim(); }
    post("/api/scan-calldata", p, document.getElementById("o-calldata"));
  });
  bind("f-token", function () {
    post("/api/token-risk", {chain: val("i-chain"), address: val("i-address").trim()}, document.getElementById("o-token"));
  });
  bind("f-pretrade", function () {
    var p = {pair: val("i-pair").trim(), side: val("i-side"), usd: Number(val("i-usd"))};
    if (val("i-feed")) { p.feed = val("i-feed"); }
    post("/api/pretrade", p, document.getElementById("o-pretrade"));
  });
})();
</script>
</body></html>
"""


def render_index(nonce: str) -> bytes:
    return INDEX_HTML.replace("{{NONCE}}", nonce).replace("{{FOOTER}}", FOOTER.replace("&", "&amp;")).encode("utf-8")


def csp_header(nonce: str | None) -> str:
    src = f"'nonce-{nonce}'" if nonce else "'none'"
    return (f"default-src 'none'; script-src {src}; style-src {src}; connect-src 'self'; img-src 'self'; "
            "form-action 'none'; base-uri 'none'; frame-ancestors 'none'")


# ---------------------------------------------------------------- server
class ScannerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        if isinstance(err, (ConnectionResetError, BrokenPipeError, TimeoutError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)

    def __init__(self, addr, limiter: RateLimiter, token_risk_fn, pretrade_fn, allow_remote: bool, verbose: bool,
                 enable_hsts: bool = False, trust_proxy_headers: bool = False,
                 trusted_proxy_header: str = DEFAULT_TRUSTED_PROXY_HEADER):
        self.limiter = limiter
        self.token_risk_fn = token_risk_fn
        self.pretrade_fn = pretrade_fn
        self.allow_remote = allow_remote
        self.verbose = verbose
        self.enable_hsts = bool(enable_hsts)
        self.trust_proxy_headers = bool(trust_proxy_headers)
        self.trusted_proxy_header = trusted_proxy_header
        super().__init__(addr, ScannerHandler)


class ScannerHandler(BaseHTTPRequestHandler):
    server_version = "PTESG-Scanner"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 15  # seconds per socket read: slow-client protection

    def version_string(self):  # no Python/OS version disclosure
        return self.server_version

    # ---- plumbing
    def log_message(self, fmt, *args):  # never logs bodies; quiet unless verbose
        if getattr(self.server, "verbose", False):
            sys.stderr.write("%s - %s\n" % (self.client_address[0], fmt % args))

    def _headers(self, status: int, ctype: str, length: int, nonce: str | None = None, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", csp_header(nonce))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        if getattr(self.server, "enable_hsts", False):
            self.send_header("Strict-Transport-Security", HSTS_VALUE)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _send(self, status: int, body: bytes, ctype: str, nonce: str | None = None, extra: dict | None = None):
        self._headers(status, ctype, len(body), nonce, extra)
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj, extra: dict | None = None):
        body = json.dumps(defi_risk._sanitize(obj), allow_nan=False, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", extra=extra)

    def _error(self, status: int, message: str, extra: dict | None = None):
        self._json(status, {"error": message, "status": status}, extra)

    def send_error(self, code, message=None, explain=None):  # parser-level errors (414, 400, 501 ...)
        self.close_connection = True
        try:
            phrase = HTTPStatus(code).phrase
        except ValueError:
            phrase = "error"
        self._error(int(code), phrase.lower())

    # ---- request gates
    def _check_host(self):
        if self.server.allow_remote:
            return
        host = (self.headers.get("Host") or "").strip()
        name = urlsplit("//" + host).hostname if host else None
        if not name or not _is_loopback(name):
            raise RequestError(421, "invalid Host header (only loopback hosts are served)")

    def _check_origin(self):
        origin = self.headers.get("Origin")
        if origin is None:
            return
        o = urlsplit(origin)
        if o.netloc != (self.headers.get("Host") or "") or o.scheme not in ("http", "https"):
            raise RequestError(403, "cross-origin requests are not allowed")

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise RequestError(411, "chunked bodies are not supported; send Content-Length")
        cl = self.headers.get("Content-Length")
        if cl is None:
            raise RequestError(411, "Content-Length required")
        try:
            n = int(cl)
        except ValueError:
            raise RequestError(400, "invalid Content-Length")
        if n < 0:
            raise RequestError(400, "invalid Content-Length")
        if n > MAX_BODY_BYTES:
            raise RequestError(413, f"request body exceeds {MAX_BODY_BYTES} bytes")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise RequestError(415, "Content-Type must be application/json")
        return self.rfile.read(n)

    def _route(self) -> str:
        return urlsplit(self.path).path

    # ---- dispatch
    def _handle(self):
        path = self._route()
        try:
            client = extract_client_ip(self.headers, self.client_address[0],
                                       getattr(self.server, "trust_proxy_headers", False),
                                       getattr(self.server, "trusted_proxy_header", DEFAULT_TRUSTED_PROXY_HEADER))
            ok, retry = self.server.limiter.allow(client)
            if not ok:
                self.close_connection = True
                return self._error(429, "rate limit exceeded", {"Retry-After": str(retry)})
            self._check_host()
            if path not in GET_ROUTES and path not in POST_ROUTES:
                raise RequestError(404, "not found")
            allowed = "GET" if path in GET_ROUTES else "POST"
            if self.command != allowed:
                self.close_connection = True
                return self._error(405, "method not allowed", {"Allow": allowed})
            if allowed == "GET":
                return self._get(path)
            self._check_origin()
            payload = parse_json_body(self._read_body(), SCHEMAS[path])
            return self._json(200, self._post(path, payload))
        except RequestError as e:
            if e.status >= 400 and self.command not in ("GET", "HEAD"):
                self.close_connection = True
            return self._error(e.status, e.message)
        except ValueError as e:
            return self._error(400, str(e)[:300])
        except (OSError, RuntimeError):
            return self._error(502, "upstream public data source unavailable")
        except Exception:  # never leak tracebacks, paths or environment details
            self.close_connection = True
            return self._error(500, "internal error")

    def _get(self, path: str):
        if path == "/api/health":
            return self._json(200, HEALTH)
        nonce = secrets.token_urlsafe(16)
        return self._send(200, render_index(nonce), "text/html; charset=utf-8", nonce=nonce)

    def _post(self, path: str, p: dict) -> dict:
        if path == "/api/universal-scan":
            return universal.universal_scan(p["input"], p.get("chain", "ethereum"), token_fn=self.server.token_risk_fn)
        if path == "/api/scan-url":
            return security.scan_url(p["url"]).to_dict()
        if path == "/api/scan-calldata":
            return security.scan_calldata(p["calldata"], to=p.get("to")).to_dict()
        if path == "/api/token-risk":
            chain, address = defi_risk.validate_target(p["chain"], p["address"])
            return self.server.token_risk_fn(chain, address).to_dict()
        pair, side, usd, feed = pretrade.validate_pretrade(p["pair"], p["side"], p["usd"], p.get("feed"))
        return self.server.pretrade_fn(pair, side, usd, feed)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_TRACE = do_CONNECT = _handle


def make_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, rate_limit: int = DEFAULT_RATE_LIMIT,
                window_s: float = DEFAULT_WINDOW_S, allow_remote: bool = False, token_risk_fn=None,
                pretrade_fn=None, verbose: bool = False, enable_hsts: bool | None = None,
                trust_proxy_headers: bool | None = None, trusted_proxy_header: str | None = None,
                lookup_cache=None) -> ScannerServer:
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("port must be 0-65535")
    if not _is_loopback(host) and not allow_remote:
        raise ValueError(f"refusing to bind non-loopback host {host!r}; use 127.0.0.1 (or --allow-remote)")
    if enable_hsts is None:
        enable_hsts = _flag_enabled("PTESG_ENABLE_HSTS")
    if trust_proxy_headers is None:
        trust_proxy_headers = _flag_enabled("PTESG_TRUST_PROXY_HEADERS")
    if trusted_proxy_header is None:
        env_hdr = os.getenv("PTESG_TRUSTED_PROXY_HEADER")
        trusted_proxy_header = env_hdr.strip() if env_hdr and env_hdr.strip() else DEFAULT_TRUSTED_PROXY_HEADER
    trusted_proxy_header = normalize_trusted_proxy_header(trusted_proxy_header)
    if lookup_cache is None:
        lookup_cache = TtlCache()
    elif lookup_cache is False:
        lookup_cache = None
    token_fn = _cached_fn(token_risk_fn or defi_risk.analyze_token, lookup_cache, "token")
    pre_fn = _cached_fn(pretrade_fn or pretrade.evaluate_pretrade, lookup_cache, "pretrade")
    limiter = RateLimiter(rate_limit, window_s)
    return ScannerServer((host, port), limiter, token_fn, pre_fn, allow_remote, verbose,
                         enable_hsts=enable_hsts, trust_proxy_headers=trust_proxy_headers,
                         trusted_proxy_header=trusted_proxy_header)


def _stop_on_signal(signum, frame):
    raise KeyboardInterrupt


def serve(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, rate_limit: int = DEFAULT_RATE_LIMIT,
          allow_remote: bool = False) -> int:
    srv = make_server(host, port, rate_limit=rate_limit, allow_remote=allow_remote, verbose=True)
    h, p = srv.server_address[:2]
    print(f"PTESG v{VERSION} scanner (read-only, non-custodial) on http://{h}:{p}/  - Ctrl+C to stop", flush=True)
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop_on_signal)  # SIGTERM shuts down as cleanly as Ctrl+C
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(serve())
