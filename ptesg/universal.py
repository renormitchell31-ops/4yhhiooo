"""Universal one-paste scanner + shareable Risk Card (PTESG v1.5). Stdlib only, strictly read-only.

Paste ONE thing (a URL, a token address, an explorer/DEX token link, or hex calldata) and get one verdict.
Imports ONLY security.py (static URL / calldata checks) and defi_risk.py (public DexScreener + GoPlus GETs):
it never touches the private paper-trading ledger, the backtester, or the CLI module, so the public web layer
can use it safely. URLs are analysed as text only (never opened); calldata is decoded, never sent or simulated.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

import defi_risk
import security

VERSION = "1.5"
MAX_INPUT_CHARS = 8192
PASS, WARN, BLOCK, INFO = "PASS", "WARN", "BLOCK", "INFO"
DISCLAIMER = "Checked with PTESG (read-only, non-custodial \u2014 informational only)"

_RANK = {PASS: 0, WARN: 1, BLOCK: 2}
_SEV_RANK = {BLOCK: 0, WARN: 1, INFO: 2}
_BADGE = {PASS: "\U0001F7E2", WARN: "\U0001F7E1", BLOCK: "\U0001F534"}
_SEV_ICON = {BLOCK: "\U0001F534", WARN: "\U0001F7E1", INFO: "\u2139\uFE0F"}
_TYPE_LABEL = {"calldata": "Calldata", "evm_token": "Token", "solana_token": "Token",
               "explorer_url": "Explorer / DEX token link", "url": "URL"}

EVM_ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
SOLANA_ADDRESS_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_HTTP_RE = re.compile(r"^https?://", re.I)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_WS_RE = re.compile(r"\s")
# Share-card sanitiser: Discord/Telegram interpret these as pings, masked links, or mentions.
_FORMAT_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_ANGLE_MENTION_RE = re.compile(r"<[@#:][^>\n]{0,80}>")
_ANGLE_URL_RE = re.compile(r"<https?://[^>\s]{0,512}>?", re.I)
_MD_LINK_RE = re.compile(r"\[([^\]\n]{0,80})\]\([^)\n]{0,512}\)")
_UNCLOSED_MD_RE = re.compile(r"\[([^\]\n]{0,80})\]\(\s*[^\s)]{0,512}(?=\s|$)", re.I)
# Discord/Telegram autolink these as invites/gifts/shortlinks even without https://.
_CHAT_PATH_HOST = (
    r"discord(?:app)?\.(?:gg|com/invite|gift|gifts|new)|dis\.gd|"
    r"t\.me|telegram\.(?:me|dog)")
_AUTOLINK_TOKEN_RE = re.compile(
    rf"https?://[^\s<>]+|(?:{_CHAT_PATH_HOST})/[^\s<>]+|www\.[^\s<>]+", re.I)
_HOSTISH_RE = re.compile(
    r"(?i)www\.|https?://|discord(?:app)?\.(?:gg|com|gift|gifts|new)|dis\.gd|"
    r"t\.me|telegram\.(?:me|dog)")
_HOST_DELIM_RE = re.compile(r"[|;,]")
_BROADCAST_RE = re.compile(r"@(?:everyone|here)\b", re.I)
_SYMBOL_KEEP_RE = re.compile(r"[^A-Za-z0-9_+\- $]+")  # no '.': domain-like tickers must not autolink
_CLEAN_HEADROOM = 128  # extra chars of source to inspect before the displayed limit

# explorer host -> chain (a "www." prefix is ignored; any other host, e.g. etherscan.io.evil.com, is a plain URL)
EXPLORER_HOSTS = {
    "etherscan.io": "ethereum",
    "basescan.org": "base",
    "arbiscan.io": "arbitrum",
    "optimistic.etherscan.io": "optimism",
    "polygonscan.com": "polygon",
    "bscscan.com": "bsc",
    "snowtrace.io": "avalanche",
    "solscan.io": "solana",
}
DEXSCREENER_HOST = "dexscreener.com"


def _worst(*verdicts: str) -> str:
    return max(verdicts, key=lambda v: _RANK[v]) if verdicts else PASS


def _md_label(m) -> str:
    return (m.group(1) or "").strip() or "link"


def _safe_hostname(host: str) -> str:
    """First DNS host only: drop `|` / `;` / `,` jammed extra hosts Discord still autolinks."""
    host = _HOST_DELIM_RE.split((host or "").strip().strip("."), 1)[0].strip().strip(".")
    return host


def _http_split(url: str):
    """Fail-closed http(s) split: (scheme, hostname, port) or (None, None, None). Never raises."""
    try:
        parts = urlsplit(str(url).replace("\\", "/"))
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None, None, None
        try:
            host = _safe_hostname(parts.hostname or "")
        except (ValueError, TypeError):
            return None, None, None
        try:
            port = parts.port
        except ValueError:
            port = None
        return scheme, host, port
    except (ValueError, TypeError, AttributeError):
        return None, None, None


def _origin_only(url: str) -> str:
    """Keep scheme://hostname only (no userinfo, path, query, fragment, or jammed hosts).

    Never returns the original string. Empty hosts, invalid ports, and urlsplit
    failures yield "" so an invite cannot remain on the card. IPv6 hostnames are
    re-wrapped in brackets.
    """
    scheme, host, port = _http_split(url)
    if not scheme or not host:
        return ""
    if security.classify_url_host(host) is not None:
        return ""  # fail-closed: never emit an autolinkable or misleading IP origin
    if ":" in host:
        host = f"[{host}]"
    if port:
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


def _kept_prefix(token: str) -> str:
    """Host-only form of a leading autolink (https://…, www.…, or invite-host/path)."""
    token = str(token).replace("\\", "/")
    if _HTTP_RE.match(token):
        return _origin_only(token)
    origin = _origin_only("https://" + token)
    if origin.startswith("https://"):
        return origin[len("https://"):]
    host = _safe_hostname(token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0])
    if security.classify_url_host(host) is not None:
        return ""
    return host if "." in host and not host.startswith(".") else ""


def _host_only_tail(t: str) -> str:
    """Keep host only for a single host/path with no scheme (example.com/invite/…).

    Delimiter-jammed or invalid first labels never fall back to the raw input:
    foo|discord.gg, a leftover `|`, or an empty label would otherwise keep an
    autolinkable invite. Commas in function names (no `.` / `/`) are left as-is.
    """
    t = str(t).strip()
    if not t or " " in t:
        return t
    if _HTTP_RE.match(t):
        return _origin_only(t)
    if "://" in t:
        return ""
    jammed = bool(re.search(r"[|;]", t) or "/" in t or "?" in t or "#" in t
                  or ("," in t and ("." in t or "/" in t))
                  or _HOST_DELIM_RE.fullmatch(t))
    host = _safe_hostname(t.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0])
    if security.classify_url_host(host) is not None:
        return ""
    if "." in host and not host.startswith("."):
        return host
    return "" if jammed else t


def _drop_extra_autolinks(t: str) -> str:
    """Keep a URL target as host/origin only; drop later invite/gift/www tokens.

    Backslashes are treated as slashes so they cannot hide a second host.
    A leading www. token is reduced to www.host (the regex would otherwise consume
    the whole path). Scheme-prefixed cards keep scheme://host. Bare-domain cards
    keep the host and drop invite/gift tokens in the path.
    """
    t = str(t).replace("\\", "/")
    m = _AUTOLINK_TOKEN_RE.search(t)
    if not m:
        return _host_only_tail(t)
    if m.start() != 0:
        t = _WS_RE.sub(" ", _AUTOLINK_TOKEN_RE.sub(" ", t)).strip()
        return _host_only_tail(t)
    return _kept_prefix(t[: m.end()])


def _clean(s, limit: int) -> str:
    """Fold whitespace and strip chat markup so the Risk Card is safe to paste into Discord/Telegram.

    Work is bounded to the displayed window. Nested `[label](url)` wrappers, unclosed
    `[label](dest` tails (http(s) or scheme-less), and `<https://...>` angle autolinks
    are dropped; URL-like targets are reduced to host/origin (https, www., or bare
    domain); extra autolinkable hosts after the first are dropped. Fail-closed: any
    sanitiser exception yields an empty string rather than raw attacker text.
    """
    try:
        budget = max(int(limit) + _CLEAN_HEADROOM, 256)
        t = _WS_RE.sub(" ", _FORMAT_RE.sub(" ", str(s)[:budget])).strip()
        for _ in range(len(t) + 1):
            prev = t
            t = _MD_LINK_RE.sub(_md_label, t)
            t = _ANGLE_URL_RE.sub(" ", t)
            t = _ANGLE_MENTION_RE.sub(" ", t)
            t = _BROADCAST_RE.sub(" ", t)
            t = _WS_RE.sub(" ", t).strip()
            if t == prev:
                break
        t = _UNCLOSED_MD_RE.sub(_md_label, t)  # after well-formed links are gone; no closing )
        t = t.replace("](", " ")  # leftover Discord/Telegram masked-link starter
        t = _drop_extra_autolinks(t)
        t = t.replace("@", "\uff20")  # fullwidth @; Discord/Telegram will not treat it as a mention
        t = _WS_RE.sub(" ", t).strip()
        return t if len(t) <= limit else t[: max(0, limit - 3)].rstrip() + "..."
    except (ValueError, TypeError, RecursionError, re.error, AttributeError):
        return ""


# ---------------------------------------------------------------- classification
def _valid_address(chain: str, addr: str) -> bool:
    return bool((SOLANA_ADDRESS_RE if chain == "solana" else EVM_ADDRESS_RE).fullmatch(addr))


def _parse_explorer(raw: str):
    """(chain, address) for a known explorer / DexScreener token link, else None."""
    cand = raw if _SCHEME_RE.match(raw) else "https://" + raw
    try:
        parts = urlsplit(cand.replace("\\", "/"))
        host = (parts.hostname or "").lower()
        port = parts.port
    except (ValueError, TypeError):
        return None
    if parts.scheme.lower() not in ("http", "https") or parts.username or parts.password or port not in (None, 80, 443):
        return None
    if host.startswith("www."):
        host = host[4:]
    segs = [x for x in parts.path.strip("/").split("/")] if parts.path.strip("/") else []
    if host in EXPLORER_HOSTS:
        chain = EXPLORER_HOSTS[host]
        if len(segs) == 2 and segs[0].lower() == "token" and _valid_address(chain, segs[1]):
            return chain, segs[1]
    elif host == DEXSCREENER_HOST:
        if len(segs) == 2 and segs[0].lower() in defi_risk.CHAINS and _valid_address(segs[0].lower(), segs[1]):
            return segs[0].lower(), segs[1]
    return None


def _host_of(text: str) -> str:
    scheme, host, _port = _http_split(text if _SCHEME_RE.match(text) else "https://" + text)
    return (host or "").lower() if scheme else ""


def _looks_like_bare_domain(raw: str) -> bool:
    if _WS_RE.search(raw) or "://" in raw:
        return False
    try:
        host = urlsplit("//" + raw.replace("\\", "/")).hostname or ""
    except (ValueError, TypeError):
        return False
    return "." in host.strip(".") and not host.startswith(".")


def classify_input(raw: str, default_chain: str = "ethereum") -> dict:
    """Detect what was pasted. Raises ValueError on empty / oversized / unrecognised input. Never touches the network."""
    if not isinstance(raw, str):
        raise ValueError("input must be a string")
    text = raw.strip()
    if not text:
        raise ValueError("input is empty")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"input is too long (max {MAX_INPUT_CHARS} characters)")
    if _CTRL_RE.search(text):
        raise ValueError("input contains control characters")
    chain_default = defi_risk.validate_chain(default_chain)
    evm_chain = chain_default if chain_default != "solana" else "ethereum"

    def out(kind, chain=None, address=None, normalized=None):
        return {"input_type": kind, "normalized_input": normalized if normalized is not None else text,
                "chain": chain, "address": address}

    if text[:2].lower() == "0x":
        body = text[2:]
        if len(text) == 42 and EVM_ADDRESS_RE.fullmatch("0x" + body):
            return out("evm_token", evm_chain, "0x" + body, "0x" + body)
        if len(text) >= 10 and len(text) != 42 and len(body) % 2 == 0 and _HEX_RE.fullmatch(body):
            return out("calldata", None, None, "0x" + body.lower())
        raise ValueError("input starts with 0x but is neither a 42-char token address nor valid even-length hex calldata")
    if _WS_RE.search(text):
        raise ValueError("input contains whitespace; paste a single URL, token address, or hex calldata")
    if SOLANA_ADDRESS_RE.fullmatch(text):
        return out("solana_token", "solana", text)
    exp = _parse_explorer(text)
    if exp:
        return out("explorer_url", exp[0], exp[1])
    if _HTTP_RE.match(text):
        return out("url")
    if _SCHEME_RE.match(text):
        raise ValueError("unsupported URL scheme; only http:// and https:// links (or bare domains) are analysed")
    if _looks_like_bare_domain(text):
        return out("url")
    raise ValueError("unrecognised input: expected a URL, token address, explorer link, or hex calldata")


# ---------------------------------------------------------------- scoring helpers
def _security_findings(report, source: str) -> list:
    return [{"severity": f.severity, "code": f.code, "message": f.message, "source": source} for f in report.findings]


def _token_findings(report) -> list:
    return [{"severity": f["severity"], "code": f["code"], "message": f["detail"], "source": "token"}
            for f in report.findings]


def _security_score(findings: list, verdict: str) -> int:
    score = sum(45 if f["severity"] == BLOCK else 15 if f["severity"] == WARN else 0 for f in findings)
    if verdict == BLOCK:
        score = max(score, defi_risk.BLOCK_SCORE_FLOOR)
    return int(min(100, max(0, score)))


def _token_report(chain: str, address: str, token_fixture, token_fn, timeout: float):
    """(TokenRiskReport | None, unavailable_message | None)."""
    if token_fixture is not None:
        if not isinstance(token_fixture, dict) or ("dexscreener" not in token_fixture and "goplus" not in token_fixture):
            raise ValueError("token_fixture must be a dict with 'dexscreener' and/or 'goplus' keys")
        now = token_fixture.get("now")
        rep = defi_risk.evaluate(chain, address, token_fixture.get("dexscreener"), token_fixture.get("goplus"),
                                 now=now if isinstance(now, (int, float)) and not isinstance(now, bool) else None)
        rep.sources = {k: ("fixture" if v == "ok" else v) for k, v in rep.sources.items()}
        return rep, None
    try:
        if token_fn is not None:
            return token_fn(chain, address), None
        return defi_risk.analyze_token(chain, address, timeout=timeout), None
    except (OSError, RuntimeError):
        return None, "public token data sources are unreachable right now; the token itself could not be assessed"


def _short(addr: str) -> str:
    return addr if len(addr) <= 14 else addr[:6] + "..." + addr[-4:]


def _symbol(token_report) -> str:
    if token_report is None:
        return "token"
    c, m = token_report.contract_summary or {}, token_report.market_summary or {}
    raw = str(c.get("token_symbol") or m.get("token_symbol") or "token")[:64]
    cleaned = _clean(raw, 48)
    if _HOSTISH_RE.search(cleaned):
        return "token"
    sym = _SYMBOL_KEEP_RE.sub("", cleaned)
    sym = _WS_RE.sub(" ", sym).strip(" ._-+$")
    if len(sym) > 24:
        sym = sym[:21].rstrip() + "..."
    return sym or "token"


def _target(kind: str, norm: str, chain, address, token_report, call_report) -> str:
    if kind in ("evm_token", "solana_token"):
        return f"{_symbol(token_report)} on {chain} {_short(address)}"
    if kind == "explorer_url":
        host = _host_of(norm) or "explorer"
        return f"{_symbol(token_report)} on {chain} {_short(address)} (via {host})"
    if kind == "calldata":
        d = call_report.details or {}
        return f"calldata {d.get('selector') or ''} {d.get('function') or 'unknown function'}, {d.get('length_bytes')} bytes".replace("  ", " ")
    return _clean(norm, 70)


def _headline(kind: str, verdict: str, ordered: list, chain, token_report) -> str:
    def core(s):
        return _clean(s, 170).rstrip(". ")
    if verdict == BLOCK:
        top = next(f for f in ordered if f["severity"] == BLOCK)
        return f"Do not proceed: {core(top['message'])}."
    if verdict == WARN:
        top = next(f for f in ordered if f["severity"] == WARN)
        return f"Proceed with caution: {core(top['message'])}."
    if kind == "calldata":
        return "No drainer patterns found in this calldata (decoded statically, never sent)."
    if kind == "url":
        return "No static red flags found in this link (analysed as text only, never opened)."
    if kind == "explorer_url":
        return f"No red flags found for {_symbol(token_report)} on {chain} or in the link itself."
    return f"No risk flags found for {_symbol(token_report)} on {chain} from public market and contract data."


def build_share_card(result: dict) -> str:
    v = result["verdict"]
    score = int(result["risk_score"])
    filled = max(0, min(10, round(score / 10)))
    bar = "\u2588" * filled + "\u2591" * (10 - filled)
    label = _TYPE_LABEL.get(result["input_type"], "Input")
    if result.get("chain"):
        label += f" ({result['chain']})"
    lines = [f"{_BADGE[v]} PTESG RISK CARD: {v}",
             f"Target: {_clean(result['target'], 90)}",
             f"Type: {label}",
             f"Risk score: {score}/100 {bar}",
             _clean(result["headline"], 200),
             "Top findings:"]
    top = result["findings"][:3]
    if top:
        for i, f in enumerate(top, 1):
            lines.append(f"{i}. {_SEV_ICON.get(f['severity'], '')} {_clean(f['message'], 140)}")
    else:
        lines.append("- none")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


# ---------------------------------------------------------------- main entry point
def universal_scan(raw: str, chain: str = "ethereum", token_fixture: dict | None = None, token_fn=None,
                   timeout: float = defi_risk.DEFAULT_TIMEOUT) -> dict:
    """Classify, run the matching read-only checks and return one unified, JSON-safe result.

    token_fixture: optional offline {"dexscreener", "goplus"[, "now"]} payloads (no network at all).
    token_fn: optional callable(chain, address) -> TokenRiskReport (used by tests / the web server).
    """
    c = classify_input(raw, chain)
    kind, norm, ch, addr = c["input_type"], c["normalized_input"], c["chain"], c["address"]
    details: dict = {}
    findings: list = []
    verdicts: list = []
    scores: list = []
    token_report = call_report = None

    if kind == "calldata":
        call_report = security.scan_calldata(norm)
        details["calldata"] = call_report.to_dict()
        f = _security_findings(call_report, "calldata")
        findings += f
        verdicts.append(call_report.verdict)
        scores.append(_security_score(f, call_report.verdict))
    if kind in ("url", "explorer_url"):
        url_report = security.scan_url(norm)
        details["url"] = url_report.to_dict()
        f = _security_findings(url_report, "url")
        findings += f
        verdicts.append(url_report.verdict)
        scores.append(_security_score(f, url_report.verdict))
    if kind in ("evm_token", "solana_token", "explorer_url"):
        token_report, unavailable = _token_report(ch, addr, token_fixture, token_fn, timeout)
        if token_report is not None:
            details["token"] = token_report.to_dict()
            findings += _token_findings(token_report)
            verdicts.append(token_report.verdict)
            scores.append(int(token_report.risk_score))
        else:
            findings.append({"severity": WARN, "code": "TOKEN_DATA_UNAVAILABLE", "message": unavailable, "source": "token"})
            details["token"] = {"chain": ch, "address": addr, "error": unavailable}
            verdicts.append(WARN)
            scores.append(25)
        if kind == "explorer_url" and _host_of(norm) in (DEXSCREENER_HOST, "www." + DEXSCREENER_HOST) \
                and any(f["code"] == "NO_LIQUIDITY_PAIRS" for f in findings):
            findings.append({"severity": INFO, "code": "DEXSCREENER_PAIR_URL_HINT", "source": "token",
                             "message": "DexScreener links usually carry a pair address, not the token contract; "
                                        "if no pairs were found, paste the token's contract address instead"})

    verdict = _worst(*verdicts)
    score = max(scores) if scores else 0
    if verdict == BLOCK:
        score = max(score, defi_risk.BLOCK_SCORE_FLOOR)
    if verdict == WARN:
        score = max(score, 1)
    ordered = sorted(findings, key=lambda x: _SEV_RANK.get(x["severity"], 3))  # stable: BLOCK, WARN, INFO
    actionable = [f for f in ordered if f["severity"] != INFO]
    shown = actionable + [f for f in ordered if f["severity"] == INFO and (not actionable or f["code"].endswith("_HINT"))]
    result = {
        "input_type": kind,
        "normalized_input": norm if len(norm) <= 2048 else norm[:2045] + "...",
        "chain": ch,
        "verdict": verdict,
        "risk_score": int(min(100, max(0, score))),
        "target": _target(kind, norm, ch, addr, token_report, call_report),
        "headline": "",
        "reasons": [],
        "findings": shown[:12],
        "details": details,
        "share_card": "",
        "version": VERSION,
        "disclaimer": DISCLAIMER,
    }
    if addr:
        result["address"] = addr
    result["headline"] = _headline(kind, verdict, ordered, ch, token_report)
    result["reasons"] = [_clean(f["message"], 240) for f in shown[:8]]
    result["share_card"] = build_share_card(result)
    return defi_risk._sanitize(result)
