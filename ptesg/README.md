# Pre-Trade Execution & Security Guard (PTESG v1.5)

Strictly **read-only / educational / defensive** (v1.2 adds a 100% simulated paper-trading layer, v1.3 an offline-capable strategy backtester, v1.4 a public read-only token/pool risk scanner + local web UI, and v1.5 a universal one-paste scanner with a shareable Risk Card; see below). Uses public Kraken market data and public Ethereum RPC reads,
plus static inspection of JSON payloads, URLs, and local folders. No wallets, private keys, signing, order placement,
or trading. Verdicts are heuristics, not financial or security advice.

Stdlib-only Python 3.10+ (no third-party dependencies).

## Files
| File | Purpose |
|---|---|
| `execution.py` | Kraken public `Depth` order-book audit: best bid/ask, spread bps, VWAP, slippage vs mid, depth, verdict |
| `oracle.py` | Chainlink ETH/USD & BTC/USD `decimals()` + `latestRoundData()` via `eth_call`: staleness, sanity, spot divergence |
| `security.py` | Static checks: EIP-7702 authorizations & `0xef0100` code slots, EIP-2612 Permit / Permit2, URLs, repo lures |
| `paper.py` | **v1.2** paper-trading engine: SQLite ledger, guard-gated simulated fills at order-book VWAP, risk caps, status/PnL/drawdown, append-only audit journal |
| `backtest.py` | **v1.3** deterministic, look-ahead-free backtester: Kraken public `OHLC` / CSV / JSON loaders, `ema-cross` / `rsi-reversion` / `dca` strategies, fee + slippage model, risk caps, drawdown circuit breaker, buy-and-hold benchmarks, Sharpe/Sortino |
| `defi_risk.py` | **v1.4** read-only token/pool risk: DexScreener + GoPlus public GETs (allowlisted), strict validation, deterministic PASS/WARN/BLOCK + 0-100 score, offline fixtures |
| `scanner_web.py` | **v1.4/v1.5** hardened local web UI + JSON API (127.0.0.1:8787) exposing only the public safety layer; v1.5 adds the "Universal Check" hero tab + visual Risk Card |
| `Dockerfile` | **v1.5** non-root, stdlib-only image for the public read-only scanner (`USER nobody`, healthcheck, no pip) |
| `fly.toml` | **v1.5** Fly.io template (internal port 8787, health check, `PTESG_ENABLE_HSTS=1`, `PTESG_TRUST_PROXY_HEADERS=1`) |
| `universal.py` | **v1.5** read-only universal one-paste scanner: auto-detects URL / token / explorer link / calldata, unified verdict + shareable Risk Card (imports only `security.py` and `defi_risk.py`) |
| `pretrade.py` | **v1.4** read-only pre-trade check (Kraken depth + optional Chainlink) shared by the CLI and web UI |
| `guard.py` | CLI entrypoint (v1.1 subcommands unchanged + `paper ...` + `backtest ...` + `token-risk` / `scan-calldata` / `serve`) |
| `tests/test_guard.py` | Offline unittest suite for v1.1 (network mocked) |
| `tests/test_paper.py` | Offline unittest suite for v1.2 paper trading (network mocked) |
| `tests/test_backtest.py` | Offline unittest suite for v1.3 backtester (no network) |
| `tests/test_defi_risk.py`, `tests/test_calldata.py`, `tests/test_scanner_web.py` | Offline v1.4 suites (fixtures, mocked network, ephemeral 127.0.0.1 server), extended in v1.5 |
| `tests/test_universal.py` | Offline v1.5 suite for `universal.py` and `guard.py check` |

## Usage
```bash
cd /workspace/pretrade-guard

# Execution quality (live Kraken book)
python3 guard.py execution --pair ETHUSD --side buy --usd 10000
python3 guard.py execution --pair BTCUSD --side sell --usd 250000 --warn-slippage 10 --block-slippage 40

# Chainlink oracle freshness (+ optional spot comparison)
python3 guard.py oracle --feed ETH/USD
python3 guard.py oracle --feed BTC/USD --live-spot          # compare to live Kraken mid
python3 guard.py oracle --feed ETH/USD --spot 1460.0

# Static security checks
python3 guard.py check-7702 --file auth.json --allow-delegate 0x... --chain-id 1
python3 guard.py check-permit --file permit.json --allow-spender 0x... --max-deadline 3600
python3 guard.py scan-url "https://example.com/claim"
python3 guard.py scan-repo ./some-downloaded-folder
python3 guard.py scan-repo ./some-downloaded-folder --exclude-tests   # skip Python test files only (tests/**/*.py, test_*.py, *_test.py, conftest.py)

# Full end-to-end demo
python3 guard.py demo
python3 guard.py demo --json-out demo.json

# Tests
python3 -m unittest discover -s tests -v
```
Add `--json` to any check subcommand for machine-readable output. Exit code: `0` = PASS/WARN, `2` = BLOCK, `1` = error.

### Input shapes
EIP-7702 authorization:
```json
{"chainId": 0, "address": "0x<delegate>", "nonce": 0, "signer": "0x<authority>", "submitter": "0x<tx sender>"}
```
or `{"authorizationList": [...]}`; or an account code slot `{"code": "0xef0100<delegate>"}`.

Permit / Permit2: standard EIP-712 typed data `{"domain": {...}, "primaryType": "Permit" | "PermitSingle" | "PermitBatch", "message": {...}}`.

## PTESG v1.2 — paper trading, simulated execution & risk journal
**100% paper-only**: no wallets, no keys, no live order placement. External access stays read-only (public Kraken order book,
public Chainlink `eth_call`). The ledger is a local SQLite file (stdlib `sqlite3`, ACID); default `~/.ptesg/ledger.db`, override with `--ledger PATH`.

```bash
python3 guard.py paper init --cash 100000 --fee-bps 10 --max-position-pct 25 --max-order-usd 25000   # these are the defaults
python3 guard.py paper buy SOLUSD 5000                      # USD notional; audited, then filled at order-book VWAP + fee
python3 guard.py paper buy ETHUSD 5000                      # ETH/BTC also get the Chainlink oracle check vs Kraken spot
python3 guard.py paper buy SOLUSD 20000 --allow-warn        # accept a WARN verdict (journaled as allowed_warn=True)
python3 guard.py paper sell SOLUSD 1000                     # USD proceeds;  --base <qty> sells base units;  --all closes the position
python3 guard.py paper status                               # mark-to-market equity, PnL, win rate, fees, slippage, drawdown
python3 guard.py paper history --limit 10                   # newest first; --all, --blocked-only
python3 guard.py paper reset --cash 50000                   # wipe ledger; unspecified settings are kept
python3 guard.py paper status --ledger /tmp/demo.db --json  # any subcommand: --ledger PATH, --json
```
- **Gating**: every order runs the v1.1 execution audit (and the oracle check for ETH/BTC) first. `BLOCK` -> status `BLOCKED`; `WARN` -> `REJECTED` unless `--allow-warn`; an unreachable oracle fails closed (`REJECTED`). Blocked/rejected attempts are journaled with full reasons and metrics and never change cash or positions.
- **Risk rules** (`REJECTED`): max single order (default $25,000), sufficient cash incl. fee, no naked shorts / selling more than held, max position concentration (default 25% of equity, buys only).
- **Fills**: priced at the order-book VWAP (never mid) + taker fee (default 10 bps). Entry fees are capitalised into cost basis; `realized PnL = proceeds - sell fee - cost basis sold`, so `equity - start == realized + unrealized`. Average entry is quantity-weighted.
- **Journal**: append-only (SQLite triggers forbid UPDATE/DELETE). Fields: UTC timestamp, pair, side, notional, base qty, mid, VWAP fill, slippage bps, fee, execution/oracle verdicts, `allowed_warn`, status `FILLED|BLOCKED|REJECTED`, reason, plus the raw audit reports.
- **Exit codes** (same as v1.1): `0` filled / OK, `2` order BLOCKED or REJECTED, `1` error (e.g. ledger not initialised, bad arguments, network failure).
- **status** marks open positions at the live Kraken mid (falls back to the last known mark if the fetch fails) and reports cash, positions value, equity, unrealized/realized PnL, total return, win rate over closed sells, fees, simulated slippage cost, high-water mark and current/max drawdown (drawdown is computed over recorded equity snapshots: init, each fill, each `status` call; use `--no-snapshot` to skip recording).
- Not modelled: partial fills (insufficient visible depth is a BLOCK), funding/borrow, exit costs inside unrealized PnL, latency between audit and fill.

## PTESG v1.3 — deterministic strategy backtester
**Read-only and research-only**: the only network call is Kraken's public `GET /0/public/OHLC` (or none at all with `--file`). No accounts, no credentials, no orders.

```bash
python3 guard.py backtest --pair BTCUSD --interval 1440 --strategy all           # ema-cross, rsi-reversion, dca + buy-and-hold, ranked
python3 guard.py backtest --pair SOLUSD --interval 60 --strategy ema-cross --max-drawdown-pct 10
python3 guard.py backtest --pair BTCUSD --file candles.csv --strategy rsi-reversion --oversold 25 --overbought 75 --json
python3 guard.py backtest --file candles.json --strategy dca --dca-every 24 --dca-usd 500 --cash 50000 --fee-bps 10 --slippage-bps 5
# options: --interval 1|5|15|30|60|240|1440|10080|21600 (default 60)  --since <unix>  --max-position-pct 25  --max-drawdown-pct 15 (0 = off)
#          --ema-fast/--ema-slow 12/26  --rsi-period 14  --oversold 30  --overbought 70  --dca-every 24  --dca-usd (default 1% of --cash)
```
- **No look-ahead**: strategies consume candles one at a time; a signal computed from bars `[0..t]` (at the bar-t close) is filled at the **bar t+1 open** - never at the bar-t close. The final bar's signal is discarded. Kraken's still-forming last candle is dropped.
- **Costs**: `--fee-bps` per side (default 10); adverse slippage `--slippage-bps` (default 5): buys fill at `open*(1+s)`, sells at `open*(1-s)`.
- **Risk**: starting cash $100,000; position capped at `--max-position-pct` of equity (default 25%); no leverage, no shorts. Circuit breaker: when drawdown from the high-water mark reaches `--max-drawdown-pct` (default 15%), new buys are refused for the rest of the run (it latches; sells still work) and `circuit_breaker_triggered`/`circuit_breaker_ts` are reported.
- **Strategies**: `ema-cross` (EMA12 crossing EMA26 up = buy to the cap, down = sell all), `rsi-reversion` (Wilder RSI14 crossing below 30 = buy, above 70 = sell all), `dca` (fixed-dollar buy every 24 bars, within the cap/cash/breaker).
- **Benchmarks** (same window, costs and first-fill rule): buy-and-hold with the matched `max-position-pct` allocation (the fair comparison for `alpha_vs_bh_pct`) and buy-and-hold with 100% deployed.
- **Metrics**: total / benchmark / alpha returns, max drawdown, annualised Sharpe & Sortino (from per-bar equity returns and the interval; `0.0` when the deviation is zero), trades, closed trades, win rate and profit factor (`null` when there is nothing closed / no losing trade), fees, slippage, cost drag. `final_equity == starting_cash + realized_pnl + unrealized_pnl` (unrealized marked at the last close).
- **Files**: CSV `timestamp,open,high,low,close[,volume]` (epoch seconds/ms or ISO-8601) or JSON (list of objects, Kraken-style arrays, or a raw Kraken response); input is sorted and de-duplicated by timestamp. `--json` output is strict JSON (never NaN/Infinity). Exit codes: `0` ok, `1` error.
- Not modelled: partial fills, order-book depth, funding, latency, taxes. Past performance on one price window is not evidence of future edge; the benchmark rows exist to keep that honest.


## PTESG v1.4 (Phase 1): public read-only token/pool risk + local scanner UI
**Strictly read-only, non-custodial, zero keys, GET-only.** The public safety layer never touches wallets, credentials or orders, and never exposes the private paper ledger or backtester.

```bash
python3 guard.py token-risk --chain ethereum --address 0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984   # live: DexScreener + GoPlus
python3 guard.py token-risk --file fixture.json --json        # offline: {"chain","address","dexscreener":...,"goplus":...}
python3 guard.py scan-calldata 0x095ea7b3...  [--to 0x...]     # static approve/permit/setApprovalForAll decoder
python3 guard.py serve [--host 127.0.0.1] [--port 8787] [--rate-limit 60]   # local web UI + JSON API
```
- **defi_risk.py** (stdlib): chains ethereum, base, arbitrum, optimism, polygon, bsc, avalanche, solana; strict address regexes (EVM 0x+40 hex, Solana base58 32-44) - anything else is rejected before any network call. Only HTTPS GETs to api.dexscreener.com and api.gopluslabs.io (allowlisted hosts, redirects refused, 4 MB response cap, 10 s timeout). If one source fails or has no record, the other is still scored and a PARTIAL_COVERAGE finding is added.
- **Verdicts / score**: BLOCK for honeypot, cannot-sell-all, cannot-buy, selfdestruct, buy/sell tax >= 15%, total base-pair DEX liquidity < 10k USD, or no DEX pairs (NO_LIQUIDITY_PAIRS). WARN for liquidity < 100k USD, tax in [5%, 15%), not open source, proxy, mintable, hidden owner, can-take-back-ownership, top-10 holders >= 50% (burn/zero addresses excluded), top pair < 24h old, 24h price change <= -50%, FDV/liquidity > 100x (plus Solana freeze/close/transfer-fee/hook authorities). risk_score 0-100 is a deterministic weighted sum (any BLOCK floors it at 80). Exit codes: 0 PASS/WARN, 2 BLOCK, 1 error.
- **scanner_web.py** (stdlib http.server): GET / (dark single-page UI: URL Guard, Calldata Guard, Token & Pool Risk, Pre-Trade Execution Check), GET /api/health, and JSON POST endpoints /api/scan-url, /api/scan-calldata, /api/token-risk, /api/pretrade. Binds 127.0.0.1 only unless --allow-remote; per-IP sliding-window rate limit (429), 32 KB body cap (413), strict JSON + field schemas (400), wrong method (405), Host check against DNS rebinding (421), cross-origin POST refusal (403); nonce-based CSP with no external resources, nosniff, X-Frame-Options DENY, no-referrer, no-store. URLs are analysed statically and never fetched; the UI renders results with textContent only. It does not import paper.py, backtest.py or guard.py.
- **pretrade.py**: guard.evaluate_pretrade = public Kraken depth audit + optional Chainlink feed check (ETH/USD, BTC/USD) using the book mid as spot.

## PTESG v1.5: universal one-paste scanner + shareable Risk Card

Paste **one thing** and get one verdict (read-only, non-custodial; URLs are analysed as text and never opened, calldata is
decoded and never sent):

```bash
python3 guard.py check "https://metamask-wallet-airdrop.xyz/claim"            # URL / bare domain  -> security.scan_url
python3 guard.py check 0x095ea7b3...                                          # hex calldata       -> security.scan_calldata
python3 guard.py check 0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984 --chain ethereum   # EVM token   -> defi_risk (DexScreener + GoPlus)
python3 guard.py check JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN            # Solana mint
python3 guard.py check https://etherscan.io/token/0x1f98...F984               # explorer link: URL scan + token risk, worst verdict wins
python3 guard.py check <input> --json        # full machine-readable result
python3 guard.py check <input> --card        # print ONLY the Telegram/Discord-friendly Risk Card text
python3 guard.py check <token> --file fixture.json   # offline token fixture {dexscreener, goplus}
```
Detected types: `calldata`, `evm_token`, `solana_token`, `explorer_url` (etherscan / basescan / arbiscan / optimistic.etherscan /
polygonscan / bscscan / snowtrace / solscan / dexscreener.com/<chain>/<addr>) and `url`. Inputs are limited to 8192 characters.
Exit code: `0` = PASS/WARN, `2` = BLOCK, `1` = error. If the phishing check returns BLOCK on an explorer link, the overall verdict stays BLOCK.

**API:** `POST /api/universal-scan` with `{"input": "...", "chain": "ethereum"}` (`chain` optional) returns
`input_type, normalized_input, chain, verdict, risk_score, headline, reasons, findings, details, share_card`.
Same hardening as every endpoint (rate limit, 32 KB body cap, Host/Origin checks, nonce CSP, strict schema).
The web UI at `/` opens on **Universal Check** with a colour-coded verdict banner, score bar, top findings, token metrics and a
one-click **Copy Risk Card** button (all DOM built with `textContent`, no `innerHTML`).

**Large-cap tuning:** `FDV_LIQUIDITY_RATIO` now warns only when (FDV/liquidity > 100x **and** DEX liquidity < $5M) **or** FDV/liquidity > 500x,
so large caps such as UNI (~160x on $21.6M DEX liquidity) pass cleanly.

**Hardening fixes:** a direct GoPlus payload lacking `code`/`result` is accepted only if it contains a distinctive
GoPlus token-security field (`is_honeypot`, `mintable`, … — not generic envelope keys such as `metadata` or
`holders`); gateway/error JSON now yields `PARTIAL_COVERAGE`, never a clean PASS. Permit2 `approve` amounts
`>= 2**159` are treated as unlimited. Risk Card / `_clean` peels Discord/Telegram `@everyone`/`@here` mentions,
`<@id>`/`<#channel>` pings, markdown links (nested, unclosed http(s) or scheme-less invite destinations, and
`<https://...>` angle autolinks), extra autolinkable hosts after the first (including Discord gift/shortlink
hosts such as `discord.gift` / `dis.gd` / `discord.new`), and reduces URL-like card text to **host/origin
only** (`scheme://hostname` with no userinfo, or `www.host` / a bare domain, with query and fragment
dropped) so a path cannot embed an invite, gift, or extra autolink. Empty-host URLs such as
`https:///discord.gg/…` are dropped rather than kept. Hosts jammed with `|` / `;` / `,` keep only the
first hostname; a dotless or empty first label never falls back to the raw input. Invalid ports
(`:99999`, `:abc`) do not crash `urlsplit` and are omitted. IP-literal and obfuscated-numeric hosts
are omitted entirely (not emitted as `https://[::1]` / `https://0x7f000001`). Backslashes are treated
as slashes. Token tickers that look like hosts are replaced with `token`. The sanitiser is fail-closed:
exceptions yield an empty string, never raw attacker text.
Work is bounded to the displayed window so attacker-controlled names or URL paths cannot ping, phish, or
stall a scan.

**Numeric / obfuscated IP hosts:** `scan_url` (and therefore Universal Check) treats hex dwords
(`https://0x7f000001/`), decimal dwords (`http://2130706433/`), octal dotted forms (`http://0177.0.0.1/`),
shortened IPv4 (`http://127.1/`), and IPv4-mapped IPv6 (`http://[::ffff:127.0.0.1]/`) as high-risk:
`URL_OBFUSCATED_IP` and/or `URL_PRIVATE_NETWORK` **BLOCK**. Ordinary public dotted-decimal / IPv6 literals
still **WARN** (`URL_RAW_IP`). Risk Card origin sanitisation is fail-closed for IP-like hosts: they are
never emitted as `scheme://…` origins, so a numeric or loopback host cannot autolink or look like a
normal dApp domain.

## Public read-only hosting

The scanner is safe to expose as a **read-only, zero-key, zero-wallet-connect** service (it never
imports the paper ledger or backtester). Bind loopback for local use; use `--allow-remote` only behind
a TLS reverse proxy.

```bash
# Local (HTTP, 127.0.0.1 — do NOT set PTESG_ENABLE_HSTS)
python3 guard.py serve --host 127.0.0.1 --port 8787

# Behind Fly.io / Cloudflare (HTTPS proxy). From this directory:
#   fly launch --copy-config --no-deploy && fly deploy
# Dockerfile: non-root USER nobody, stdlib-only, HEALTHCHECK GET /api/health
PTESG_ENABLE_HSTS=1 PTESG_TRUST_PROXY_HEADERS=1 PTESG_TRUSTED_PROXY_HEADER=Fly-Client-IP \
  python3 guard.py serve --host 0.0.0.0 --port 8787 --allow-remote
```

- `PTESG_ENABLE_HSTS=1` adds `Strict-Transport-Security: max-age=31536000; includeSubDomains`. Leave it
  unset for local `http://127.0.0.1` so browsers do not pin HSTS onto HTTP-only dev.
- `PTESG_TRUST_PROXY_HEADERS=1` trusts **exactly one** client-IP header, set with
  `PTESG_TRUSTED_PROXY_HEADER` (`Fly-Client-IP` default / Fly.io, `CF-Connecting-IP` for Cloudflare,
  or `X-Forwarded-For` for the **right-most** hop). Unused headers are ignored so a Cloudflare client
  cannot spoof `Fly-Client-IP`. When the flag is unset, every proxy header is ignored (spoof-proof).
- Read-only DexScreener / GoPlus / Kraken lookups are cached in memory (~60s TTL, capped entries) so
  public traffic cannot stampede upstream rate limits.

## Default thresholds
- Execution: spread WARN >= 10 bps / BLOCK >= 50 bps; slippage vs mid WARN >= 15 / BLOCK >= 75 bps; partial fill -> BLOCK; side depth < 3x order -> WARN.
- Oracle: age > 1x heartbeat (3600 s) -> WARN, > 2x -> BLOCK; answer <= 0, `updatedAt == 0`, or `answeredInRound < roundId` -> BLOCK; spot divergence WARN >= 50 bps / BLOCK >= 200 bps.
- Security: `chain_id == 0`, non-allowlisted delegate/spender, unlimited allowance, missing EIP-712 domain `chainId`/`verifyingContract`, punycode hosts, brand impersonation, webhook exfil, bundled `luajit.exe`, and env-read + outbound-send combos -> BLOCK. Delegate allowlist is empty by default (every non-revoke delegate is flagged); spender allowlist contains canonical Permit2 only.

## v1.1 repo-scanner tightening
- `REPO_OUTBOUND_POST` only fires on real POST/upload patterns: POST helpers in requests/httpx/axios, an explicit POST method in fetch or Invoke-WebRequest, curl with a POST verb or a data/form/upload body, and urllib `Request`/`urlopen` calls that carry a request body. Plain GETs (body-less urllib `Request`/`urlopen`, `requests.get`, curl without a body) and read-only JSON-RPC POSTs (body mentions `jsonrpc`) are not flagged.
- `REPO_KEY_SCRAPE` is skipped for documentation files (`.md`, `.markdown`, `.rst`, `.txt`, `README`); code/config files are still checked.
- `scan-repo --exclude-tests` skips **Python test files only**: `*.py` under `tests/`, `test/`, `__tests__/`, `spec/` directories, plus `test_*.py`, `*_test.py` and `conftest.py`. Non-Python files (`test_loader.js`, `test_dropper.cmd`, `tests/run.sh`, ...) are always scanned. Default is off (everything scanned).
- Outbound-POST detection parses Python with `ast` (static only; nothing is executed): `Request(url, body)`, `urlopen(url, body)`, `data=`/write-method calls are uploads, while `urlopen(url, None)` / `Request(url, data=None)` are GETs. A read-only JSON-RPC body (e.g. `eth_call`) is exempt only when the payload itself is such a call with no secret/env data; nearby comments never exempt anything. Non-Python or unparseable files use a conservative text fallback.
- The scanner's own rule definitions, demo fixtures and test fixtures spell indicator strings with regex hex escapes or split string literals, so self-scanning the project no longer flags itself. Generated demo lure files are unchanged.

## Caveats
- Order-book depth is limited to the 500 levels requested; hidden/iceberg liquidity is not visible.
- Slippage is measured against the mid-price, so it includes half the spread; exchange fees are not included.
- Oracle staleness uses the latest block timestamp from the RPC.
- Static scans are heuristics: PASS is not a guarantee of safety, and keyword hits can be false positives.
