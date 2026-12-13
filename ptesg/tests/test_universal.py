"""Offline tests for PTESG v1.5 universal.py (one-paste scanner + shareable Risk Card) and `guard.py check`.

Zero network: token data is injected via token_fixture / token_fn, and outbound HTTP is patched to fail.
"""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import unittest
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import defi_risk  # noqa: E402
import guard  # noqa: E402
import security  # noqa: E402
import universal  # noqa: E402

NOW = 1_765_000_000.0
TOKEN = "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"
SOL_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"
UNLIMITED_APPROVE = "0x095ea7b3" + "0" * 24 + "ab" * 20 + "f" * 64
PERMIT2 = "000000000022d473030f116ddee9f6b43ac78ba3"
SAFE_APPROVE = "0x095ea7b3" + "0" * 24 + PERMIT2 + "%064x" % 1000
FOOTER = "Checked with PTESG (read-only, non-custodial \u2014 informational only)"


def pair(liq=500_000.0, fdv=10_000_000.0, chain="ethereum", base=TOKEN, symbol="TKN"):
    return {"chainId": chain, "dexId": "uniswap", "pairAddress": "0x" + "aa" * 20,
            "baseToken": {"address": base, "name": "Token", "symbol": symbol},
            "quoteToken": {"address": "0x" + "cc" * 20, "symbol": "WETH"},
            "priceUsd": "5.25", "volume": {"h24": 250_000.0}, "priceChange": {"h24": 1.5},
            "liquidity": {"usd": liq}, "fdv": fdv, "marketCap": fdv * 0.8,
            "pairCreatedAt": int((NOW - 400 * 86400) * 1000)}


def fixture(honeypot=False, symbol="TKN", **kw):
    rec = {"is_open_source": "1", "is_honeypot": "1" if honeypot else "0", "buy_tax": "0", "sell_tax": "0",
           "token_symbol": symbol, "holders": [{"address": "0x" + "%040x" % 1, "percent": "0.05", "tag": ""}]}
    return {"dexscreener": {"pairs": [pair(symbol=symbol, **kw)]},
            "goplus": {"code": 1, "result": {TOKEN.lower(): rec}}, "now": NOW}


def no_network(*a, **k):
    raise AssertionError("network access attempted in an offline test")


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = guard.main(argv)
    return rc, out.getvalue(), err.getvalue()


class OfflineCase(unittest.TestCase):
    def setUp(self):
        for target in (mock.patch.object(urllib.request, "urlopen", side_effect=no_network),
                       mock.patch.object(defi_risk, "_http_get_json", side_effect=no_network)):
            target.start()
            self.addCleanup(target.stop)


class TestClassify(OfflineCase):
    def kind(self, raw, chain="ethereum"):
        return universal.classify_input(raw, chain)

    def test_calldata(self):
        c = self.kind(UNLIMITED_APPROVE)
        self.assertEqual(c["input_type"], "calldata")
        self.assertIsNone(c["chain"])
        self.assertEqual(self.kind("0X095EA7B3")["normalized_input"], "0x095ea7b3")  # selector only, >= 10 chars
        self.assertEqual(self.kind("  " + UNLIMITED_APPROVE + "\n")["input_type"], "calldata")
        self.assertEqual(self.kind("0x" + "ab" * 4095)["input_type"], "calldata")  # exactly 8192 chars

    def test_calldata_rejects_malformed_hex(self):
        for bad in ("0x095ea7b", "0xzzzzzzzzzz", "0x", "0x1234", "0x" + "ab" * 20 + "c", "0x" + "g" * 40):
            with self.assertRaises(ValueError, msg=bad):
                self.kind(bad)

    def test_evm_token_and_chain_selection(self):
        c = self.kind(TOKEN)
        self.assertEqual((c["input_type"], c["chain"], c["address"]), ("evm_token", "ethereum", TOKEN))
        self.assertEqual(self.kind(TOKEN, "base")["chain"], "base")
        self.assertEqual(self.kind(TOKEN, "Arbitrum")["chain"], "arbitrum")
        self.assertEqual(self.kind(TOKEN, "solana")["chain"], "ethereum")  # EVM address never goes to Solana
        upper = self.kind("0X" + "A" * 40)
        self.assertEqual((upper["input_type"], upper["address"]), ("evm_token", "0x" + "A" * 40))  # 0X is normalised

    def test_solana_token(self):
        c = self.kind(SOL_MINT, "base")
        self.assertEqual((c["input_type"], c["chain"], c["address"]), ("solana_token", "solana", SOL_MINT))
        for not_sol in ("1" * 31, "1" * 45, "0" * 32, "O" * 32):
            with self.assertRaises(ValueError, msg=not_sol):
                self.kind(not_sol)

    def test_explorer_urls_extract_chain_and_address(self):
        evm = {"etherscan.io": "ethereum", "basescan.org": "base", "arbiscan.io": "arbitrum",
               "optimistic.etherscan.io": "optimism", "polygonscan.com": "polygon", "bscscan.com": "bsc",
               "snowtrace.io": "avalanche"}
        for host, chain in evm.items():
            c = self.kind("https://%s/token/%s" % (host, TOKEN))
            self.assertEqual((c["input_type"], c["chain"], c["address"]), ("explorer_url", chain, TOKEN), host)
        c = self.kind("https://solscan.io/token/" + SOL_MINT)
        self.assertEqual((c["input_type"], c["chain"], c["address"]), ("explorer_url", "solana", SOL_MINT))
        for chain in defi_risk.CHAINS:
            addr = SOL_MINT if chain == "solana" else TOKEN
            c = self.kind("https://dexscreener.com/%s/%s" % (chain, addr))
            self.assertEqual((c["input_type"], c["chain"], c["address"]), ("explorer_url", chain, addr), chain)
        self.assertEqual(self.kind("etherscan.io/token/" + TOKEN)["input_type"], "explorer_url")  # no scheme
        self.assertEqual(self.kind("https://www.etherscan.io/token/%s?a=0x1#code" % TOKEN)["chain"], "ethereum")
        self.assertEqual(self.kind("https://etherscan.io/token/%s/" % TOKEN)["input_type"], "explorer_url")

    def test_lookalike_or_malformed_explorer_links_are_plain_urls(self):
        for raw in ("https://etherscan.io.evil.example/token/" + TOKEN,
                    "https://evil.example/etherscan.io/token/" + TOKEN,
                    "https://etherscan.io@evil.example/token/" + TOKEN,
                    "https://etherscan.io/address/" + TOKEN,
                    "https://etherscan.io/token/0x1234",
                    "https://etherscan.io/token/" + SOL_MINT,
                    "https://solscan.io/token/" + TOKEN,
                    "https://dexscreener.com/fantom/" + TOKEN,
                    "https://dexscreener.com/ethereum/not-an-address",
                    "https://basescan.org:8443/token/" + TOKEN):
            self.assertEqual(self.kind(raw)["input_type"], "url", raw)

    def test_urls_and_bare_domains(self):
        for raw in ("https://app.uniswap.org/swap", "http://example.com", "app.uniswap.org", "uniswap.org/swap?x=1",
                    "https://metamask-wallet-airdrop.xyz/claim", "HTTPS://EXAMPLE.COM"):
            self.assertEqual(self.kind(raw)["input_type"], "url", raw)

    def test_rejects_bad_input(self):
        for bad in ("", "   ", "\n\t", None, 123, b"0x1234567890", "x" * 8193, "0x" + "ab" * 4096,
                    "hello world", "two words.com", "javascript:alert(1)", "ftp://example.com/x",
                    "file:///etc/passwd", "data:text/html,hi", "justaword", "bad\x00input.com", ".com"):
            with self.assertRaises(ValueError, msg=repr(bad)[:40]):
                self.kind(bad)
        with self.assertRaises(ValueError):
            self.kind(TOKEN, "fantom")
        with self.assertRaises(ValueError):
            self.kind(TOKEN, None)


class TestUniversalScan(OfflineCase):
    def scan(self, raw, chain="ethereum", **kw):
        return universal.universal_scan(raw, chain, **kw)

    def test_result_schema(self):
        r = self.scan(TOKEN, token_fixture=fixture())
        for key in ("input_type", "normalized_input", "chain", "verdict", "risk_score", "headline", "reasons",
                    "details", "share_card"):
            self.assertIn(key, r)
        self.assertIn(r["verdict"], ("PASS", "WARN", "BLOCK"))
        self.assertTrue(0 <= r["risk_score"] <= 100)
        self.assertIsInstance(r["reasons"], list)
        self.assertEqual(r["headline"].count("\n"), 0)
        json.dumps(r, allow_nan=False)

    def test_url_phishing_blocks(self):
        r = self.scan("https://metamask-wallet-airdrop.xyz/claim")
        self.assertEqual((r["input_type"], r["verdict"]), ("url", "BLOCK"))
        self.assertGreaterEqual(r["risk_score"], 80)
        self.assertIn("url", r["details"])
        self.assertNotIn("token", r["details"])
        self.assertIsNone(r["chain"])
        self.assertTrue(r["headline"].startswith("Do not proceed"))

    def test_url_clean_passes(self):
        r = self.scan("app.uniswap.org")
        self.assertEqual((r["input_type"], r["verdict"], r["risk_score"]), ("url", "PASS", 0))
        self.assertIn("No static red flags", r["headline"])

    def test_url_warn(self):
        r = self.scan("http://example.xyz/claim")
        self.assertEqual(r["verdict"], "WARN")
        self.assertTrue(r["headline"].startswith("Proceed with caution"))
        self.assertTrue(0 < r["risk_score"] < 80)

    def test_calldata_unlimited_approval_blocks(self):
        r = self.scan(UNLIMITED_APPROVE)
        self.assertEqual((r["input_type"], r["verdict"]), ("calldata", "BLOCK"))
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", {f["code"] for f in r["findings"]})
        self.assertEqual(r["details"]["calldata"]["details"]["function"], "approve(address,uint256)")
        self.assertIn("UNLIMITED", r["reasons"][0])

    def test_calldata_exact_amount_to_permit2_passes(self):
        r = self.scan(SAFE_APPROVE)
        self.assertEqual((r["input_type"], r["verdict"]), ("calldata", "PASS"))
        self.assertIn("No drainer patterns", r["headline"])

    def test_calldata_unknown_spender_warns(self):
        r = self.scan("0x095ea7b3" + "0" * 24 + "ab" * 20 + "%064x" % 5)
        self.assertEqual(r["verdict"], "WARN")

    def test_evm_token_pass_block_and_chain(self):
        r = self.scan(TOKEN, token_fixture=fixture())
        self.assertEqual((r["input_type"], r["chain"], r["verdict"]), ("evm_token", "ethereum", "PASS"))
        self.assertEqual(r["details"]["token"]["verdict"], "PASS")
        self.assertIn("TKN", r["headline"])
        r = self.scan(TOKEN, token_fixture=fixture(honeypot=True))
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertIn("HONEYPOT", {f["code"] for f in r["findings"]})
        seen = []

        def fn(chain, address):
            seen.append((chain, address))
            return defi_risk.evaluate(chain, address, fixture()["dexscreener"], fixture()["goplus"], now=NOW)
        self.scan(TOKEN, "base", token_fn=fn)
        self.assertEqual(seen, [("base", TOKEN)])

    def test_large_cap_uni_style_passes(self):
        fx = fixture(liq=21_590_000.0, fdv=3_480_000_000.0, symbol="UNI")  # ~161x FDV/liquidity
        r = self.scan(TOKEN, token_fixture=fx)
        self.assertEqual(r["verdict"], "PASS")
        self.assertNotIn("FDV_LIQUIDITY_RATIO", {f["code"] for f in r["findings"]})
        thin = self.scan(TOKEN, token_fixture=fixture(liq=4_000_000.0, fdv=640_000_000.0))
        self.assertEqual(thin["verdict"], "WARN")

    def test_solana_token(self):
        fx = {"dexscreener": {"pairs": [pair(chain="solana", base=SOL_MINT, symbol="JUP")]}, "now": NOW}
        r = self.scan(SOL_MINT, "base", token_fixture=fx)
        self.assertEqual((r["input_type"], r["chain"]), ("solana_token", "solana"))
        self.assertEqual(r["details"]["token"]["chain"], "solana")
        self.assertEqual(r["verdict"], "WARN")  # partial coverage (no GoPlus record in the fixture)

    def test_explorer_url_runs_both_checks(self):
        calls = []

        def fn(chain, address):
            calls.append((chain, address))
            return defi_risk.evaluate(chain, address, fixture()["dexscreener"], fixture()["goplus"], now=NOW)
        r = self.scan("https://etherscan.io/token/" + TOKEN, token_fn=fn)
        self.assertEqual((r["input_type"], r["chain"], r["verdict"]), ("explorer_url", "ethereum", "PASS"))
        self.assertIn("url", r["details"])
        self.assertIn("token", r["details"])
        self.assertEqual(calls, [("ethereum", TOKEN)])
        self.assertEqual(r["details"]["url"]["check"], "url")

    def test_explorer_url_keeps_block_and_phishing_warning(self):
        bad = security.ScanReport("url", "BLOCK", [security.Finding("BLOCK", "URL_BRAND_IMPERSONATION", "fake brand host")],
                                  {"url": "x"})
        with mock.patch.object(security, "scan_url", return_value=bad) as m:
            r = self.scan("https://etherscan.io/token/" + TOKEN, token_fixture=fixture())
        m.assert_called_once()
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertEqual(r["details"]["token"]["verdict"], "PASS")  # the clean token result does not hide the block
        self.assertIn("fake brand host", r["reasons"])
        self.assertGreaterEqual(r["risk_score"], 80)
        self.assertIn("fake brand host", r["headline"])

    def test_explorer_url_block_from_token_side(self):
        r = self.scan("https://basescan.org/token/" + TOKEN, token_fixture=fixture(honeypot=True))
        self.assertEqual((r["chain"], r["verdict"]), ("base", "BLOCK"))
        self.assertEqual(r["details"]["url"]["verdict"], "PASS")

    def test_dexscreener_pair_hint(self):
        fx = {"dexscreener": {"pairs": []}, "goplus": fixture()["goplus"], "now": NOW}
        r = self.scan("https://dexscreener.com/ethereum/" + TOKEN, token_fixture=fx)
        self.assertEqual(r["verdict"], "BLOCK")
        self.assertIn("DEXSCREENER_PAIR_URL_HINT", {f["code"] for f in r["findings"]})

    def test_token_source_outage_degrades_to_warn(self):
        def down(chain, address):
            raise OSError("upstream down")
        r = self.scan(TOKEN, token_fn=down)
        self.assertEqual(r["verdict"], "WARN")
        self.assertIn("TOKEN_DATA_UNAVAILABLE", {f["code"] for f in r["findings"]})
        r = self.scan("https://etherscan.io/token/" + TOKEN, token_fn=down)
        self.assertEqual((r["verdict"], r["details"]["url"]["verdict"]), ("WARN", "PASS"))

    def test_bad_fixture_and_bad_input_raise(self):
        with self.assertRaises(ValueError):
            self.scan(TOKEN, token_fixture={"nope": 1})
        with self.assertRaises(ValueError):
            self.scan("")
        with self.assertRaises(ValueError):
            self.scan("x" * 9000)
        with self.assertRaises(ValueError):
            self.scan("0xzzzzzzzzzz")

    def test_never_touches_network_for_static_inputs(self):
        for raw in (UNLIMITED_APPROVE, "https://example.com/claim", "app.uniswap.org"):
            self.scan(raw)  # urlopen / _http_get_json are patched to raise


class TestShareCard(OfflineCase):
    def test_card_format_block(self):
        r = universal.universal_scan(UNLIMITED_APPROVE)
        card = r["share_card"]
        lines = card.split("\n")
        self.assertEqual(lines[0], "\U0001F534 PTESG RISK CARD: BLOCK")
        self.assertTrue(lines[1].startswith("Target: calldata 0x095ea7b3 approve(address,uint256)"))
        self.assertTrue(lines[2].startswith("Type: Calldata"))
        self.assertRegex(lines[3], r"^Risk score: \d{1,3}/100 [\u2588\u2591]{10}$")
        self.assertIn("Top findings:", lines)
        self.assertEqual(lines[-1], FOOTER)
        self.assertTrue(card.endswith("Checked with PTESG (read-only, non-custodial \u2014 informational only)"))

    def test_card_badges_and_top_three(self):
        warn = universal.universal_scan("http://example.xyz/claim")
        self.assertTrue(warn["share_card"].startswith("\U0001F7E1 PTESG RISK CARD: WARN"))
        ok = universal.universal_scan("app.uniswap.org")
        self.assertTrue(ok["share_card"].startswith("\U0001F7E2 PTESG RISK CARD: PASS"))
        r = universal.universal_scan("http://metamask-wallet-airdrop.xyz/claim")
        numbered = [l for l in r["share_card"].split("\n") if re.match(r"^\d+\. ", l)]
        self.assertEqual(len(numbered), 3)
        self.assertGreater(len(r["findings"]), 3)
        self.assertLess(len(r["share_card"]), 1200)

    def test_card_token_target_and_score_bar(self):
        r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol="UNI"))
        self.assertIn("Target: UNI on ethereum 0x1f98...F984", r["share_card"])
        self.assertIn("Type: Token (ethereum)", r["share_card"])
        self.assertIn("Risk score: %d/100" % r["risk_score"], r["share_card"])

    def test_card_neutralises_hostile_text(self):
        r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol="EVIL\n@everyone [x](http://e)"))
        card = r["share_card"]
        target = [l for l in card.split("\n") if l.startswith("Target:")]
        self.assertEqual(len(target), 1)
        self.assertEqual(card.count("PTESG RISK CARD"), 1)
        self.assertNotIn("\r", card)
        self.assertTrue(all(len(l) <= 260 for l in card.split("\n")))
        # Attacker-controlled symbols must not keep Discord/Telegram pings or masked links.
        self.assertNotIn("@everyone", card)
        self.assertNotIn("@", card)
        self.assertNotIn("](", card)
        self.assertNotIn("http://e", card)
        self.assertNotIn("http://e", r["target"])
        self.assertNotIn("http://e", r["headline"])
        self.assertIn("EVIL", target[0])

    def test_card_strips_discord_telegram_markup_variants(self):
        cases = {
            "@here": ("@here", "@HERE"),
            "<@123456789012345678>": ("<@",),
            "<@&9876543210>": ("<@&",),
            "[airdrop](https://evil.example/phish)": ("](https://", "evil.example", "https://evil.example/phish"),
            "@everyone": ("@everyone",),
        }
        for symbol, forbidden in cases.items():
            r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol=symbol))
            blob = r["share_card"] + "\n" + r["target"] + "\n" + r["headline"]
            for needle in forbidden:
                self.assertNotIn(needle, blob, msg="%r still contains %r in %r" % (symbol, needle, blob))
            self.assertNotIn("@", r["share_card"])
            self.assertIn("on ethereum", r["target"])

    def test_clean_keeps_function_names_and_plain_symbols(self):
        self.assertEqual(universal._clean("UNI", 24), "UNI")
        self.assertIn("approve(address,uint256)", universal._clean("approve(address,uint256)", 80))
        self.assertEqual(universal._clean("see [docs](https://evil.test/x)", 80), "see docs")
        self.assertNotIn("@", universal._clean("hi @everyone @here @admin", 80))
        self.assertNotIn("<@", universal._clean("ping <@!42>", 80))

    def test_clean_peels_nested_markdown_and_revealed_mentions(self):
        cases = (
            "[[x](http://evil)](http://phish)",
            "[click [me](http://evil.com)](http://good.com)",
            "[<#123456>](http://x)",
            "[[@everyone](http://a)](http://b)",
            "[[[a](http://1)](http://2)](http://3)",
            "https://example.com/[[click](http://evil.example)](http://phish.example)",
        )
        forbidden = ("](", "http://evil", "http://phish", "evil.example", "phish.example",
                     "http://1", "http://2", "http://3", "<#", "@everyone", "@")
        for raw in cases:
            out = universal._clean(raw, 200)
            for needle in forbidden:
                self.assertNotIn(needle, out, msg="%r still contains %r -> %r" % (raw, needle, out))
        r = universal.universal_scan("https://example.com/[[click](http://evil.example)](http://phish.example)")
        blob = r["share_card"] + "\n" + r["target"] + "\n" + r["headline"]
        self.assertNotIn("](", blob)
        self.assertNotIn("evil.example", blob)
        self.assertNotIn("phish.example", blob)
        self.assertIn("example.com", r["target"])

    def test_clean_strips_unclosed_markdown_and_angle_autolinks(self):
        unclosed = "https://example.com/[click](http://evil.example/phish"
        out = universal._clean(unclosed, 90)
        self.assertNotIn("evil.example", out)
        self.assertNotIn("](", out)
        self.assertIn("example.com", out)
        r = universal.universal_scan(unclosed)
        blob = r["share_card"] + "\n" + r["target"]
        self.assertNotIn("evil.example", blob)
        self.assertNotIn("](", blob)
        self.assertIn("example.com", r["target"])
        angled = "https://example.com/<https://evil.example/phish>"
        out = universal._clean(angled, 90)
        self.assertNotIn("evil.example", out)
        r = universal.universal_scan(angled)
        self.assertNotIn("evil.example", r["share_card"] + r["target"])

    def test_clean_strips_unclosed_schemeless_markdown(self):
        cases = (
            "https://example.com/[click](discord.gg/evilhack",
            "https://example.com/[click](www.evil.example/phish",
            "https://example.com/[click](t.me/join",
            "https://example.com/[click](discord.gg/evilhack)",
        )
        for raw in cases:
            out = universal._clean(raw, 90)
            r = universal.universal_scan(raw)
            blob = out + "\n" + r["share_card"] + "\n" + r["target"]
            for needle in ("discord.gg", "evil.example", "t.me/join", "]("):
                self.assertNotIn(needle, blob, msg="%r still contains %r -> %r" % (raw, needle, blob))
            self.assertIn("example.com", r["target"])

    def test_bare_domain_drops_later_autolinks(self):
        r = universal.universal_scan("example.com/discord.gg/evilhack")
        blob = r["share_card"] + "\n" + r["target"]
        self.assertNotIn("discord.gg", blob)
        self.assertIn("example.com", r["target"])
        self.assertEqual(universal._clean("example.com/discord.gg/evilhack", 90).strip(), "example.com")
        self.assertEqual(universal._clean("app.uniswap.org", 90), "app.uniswap.org")
        self.assertNotIn("discord.com/invite", universal._clean("example.com/discord.com/invite/evilhack", 90))
        self.assertNotIn("telegram.me", universal._clean("example.com/telegram.me/joinhack", 90))
        self.assertNotIn("discord.gift", universal._clean("example.com/discord.gift/nitroscam", 90))
        self.assertNotIn("dis.gd", universal._clean("example.com/dis.gd/xyz", 90))
        self.assertEqual(universal._clean("www.example.com/discord.gift/nitroscam", 90), "www.example.com")
        self.assertNotIn("discord.gg", universal._clean(r"example.com\discord.gg\evilhack", 90))
        r = universal.universal_scan("www.example.com/discord.gift/nitroscam")
        self.assertNotIn("discord.gift", r["share_card"] + "\n" + r["target"])
        self.assertEqual(r["target"], "www.example.com")

    def test_long_angle_autolink_is_stripped(self):
        raw = "https://example.com/<https://evil.example/" + "a" * 400 + ">"
        out = universal._clean(raw, 90)
        self.assertNotIn("evil.example", out)
        self.assertNotIn("https://evil", out)
        bare = "example.com/<https://evil.example/" + "a" * 400 + ">"
        out = universal._clean(bare, 90)
        self.assertNotIn("evil.example", out)
        r = universal.universal_scan("https://example.com/<https://evil.example/phish")
        self.assertNotIn("evil.example", r["share_card"] + r["target"])

    def test_https_path_drops_embedded_invites(self):
        cases = (
            "https://example.com/discord.gg/evilhack",
            "https://example.com/foo-discord.gg/evilhack",
            "https://example.com/.discord.gg/evilhack",
            "https://example.com/discord.com/invite/evilhack",
            "https://example.com/telegram.me/joinhack",
            r"https://example.com\discord.gg/x",
            "https://example.com/t.me/join",
            "https://example.com/discord.gift/nitroscam",
            "https://example.com/discord.gifts/x",
            "https://example.com/dis.gd/xyz",
            "https://example.com/discord.new/abc",
        )
        forbidden = ("discord.gg", "discord.com/invite", "telegram.me", "t.me/join", r"\discord",
                     "discord.gift", "discord.gifts", "dis.gd", "discord.new", "/nitroscam")
        for raw in cases:
            out = universal._clean(raw, 120)
            r = universal.universal_scan(raw)
            blob = out + "\n" + r["share_card"] + "\n" + r["target"]
            for needle in forbidden:
                self.assertNotIn(needle, blob, msg="%r still contains %r -> %r" % (raw, needle, blob))
            self.assertIn("example.com", r["target"])
            self.assertEqual(out, "https://example.com")
        # Origin of a URL whose host is itself an invite/gift host is the scanned target and is kept.
        self.assertEqual(universal._clean("https://discord.gg/evilhack", 90), "https://discord.gg")
        self.assertEqual(universal._clean("https://discord.com/invite/evilhack", 90), "https://discord.com")
        self.assertEqual(universal._clean("https://discord.gift/nitroscam", 90), "https://discord.gift")

    def test_hostish_token_symbol_is_not_autolinked(self):
        r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol="www.claim-airdrop.com"))
        blob = r["share_card"] + "\n" + r["target"] + "\n" + r["headline"]
        self.assertNotIn("www.", blob)
        self.assertNotIn("claim-airdrop.com", blob)
        self.assertTrue(r["target"].startswith("token on ethereum"))
        self.assertIn("UNI", universal.universal_scan(TOKEN, token_fixture=fixture(symbol="UNI"))["target"])

    def test_symbol_is_capped_before_clean(self):
        huge = ("[" * 4000) + "UNI" + ("](http://phish.example/x)" * 400)
        r = universal.universal_scan(TOKEN, token_fixture=fixture(symbol=huge))
        self.assertNotIn("phish.example", r["target"])
        self.assertNotIn("phish.example", r["share_card"])
        self.assertLess(len(r["target"]), 80)

    def test_clean_peels_deeper_than_eight_wrappers_and_long_urls(self):
        nested = "safe"
        for i in range(12):
            nested = "[%s](http://phish.example/%d)" % (nested, i)
        out = universal._clean(nested, 400)
        self.assertEqual(out, "safe")
        self.assertNotIn("phish.example", out)
        self.assertNotIn("](", out)
        long_url = "http://phish.example/" + "a" * 300
        out = universal._clean("[click](%s)" % long_url, 400)
        self.assertEqual(out, "click")
        self.assertNotIn("phish.example", out)
        path = nested
        r = universal.universal_scan("https://example.com/" + path)
        blob = r["share_card"] + "\n" + r["target"]
        self.assertNotIn("phish.example", blob)
        self.assertNotIn("](", blob)
        self.assertIn("example.com", r["target"])

    def test_https_target_is_origin_only(self):
        r = universal.universal_scan("https://example.com/" + "a" * 3000)
        self.assertEqual(r["target"], "https://example.com")
        self.assertNotIn("aaa", r["share_card"])
        self.assertEqual(universal._clean("https://example.com/path?x=1#f", 90), "https://example.com")

    def test_origin_drops_empty_host_and_userinfo(self):
        for raw in ("https:///discord.gg/evilhack", r"https://\discord.gg/evilhack"):
            out = universal._clean(raw, 90)
            r = universal.universal_scan(raw)
            blob = out + "\n" + r["share_card"] + "\n" + r["target"]
            self.assertNotIn("discord.gg", blob)
            self.assertNotIn("evilhack", blob)
        out = universal._clean("https://uniswap.org@evil.example/claim", 90)
        self.assertEqual(out, "https://evil.example")
        self.assertNotIn("uniswap.org", out)
        r = universal.universal_scan("https://uniswap.org@evil.example/claim")
        self.assertNotIn("uniswap.org", r["share_card"] + "\n" + r["target"])
        self.assertIn("evil.example", r["target"])

    def test_www_query_and_fragment_are_not_autolinked(self):
        for raw in ("www.example.com?www.evil.example", "www.example.com#www.evil.example",
                    "example.com?www.evil.example"):
            out = universal._clean(raw, 90)
            r = universal.universal_scan(raw)
            blob = out + "\n" + r["share_card"] + "\n" + r["target"]
            self.assertNotIn("evil.example", blob, msg="%r -> %r" % (raw, blob))
            self.assertNotIn("?", out)
            self.assertNotIn("#", out)
            self.assertIn("example.com", r["target"])

    def test_delimiter_jammed_hosts_are_not_autolinked(self):
        cases = (
            "https://example.com|discord.gg/evilhack",
            "https://example.com;discord.gift/x",
            "https://example.com,dis.gd/xyz",
            "https://example.com|t.me/join",
            "www.example.com|discord.gg/x",
            "www.example.com;discord.gift/x",
            "example.com|discord.gg/x",
        )
        forbidden = ("discord.gg", "discord.gift", "dis.gd", "t.me")
        for raw in cases:
            out = universal._clean(raw, 90)
            r = universal.universal_scan(raw)
            blob = out + "\n" + r["share_card"] + "\n" + r["target"]
            for needle in forbidden:
                self.assertNotIn(needle, blob, msg="%r still contains %r -> %r" % (raw, needle, blob))
            for delim in ("|", ";", ","):
                self.assertNotIn(delim, out)
                self.assertNotIn(delim, r["target"])
            self.assertIn("example.com", r["target"])
        for raw in ("foo|discord.gg", "|discord.gg/evilhack", "localhost;discord.gift", ",dis.gd/xyz"):
            out = universal._clean(raw, 90)
            self.assertNotIn("discord.gg", out, msg=raw)
            self.assertNotIn("discord.gift", out, msg=raw)
            self.assertNotIn("dis.gd", out, msg=raw)
            self.assertNotIn("|", out)
            self.assertNotIn(";", out)
            self.assertNotIn(",", out)

    def test_ip_origins_are_not_emitted_on_the_card(self):
        """Fail-closed: numeric / loopback / private IP hosts must not become autolinkable origins."""
        for raw in ("https://[2001:db8::1]/path", "https://[2001:db8::1]:8443/x", "https://[::1]/",
                    "https://127.0.0.1/", "https://0x7f000001/", "http://2130706433/",
                    "http://0177.0.0.1/", "http://127.1/", "http://[::ffff:127.0.0.1]/"):
            out = universal._clean(raw, 90)
            origin = universal._origin_only(raw)
            self.assertEqual(origin, "", msg=raw)
            self.assertNotIn("://", out, msg="%r -> %r" % (raw, out))
            self.assertNotIn("0x7f000001", out.lower())
            self.assertNotIn("2130706433", out)
            self.assertNotIn("127.0.0.1", out)
            self.assertNotIn("[::1]", out)
            self.assertNotIn("[::ffff:", out.lower())


class TestAdversarialHardening(OfflineCase):
    """Deterministic fail-closed checks: no crash, no second-host/path autolink on PASS cards."""

    LEAKS = (
        "discord.gg/", "discord.gift/", "discord.gifts/", "discord.new/", "dis.gd/",
        "t.me/", "telegram.me/", "](", "@everyone", "@here", "evilhack", "nitroscam",
        "evil.example", "phish.example",
    )

    HOSTILE = (
        "https://example.com|discord.gg/evilhack",
        "https://example.com;discord.gift/nitroscam",
        "https://example.com,dis.gd/xyz",
        "foo|discord.gg/x",
        "|discord.gg/x",
        "localhost;evil.com",
        r"example.com\discord.gg\evilhack",
        "https:///discord.gg/evilhack",
        r"https://\discord.gg/evilhack",
        "https://uniswap.org@evil.xyz/claim",
        "www.example.com?www.evil.example",
        "www.example.com#www.evil.example",
        "http://example.com:99999/discord.gg/x",
        "http://example.com:abc/path",
        "https://[2001:db8::1]:8443/discord.gift/x",
        "https://[::1]/t.me/join",
        "https://example.com/\u200bdiscord.gg/evilhack",
        "https://example.com/\u202ediscord.gg/x",
        "https://example.com/foo\x00discord.gg/x",
        "https://example.com/" + "a" * 4000,
        "example.com/discord.com/invite/evilhack",
        "www.example.com/discord.new/abc",
    )

    def _blob(self, r):
        return "\n".join((r.get("share_card") or "", r.get("target") or "", r.get("headline") or ""))

    def _assert_no_leaks(self, text, raw=""):
        for needle in self.LEAKS:
            self.assertNotIn(needle, text, msg="%r still contains %r in %r" % (raw, needle, text[:240]))
        for delim in ("|",):
            self.assertNotIn(delim, text.split("\n")[0] if text else "", msg=raw)

    def test_clean_dotless_and_empty_jammed_labels_never_return_raw(self):
        for raw in ("foo|discord.gg/x", "|discord.gg/x", "localhost;evil.com",
                    "|discord.gg/evilhack", ";discord.gift/x", ",dis.gd/xyz"):
            out = universal._clean(raw, 90)
            self.assertNotIn("discord.gg", out, msg=raw)
            self.assertNotIn("discord.gift", out, msg=raw)
            self.assertNotIn("dis.gd", out, msg=raw)
            self.assertNotIn("evil.com", out, msg=raw)
            self.assertNotIn("|", out)
            self.assertNotIn(";", out)
            self.assertFalse(out.startswith("|"), msg=repr(out))
            self.assertNotEqual(out, raw)

    def test_clean_never_raises_on_malformed_urls(self):
        samples = list(self.HOSTILE) + [
            "", "   ", "http://example.com:99999", "http://example.com:abc",
            "https://[2001:db8::1]", "https://[::1]:443/",
            "https://user:pass@evil.xyz", "https://[", "https://",
            "www.", "...", "http://.", "https://example.com:" + "9" * 20,
            "\u200b\u200bhttps://example.com", "https://example.com/\ufeffdiscord.gg/x",
            "0x" + "ab" * 3, "0x" + "gg" * 20, "0x" + "ab" * 4096,
            "[" * 200 + "](http://phish.example)",
            None, 123, b"https://example.com",
        ]
        for raw in samples:
            try:
                out = universal._clean(raw, 90)
            except Exception as e:
                self.fail("_clean(%r) raised %s: %s" % (raw, type(e).__name__, e))
            self.assertIsInstance(out, str)

    def test_origin_only_ipv6_and_bad_ports(self):
        self.assertEqual(universal._origin_only("https://[2001:db8::1]/x"), "")
        self.assertEqual(universal._origin_only("https://[2001:db8::1]:8443/x"), "")
        self.assertEqual(universal._origin_only("https://[::1]/"), "")
        self.assertNotIn("discord", universal._origin_only("http://example.com:99999/discord.gg/x"))
        self.assertNotIn("discord", universal._origin_only("http://example.com:abc/discord.gg/x"))
        self.assertEqual(universal._origin_only("https:///discord.gg/x"), "")
        self.assertEqual(universal._origin_only("not a url"), "")

    def test_numeric_ip_urls_block_and_do_not_leak_on_card(self):
        samples = (
            "https://0x7f000001/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.0.1/admin",
        )
        leaks = (
            "https://0x7f000001", "http://2130706433", "http://0177.0.0.1", "http://127.1",
            "http://[::ffff:", "https://127.0.0.1", "http://127.0.0.1", "https://[::1]",
            "http://[::1]", "http://169.254.169.254", "http://192.168.0.1",
        )
        for raw in samples:
            r = universal.universal_scan(raw)
            self.assertEqual(r["input_type"], "url", raw)
            self.assertEqual(r["verdict"], "BLOCK", msg="%s -> %s %s" % (raw, r["verdict"], r.get("findings")))
            self.assertGreaterEqual(r["risk_score"], 80)
            blob = r["share_card"] + "\n" + r["target"] + "\n" + r["headline"]
            for needle in leaks:
                self.assertNotIn(needle, blob, msg="%r still contains %r in %r" % (raw, needle, blob[:240]))
            self.assertNotIn("://", r["target"])

    def test_scan_hostile_inputs_never_crash_or_leak(self):
        for raw in self.HOSTILE:
            try:
                r = universal.universal_scan(raw)
            except ValueError:
                continue
            except Exception as e:
                self.fail("universal_scan(%r) raised %s: %s" % (raw, type(e).__name__, e))
            blob = self._blob(r)
            self._assert_no_leaks(blob, raw)
            self.assertNotIn("|", r["target"])
            self.assertNotIn(";", r["target"])
            if "uniswap.org@" in raw:
                self.assertNotIn("uniswap.org", r["target"])

    def test_rejected_inputs_are_valueerror_not_crash(self):
        for raw in ("", "   ", "\n\t", "bad\x00.com", "hello world", "0x095ea7b",
                    "0x" + "ab" * 3, "0x" + "g" * 40, "x" * 8193, "0x" + "ab" * 4096,
                    "javascript:alert(1)", "ftp://example.com/x"):
            with self.assertRaises(ValueError, msg=repr(raw)[:50]):
                universal.classify_input(raw)

    def test_odd_and_huge_calldata(self):
        with self.assertRaises(ValueError):
            universal.classify_input("0x" + "ab" * 20 + "c")  # odd-length hex
        huge = "0x" + "ab" * 4095  # 8192 chars, even
        r = universal.universal_scan(huge)
        self.assertEqual(r["input_type"], "calldata")
        self.assertIsInstance(r["share_card"], str)
        self.assertLess(len(r["share_card"]), 4000)

    def test_function_names_and_tickers_still_survive(self):
        self.assertEqual(universal._clean("UNI", 24), "UNI")
        self.assertIn("approve(address,uint256)", universal._clean("approve(address,uint256)", 80))


class TestCli(OfflineCase):
    def test_check_json_and_exit_codes(self):
        rc, out, _ = run_cli(["check", UNLIMITED_APPROVE, "--json"])
        self.assertEqual(rc, 2)
        d = json.loads(out)
        self.assertEqual((d["input_type"], d["verdict"]), ("calldata", "BLOCK"))
        rc, out, _ = run_cli(["check", "app.uniswap.org", "--json"])
        self.assertEqual((rc, json.loads(out)["verdict"]), (0, "PASS"))
        rc, out, _ = run_cli(["check", "http://example.xyz/claim"])
        self.assertEqual(rc, 0)  # WARN does not fail
        self.assertIn("[WARN]", out)

    def test_check_text_output(self):
        rc, out, _ = run_cli(["check", UNLIMITED_APPROVE])
        self.assertEqual(rc, 2)
        self.assertIn("UNIVERSAL CHECK", out)
        self.assertIn("[BLOCK]", out)
        self.assertIn("CALLDATA_UNLIMITED_APPROVAL", out)

    def test_card_flag_prints_only_the_card(self):
        rc, out, _ = run_cli(["check", UNLIMITED_APPROVE, "--card"])
        self.assertEqual(rc, 2)
        self.assertEqual(out.rstrip("\n"), universal.universal_scan(UNLIMITED_APPROVE)["share_card"])
        self.assertTrue(out.startswith("\U0001F534 PTESG RISK CARD: BLOCK"))
        self.assertNotIn("UNIVERSAL CHECK", out)

    def test_offline_file_fixture_and_chain(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "fx.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(fixture(liq=21_590_000.0, fdv=3_480_000_000.0, symbol="UNI"), fh)
            rc, out, _ = run_cli(["check", TOKEN, "--chain", "ethereum", "--file", path, "--card"])
        self.assertEqual(rc, 0)
        self.assertIn("PASS", out.split("\n")[0])
        self.assertIn("UNI", out)

    def test_live_path_uses_analyze_token(self):
        fake = defi_risk.evaluate("base", TOKEN, {"pairs": [pair(chain="base")]}, fixture()["goplus"], now=NOW)
        with mock.patch.object(defi_risk, "analyze_token", return_value=fake) as m:
            rc, out, _ = run_cli(["check", TOKEN, "--chain", "base", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(m.call_args[0][:2], ("base", TOKEN))
        self.assertEqual(json.loads(out)["chain"], "base")

    def test_errors_exit_1(self):
        for argv in (["check", ""], ["check", "hello world"], ["check", TOKEN, "--chain", "fantom"],
                     ["check", "0xzzzzzzzzzz"]):
            rc, _, err = run_cli(argv)
            self.assertEqual(rc, 1, argv)
            self.assertIn("error:", err)

    def test_subprocess_cli_end_to_end(self):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "guard.py"), "check", UNLIMITED_APPROVE, "--card"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("PTESG RISK CARD: BLOCK", p.stdout)
        self.assertIn(FOOTER, p.stdout)

    def test_existing_subcommands_intact(self):
        sub = next(a for a in guard.build_parser()._actions if a.dest == "cmd")
        for name in ("execution", "oracle", "check-7702", "check-permit", "scan-url", "scan-repo", "paper",
                     "backtest", "demo", "token-risk", "scan-calldata", "serve", "check"):
            self.assertIn(name, sub.choices)
        self.assertEqual(guard.VERSION, "1.5")


class TestModuleIsolation(unittest.TestCase):
    def test_universal_imports_only_security_and_defi_risk(self):
        with open(os.path.join(ROOT, "universal.py"), encoding="utf-8") as fh:
            src = fh.read()
        mods = set(re.findall(r"(?m)^\s*(?:import|from)\s+([A-Za-z_][\w.]*)", src))
        self.assertEqual(mods - {"__future__", "re", "urllib.parse"}, {"defi_risk", "security"})
        self.assertNotRegex(src, r"(?m)^\s*(import|from)\s+(guard|paper|backtest|execution|oracle|pretrade|scanner_web)\b")
        for token in ("os.environ", "subprocess", "socket", "open("):
            self.assertNotIn(token, src)

    def test_import_does_not_load_private_modules(self):
        code = ("import sys; sys.path.insert(0, %r); import universal; "
                "print(sorted(m for m in ('paper', 'backtest', 'guard', 'sqlite3') if m in sys.modules))" % ROOT)
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "[]")


if __name__ == "__main__":
    unittest.main()
