#!/usr/bin/env python3
"""PulseChain New-Token Monitor (Check B for ZKX/FUN + watched-wallet token/contract creations).

Uses Python 3 standard library only (urllib.request) against PulseScan API v2.
Ignores mere PLS transfers/funding for alerts while silently tracking newly funded
child EOAs (up to depth 2) so any token/contract creation they perform is caught.
"""

import argparse
import collections
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

API_BASE = "https://api.scan.pulsechain.com/api/v2"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_PATH = os.environ.get("MONITOR_STATE_PATH") or os.path.join(BASE_DIR, "pulsechain_monitor_state.json")
CONFIG_PATH = os.environ.get("MONITOR_CONFIG_PATH") or os.path.join(BASE_DIR, "pulsechain_monitor_config.json")

LAUNCHPAD_FACTORY = "0x8e14d787bdbd70a681ba4caab006741c17838670"
LAUNCHPAD_METHOD = "0x209edd3b"
KNOWN_FACTORY_ADMIN_SELECTORS = {
    "0x8456cb59": "pause()",
    "0x3f4ba83a": "unpause()",
    "0xf2fde38b": "transferOwnership(address)",
    "0x715018a6": "renounceOwnership()",
}


def describe_factory_admin_method(tx, detail=None):
    """Return (method_label, selector, detail_label) for a Launchpad Factory call."""
    raw_input = ((detail or {}).get("raw_input") or (tx or {}).get("raw_input") or "").strip()
    sel = raw_input[:10].lower() if raw_input.lower().startswith("0x") and len(raw_input) >= 10 else ""
    decoded = (detail or {}).get("decoded_input") or (tx or {}).get("decoded_input") or {}
    decoded_call = (decoded.get("method_call") or "").strip()
    raw_method = ((detail or {}).get("method") or (tx or {}).get("method") or "").strip()

    if decoded_call:
        method_label = decoded_call
    elif raw_method and not raw_method.lower().startswith("0x"):
        method_label = raw_method
    elif sel in KNOWN_FACTORY_ADMIN_SELECTORS:
        method_label = KNOWN_FACTORY_ADMIN_SELECTORS[sel]
    elif raw_method:
        method_label = raw_method
    elif sel:
        method_label = sel
    else:
        method_label = "unknown"

    detail_label = (
        f"{method_label} ({sel})"
        if (sel and sel not in method_label.lower())
        else method_label
    )
    return method_label, sel, detail_label


ZKX_BASELINE_TS = "2026-12-21T09:43:00Z"
TOKEN_BASELINE_TS = ZKX_BASELINE_TS

FUN_WORD_RE = re.compile(r"(?<![a-z0-9])fun(?![a-z0-9])|libertyfun", re.I)
FUN_SYM_PREFIX_RE = re.compile(r"^[a-z]fun$", re.I)


def match_watched_tokens(name, symbol, raw_bytes=None):
    """Return sorted list of matched watched token tags (e.g. ['FUN'], ['ZKX'])."""
    n = name or ""
    s = (symbol or "").strip()
    tags = []
    if (
        "zkx" in n.lower()
        or "zkx" in s.lower()
        or (raw_bytes is not None and b"zkx" in raw_bytes.lower())
    ):
        tags.append("ZKX")
    if FUN_WORD_RE.search(n) or FUN_WORD_RE.search(s) or FUN_SYM_PREFIX_RE.match(s):
        tags.append("FUN")
    return sorted(tags)


MIXER_ADDR = "0x232d1ccf588f1afcf215826afc2e7407946b9086"
BRIDGE_ROUTER_ADDR = "0x5281a364a8ebba074712a7a86097dfbca0f2c54c"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
WPLS_TOKEN = "0xa1077a294dde1b09bb078844df40758a5d0f9a27"

PCASH_PCOCK_100K = "0x00c301bab2664e655de27f1bbc110095a0c7864c"
PCASH_CONTRACTS = {
    "0x00c301bab2664e655de27f1bbc110095a0c7864c": "PCash 100k PCOCK pool",
    "0x61f0b6df956b9411cc468595dff4c434158d974f": "PCash 10k PCOCK pool",
    "0xeeeb0af9629c2dbc756915f867148fc5497c9dac": "PCash ERC20Tornado (Nov 28)",
    "0x31fd8a14731e73b47d17b8a9b46615168494fe2f": "PCash ERC20Tornado (Nov 28)",
    "0xb18f55b8ae3bc87103a567e61b00188c7a251d9e": "PCash ERC20Tornado (Nov 28)",
    "0x232d1ccf588f1afcf215826afc2e7407946b9086": "PCash Router",
    "0x78675adde0686221a1c38b7d1206b421afacac0b": "PCash 100k USDC pool",
    "0x61f2f48f37a237385887581b4c787734da05a09a": "PCash 10k USDC pool",
    "0x0174f0744efa29bbda956df6d70ddaab7543da3d": "PCash 1k USDC pool",
    "0x9758f7c7f640241d7f25f5b7cb4853c588a03548": "PCash 100 USDC pool",
    "0xfb12106f34ad7cdc68faac5471a84864ede61728": "PCash 100M pDAI pool",
    "0x6f0d962347e6f0e219a63f4804f800e54f043c54": "PCash 10M pDAI pool",
    "0x74c0ba3d39dbf35afdc0cbc580f453fd2e5f8d48": "PCash 1M pDAI pool",
    "0x57e5e7f2b193d41721d971bb4a2d3694794b842b": "PCash 100k pDAI pool",
    "0xd23421feedcc538e8dccacfccd04c4e6727fc51d": "PCash 10M HEX pool",
    "0x43eea8603f71094bd574b803a390484d384e8ca4": "PCash 1M HEX pool",
    "0x1413d2ae4d26764800c14656fc8de2679830c676": "PCash 100k HEX pool",
    "0x8bfde560c99f212680f246476e4cf1ed632ca3ac": "PCash 10k HEX pool",
    "0xd51d6c6049394916b9f96ab5c7dfe1c7bf8b8f73": "PCash 1B PLS pool",
    "0xb23e15e4f73fb02be39fa2dda53dfbed9aa19add": "PCash 100M PLS pool",
    "0x6aafe506aba3b25f0acd936c4dd9e9184d3ebb27": "PCash 10M PLS pool",
    "0x1f84befbf777fc0e106a51f2947cf09b6834474f": "PCash 1M PLS pool",
    "0x0595ded098d087b1398eb92551b9de7c335ad132": "PCash Verifier",
    "0x8873aee4b9f87c92886a7457e8ecaaa688918e31": "PCash Contract (Nov 15)",
}

BRIDGE_ROUTERS = {
    "0x5281a364a8ebba074712a7a86097dfbca0f2c54c": "Bridge/Router 0x5281",
    "0x76360d90fe73c88eb8acc597e261b1806c277afb": "Swap/Router 0x7636",
}

LIBERTY_V3_POS_MANAGER = "0x19b1347900840e7a299f339868881750918fad91"
LP_ROUTERS = {
    "0x165c3410fc91ef562c50559f7d2289febed552d9": "PulseXRouter02 v2",
    "0x98bf93ebf5c380c0e6ae8e192a7e2ae08edacc02": "PulseXRouter02 v1",
    "0x19b1347900840e7a299f339868881750918fad91": "Liberty V3 NonfungiblePositionManager",
    "0x18f0342196c6da6c064cdf0b7f211e889071ac8a": "Liberty V2 Router",
}
LP_SELECTORS = {
    "0xf305d719",  # addLiquidityETH
    "0xe8e33700",  # addLiquidity
    "0xac9650d8",  # multicall
    "0x88316456",  # mint (NonfungiblePositionManager)
}
LP_METHOD_KEYWORDS = (
    "addliquidity",
    "multicall",
    "mint",
    "increaseliquidity",
)

PITEAS_ROUTER = "0x6bf228eb7f8ad948d37ded07e595efddfaaf88a6"
FUN_08_TOKEN = "0x0abcfba69d852fb944967fb6d54b86da9eb1e096"
SUSPECT_BE53_ADDR = "0xbe5387a643a52ef8761808460af64cc6ceefae95"
SUSPECT_C941_ADDR = "0xc941a96e0835d395b0ef19c4bc94312068f58361"
SUSPECT_C941_BASELINE_TX = "0x3087ebae1d300828095e2065114bc8ebe6d374988a9b55e0b3531a06706b074b"
SUSPECT_C941_BASELINE_TS = "2026-12-30T20:04:35Z"
LAUNCH_CONFIRM_BASELINE_TS = "2026-12-30T23:00:00Z"

MIN_LP_PLS = 1_000_000.0
MIN_SUPPLY_HANDOFF = 500_000_000.0
MIN_PCOCK_100K_WITHDRAWAL = 198_900.0  # 2 * 99,500 - 100

DEFAULT_TRACKED_PCASH_DEPLOYERS = {
    "0xbe5387a643a52ef8761808460af64cc6ceefae95": {
        "pools": ["PCash 1M PLS pool", "PCash 100k pDAI pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0xc1300fd9a897bbdf81cb32020438314c771fd6f8": {
        "pools": ["PCash 1M PLS pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0xcb2a939505ae1c1cbe5d82a43db0fd32e4dd0d0e": {
        "pools": ["PCash 1M PLS pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0xcdcc566f36459037ca4b3ea078820e75e3fadedb": {
        "pools": ["PCash 1M PLS pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0x81b7518160b4abe95dd11af0d5bf7fc95bca148b": {
        "pools": ["PCash 10M PLS pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0x804613301e66a6b536644a8e57266170a83c394e": {
        "pools": ["PCash 10M PLS pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0x595e7edaa93020232347d549e198ac03f5776fcc": {
        "pools": ["PCash 100M PLS pool"],
        "tokens": [],
        "source": "preseeded",
    },
    "0x5b71f060f77d89c06ba8c43f10d552f3c3a3e75c": {
        "pools": ["PCash 10M PLS pool (1-hop)"],
        "tokens": [],
        "source": "preseeded",
    },
}

IGNORED_BOT_WALLETS = {
    "0x49be97f0d87f45569f2049f76798711cef9c9bf9",  # 27k-tx automated executor bot
    "0xa2b9454c65885f2f568d4e6e46ed58ac74f46cdd",  # 1.9k-tx Multicall3 executor bot
    "0xd8d979ccfebe7af14e0f5f0ff9e2e2183b3bef95",  # 1.8k-tx automated executor bot
    "0x42ec2a5fc5a23553a353a4219a42dea765877160",  # 16.8k-tx cross-chain relayer
    "0x142245b3ff700f6ba3d8e90893b0ef6ef49b14b2",  # automated contract caller
}

WATCHED_WALLETS = {
    "0x775160b6462c3e2e83cfffaa75f4c701a9b9cea9": {
        "label": "Liberty DEX deployer",
        "baseline_tx": "0xa0974bca7bfe682f2d762b1892c6c442695af33bc19e41ed29deb2b44fe535de",
        "baseline_ts": "2026-12-17T02:37:05Z",
    },
    "0xd9316bf13f2d436337ee9645968b84bcde05dfa2": {
        "label": "DEX linked wallet",
        "baseline_tx": "0x44872cf7c608cdfaac5ae1280dae070127dec5056960d2efe042c12ac96088b8",
        "baseline_ts": "2026-12-16T18:12:15Z",
    },
    "0x6c569101446883787828775f13eccc86d5764396": {
        "label": "PNS deployer",
        "baseline_tx": "0xfd2ce228d6b574388e38cb9dedaedc189de353fb7356a96acc8d95c9217565cd",
        "baseline_ts": "2026-12-20T16:47:25Z",
    },
    "0x08653b9d44b1f831e3da72d26f90793b11792862": {
        "label": "Liberty Lend deployer",
        "baseline_tx": "0x9e771f32054db5124bfac1cfbdf6da8fc7bd3c5ed276d6dfdebaa1e48bd09e12",
        "baseline_ts": "2026-12-18T09:16:05Z",
    },
    "0x2e8192ce87c148b570cd8b53e7207839ad04bf63": {
        "label": "LEND-funded child 1",
        "baseline_tx": "0x9bb88d3e51077358af440826b0e25d1058b7c5db2b5fcfb77207fd6dd7439590",
        "baseline_ts": "2026-12-05T03:14:45Z",
    },
    "0x3e87184fb38724f46f4f3d6928aad5be8f3ef716": {
        "label": "LEND-funded child 2",
        "baseline_tx": "0xab8308bd12e3a5d78805597f54612b6d9548f124779583c24518f451ce95555c",
        "baseline_ts": "",
    },
    "0x2d27241351649ba6e491bb1e220c898528ba868e": {
        "label": "LibertySwap Mothership Root Funder",
        "baseline_tx": "0x39fee93826918e08b9409d84e7e544d0f6449f662fe99e4e61953e3093fd712f",
        "baseline_ts": "2026-12-24T16:12:55Z",
    },
    "0x6ca78fe46bf2a071141a015c726c1356e2877689": {
        "label": "LibertySwap Dev/Deployer Hub",
        "baseline_tx": "0x44af6e85d18901045ee77bb0804261e2904a46c6f5082e4fdada18b0fa45c1d5",
        "baseline_ts": "2026-12-24T04:51:45Z",
    },
    "0xdf4cdb4d01df387cce9682e765dca1412e1b6301": {
        "label": "Liberty Launchpad Factory Deployer",
        "baseline_tx": "0xfb5b29124256e78a69e4c475e915e3f346e7f543b006c33213aba4e220e62d8f",
        "baseline_ts": "2026-12-24T03:08:35Z",
    },
    "0x7b4425df3d81576a420ce39b6c096c6cf26ecacc": {
        "label": "Liberty Pool (V3) Deployer",
        "baseline_tx": "0xb18289df5e54ef1b171e92c929f2a1a8266da01ad9b6b15abe0a878489f3a9a9",
        "baseline_ts": "2026-06-09T00:15:05Z",
    },
    "0xdb8aa76f4b32ed107d47983261f91178feeafc0c": {
        "label": "LibertySwap 2.0 Deployer A",
        "baseline_tx": "0xa11c84235c56324d2fdeab035952f526d397383a7c7754e418af9a13b0fa0f60",
        "baseline_ts": "2026-12-24T15:39:15Z",
    },
    "0x505d6ffe02e705314d4ecfe3d06968a3efea5858": {
        "label": "LibertySwap 2.0 Deployer B",
        "baseline_tx": "0xcc4b0767261503a0756c62623883db72c88f523235812a7ccf4a69cb200da36d",
        "baseline_ts": "2025-12-28T11:11:45Z",
    },
    "0xd79ee932cae422adb5df10ac5590d8205de63395": {
        "label": "LibertySwap 2.0 Deployer B Funder",
        "baseline_tx": "0xc4f46a2d2bfe000529bf4f7b07a4137332610efac9c7229342aefd99f1fd0da9",
        "baseline_ts": "2026-12-20T07:21:35Z",
    },
    "0xc4459301147058872013f34e2ada930e7217543b": {
        "label": "Liberty Official Cold Wallet",
        "baseline_tx": "0xf8a46d9de57e3db3d632f0cf4c32c9b8161279c871f9e7a788bed138b8c0f7b2",
        "baseline_ts": "2026-12-17T09:09:25Z",
    },
    "0x4295523c4adf685eacbe1e0d43a6f6104c9e5e12": {
        "label": "Liberty Official Warm Wallet (LP/Treasury)",
        "baseline_tx": "0x641ae0bac26678563bd24a1acd66f3914990a63436716550787b162a334b1398",
        "baseline_ts": "2026-12-17T09:35:25Z",
    },
    "0x78e7715c1f29c12fbb93779d6d0790f8a46d2cdb": {
        "label": "Liberty Official Donation Wallet",
        "baseline_tx": "0x590e290641c67afd618b1ccac1f8297b05f924b96e18598f62bb7cab3bff5b20",
        "baseline_ts": "2026-12-07T03:44:25Z",
    },
    "0x054e9416290139d405a2ac2de3d122f824139e2f": {
        "label": "Liberty Lend 65% Treasury Wallet",
        "baseline_tx": "0x96631c310462d7ecd37aa39ac3c8d90b499556dae61cd5aafff6b77c0a1122db",
        "baseline_ts": "2026-12-03T12:09:15Z",
    },
    "0xb39726a78c3bc336a0607137c67ecb66496ee111": {
        "label": "Liberty DEX+LEND 40M/50M Team Wallet",
        "baseline_tx": "0x89a09b82f505a1676b443936b90ed295eb8425f0777a5ee41339e7a1e939eeeb",
        "baseline_ts": "2026-12-22T00:15:15Z",
    },
    "0xac20f636dffcc164106aca3af987c5411f374645": {
        "label": "Liberty DEX Twin Buyer",
        "baseline_tx": "0xf3abd71fbd3778211ab7b66c8952cecacefb9f57948a71ec656b77bf2a9620f1",
        "baseline_ts": "2026-12-22T22:32:05Z",
    },
    "0xd3824259aa0616f50635e84f52562836c3192611": {
        "label": "Liberty PNS Twin Buyer",
        "baseline_tx": "0x973c5ad0970b9c69df5d5355d5a21e32af7f50e8cc8f3e4f2db1b77527507970",
        "baseline_ts": "2026-12-25T06:45:55Z",
    },
}

DEFAULT_STATE = {
    "token_cache": {},
    "factory_tx_cache": {},
    "reported_tokens": {},
    "reported_wallet_creations": {},
    "reported_launch_alerts": {},
    "wallet_watermarks": {},
    "child_eoas": {},
    "known_spam_deployers": {},
    "tracked_pcash_deployers": {},
    "last_factory_tx": None,
    "last_v3_lp_tx": None,
}

MAX_TRACE_NODES = 30
MAX_TRACE_HOPS = 3


def load_json(path, default):
    if not os.path.exists(path):
        return json.loads(json.dumps(default))
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def normalize_ts(ts):
    if not ts:
        return ""
    s = str(ts).strip()
    if len(s) >= 19 and s[4] == "-" and s[7] == "-" and s[10] == "T":
        return s[:19] + "Z"
    return s


def short_addr(addr):
    if not addr:
        return "N/A"
    return f"{addr[:8]}...{addr[-4:]}" if len(addr) > 14 else addr


def format_pls(value_str):
    try:
        wei = int(value_str or "0")
    except (ValueError, TypeError):
        return "0 PLS"
    pls = wei / 10**18
    if pls >= 1000:
        return f"{pls:,.0f} PLS"
    if pls >= 1:
        return f"{pls:,.2f} PLS"
    return f"{pls:.6f} PLS"


def api_get(path, params=None, retries=3):
    url = API_BASE + path
    if params:
        encoded = {}
        for k, v in params.items():
            if v is None:
                encoded[k] = ""
            elif isinstance(v, bool):
                encoded[k] = "true" if v else "false"
            else:
                encoded[k] = str(v)
        url += "?" + urllib.parse.urlencode(encoded)

    last_err = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code == 429 or 500 <= e.code < 600:
                time.sleep(1.5 * (2**attempt))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            last_err = e
            time.sleep(1.5 * (2**attempt))
            continue
    raise last_err


def decode_abi_string(raw_bytes, byte_offset):
    if byte_offset < 0 or byte_offset + 32 > len(raw_bytes):
        return ""
    length = int.from_bytes(raw_bytes[byte_offset : byte_offset + 32], "big")
    start = byte_offset + 32
    if length < 0 or start + length > len(raw_bytes) or length > 4096:
        return ""
    return raw_bytes[start : start + length].decode("utf-8", errors="replace").strip()


def decode_factory_0x209edd3b(raw_input):
    """Decode string arg0 (name), string arg1 (symbol), and match watched token tags."""
    if not raw_input or not raw_input.lower().startswith(LAUNCHPAD_METHOD):
        return "", "", []
    hex_body = raw_input[10:]
    if len(hex_body) % 2 != 0:
        hex_body = hex_body[:-1]
    try:
        raw_bytes = bytes.fromhex(hex_body)
    except ValueError:
        return "", "", []

    name = ""
    symbol = ""
    if len(raw_bytes) >= 64:
        off0 = int.from_bytes(raw_bytes[0:32], "big")
        off1 = int.from_bytes(raw_bytes[32:64], "big")
        name = decode_abi_string(raw_bytes, off0)
        symbol = decode_abi_string(raw_bytes, off1)

    matched_tags = match_watched_tokens(name, symbol, raw_bytes)
    return name, symbol, matched_tags


def gather_token_candidates(state):
    """Query /tokens (full ERC-20 walks), /search, and launchpad factory 0x209edd3b calldata for ZKX/FUN."""
    candidates = {}
    stats = {
        "tokens_scanned": 0,
        "search_scanned": 0,
        "factory_txs_scanned": 0,
        "factory_matches": 0,
        "newest_factory_tx": None,
    }
    lock = threading.Lock()

    def add_candidate(addr, name, symbol, source, matched_tokens, pre_meta=None):
        if not addr:
            return
        low = addr.lower()
        tags = sorted(set(matched_tokens or []))
        with lock:
            existing = candidates.get(low)
            if existing:
                if source not in existing["sources"]:
                    existing["sources"].append(source)
                existing["matched_tokens"] = sorted(
                    set(existing.get("matched_tokens") or []) | set(tags)
                )
                if not existing.get("name") and name:
                    existing["name"] = name
                if not existing.get("symbol") and symbol:
                    existing["symbol"] = symbol
                if pre_meta and not existing.get("pre_meta"):
                    existing["pre_meta"] = pre_meta
            else:
                candidates[low] = {
                    "address": addr,
                    "name": name or "",
                    "symbol": symbol or "",
                    "sources": [source],
                    "matched_tokens": tags,
                    "pre_meta": pre_meta,
                }

    def walk_tokens_query(query, source_prefix, max_pages):
        base_params = {"q": query, "type": "ERC-20"}
        params = dict(base_params)
        npp = None
        for _ in range(max_pages):
            data = api_get("/tokens", params)
            items = data.get("items") or []
            with lock:
                stats["tokens_scanned"] += len(items)
            for it in items:
                name = it.get("name") or ""
                symbol = it.get("symbol") or ""
                tags = match_watched_tokens(name, symbol)
                if tags:
                    add_candidate(it.get("address"), name, symbol, source_prefix, tags)
            npp = data.get("next_page_params")
            if not npp or not items:
                break
            params = {**base_params, **npp}

        # Fallback: if desc walk did not exhaust all pages, scan asc to catch brand-new 0-holder tokens
        if npp:
            asc_base = {"q": query, "type": "ERC-20", "sort": "holder_count", "order": "asc"}
            params = dict(asc_base)
            for _ in range(4):
                data = api_get("/tokens", params)
                items = data.get("items") or []
                with lock:
                    stats["tokens_scanned"] += len(items)
                for it in items:
                    name = it.get("name") or ""
                    symbol = it.get("symbol") or ""
                    tags = match_watched_tokens(name, symbol)
                    if tags:
                        add_candidate(it.get("address"), name, symbol, f"{source_prefix}_asc", tags)
                asc_npp = data.get("next_page_params")
                if not asc_npp or not items:
                    break
                params = {**asc_base, **asc_npp}

    def walk_search_query(query, source_name, max_pages):
        params = {"q": query}
        for _ in range(max_pages):
            data = api_get("/search", params)
            items = data.get("items") or []
            with lock:
                stats["search_scanned"] += len(items)
            for it in items:
                name = it.get("name") or ""
                symbol = it.get("symbol") or ""
                addr = it.get("address") or it.get("address_hash")
                tags = match_watched_tokens(name, symbol)
                if addr and tags:
                    add_candidate(addr, name, symbol, source_name, tags)
            npp = data.get("next_page_params")
            if not npp or not items:
                break
            params = {"q": query, **npp}

    def walk_factory():
        # Launchpad factory transactions (0x8e14...8670, method 0x209edd3b)
        last_factory_tx = (state.get("last_factory_tx") or "").lower()
        params = None
        hit_stop = False
        for _ in range(15):
            data = api_get(f"/addresses/{LAUNCHPAD_FACTORY}/transactions", params)
            items = data.get("items") or []
            if not items:
                break
            for tx in items:
                tx_hash = (tx.get("hash") or "").lower()
                with lock:
                    if stats["newest_factory_tx"] is None and tx_hash:
                        stats["newest_factory_tx"] = tx_hash
                ts_norm = normalize_ts(tx.get("timestamp"))
                if last_factory_tx and tx_hash == last_factory_tx:
                    hit_stop = True
                    break
                if ts_norm and ts_norm <= TOKEN_BASELINE_TS:
                    hit_stop = True
                    break

                with lock:
                    stats["factory_txs_scanned"] += 1
                method = (tx.get("method") or "").lower()
                raw_input = tx.get("raw_input") or ""
                if method == LAUNCHPAD_METHOD or raw_input.lower().startswith(LAUNCHPAD_METHOD):
                    d_name, d_sym, matched_tags = decode_factory_0x209edd3b(raw_input)
                    if matched_tags:
                        with lock:
                            stats["factory_matches"] += 1
                            factory_tx_cache = state.setdefault("factory_tx_cache", {})
                            tx_detail = factory_tx_cache.get(tx_hash)
                        if not tx_detail:
                            raw_detail = api_get(f"/transactions/{tx_hash}")
                            tx_detail = {
                                "timestamp": raw_detail.get("timestamp"),
                                "from": {"hash": ((raw_detail.get("from") or {}).get("hash") or "")},
                                "created_contract": (
                                    {"hash": (raw_detail["created_contract"] or {}).get("hash")}
                                    if raw_detail.get("created_contract")
                                    else None
                                ),
                                "token_transfers": [
                                    {
                                        "from": {"hash": ((tt.get("from") or {}).get("hash") or "")},
                                        "type": tt.get("type"),
                                        "token": {
                                            "address": (tt.get("token") or {}).get("address"),
                                            "name": (tt.get("token") or {}).get("name"),
                                            "symbol": (tt.get("token") or {}).get("symbol"),
                                        },
                                    }
                                    for tt in (raw_detail.get("token_transfers") or [])
                                ],
                            }
                            with lock:
                                state.setdefault("factory_tx_cache", {})[tx_hash] = tx_detail
                        token_addr = None
                        t_name = d_name
                        t_sym = d_sym
                        for tt in tx_detail.get("token_transfers") or []:
                            tt_from = ((tt.get("from") or {}).get("hash") or "").lower()
                            tt_type = (tt.get("type") or "").lower()
                            tok = tt.get("token") or {}
                            if tt_from == ZERO_ADDR or tt_type == "token_minting":
                                token_addr = tok.get("address")
                                t_name = tok.get("name") or t_name
                                t_sym = tok.get("symbol") or t_sym
                                break
                        if not token_addr and tx_detail.get("created_contract"):
                            token_addr = (tx_detail["created_contract"] or {}).get("hash")

                        merged_tags = sorted(set(matched_tags) | set(match_watched_tokens(t_name, t_sym)))
                        deployer = ((tx_detail.get("from") or tx.get("from") or {}).get("hash") or "")
                        pre_meta = {
                            "address": token_addr or f"factory-tx:{tx_hash}",
                            "name": t_name,
                            "symbol": t_sym,
                            "creation_tx": tx_hash,
                            "timestamp": normalize_ts(tx_detail.get("timestamp") or tx.get("timestamp")),
                            "deployer": deployer,
                            "deployment_type": f"factory ({LAUNCHPAD_FACTORY} / {LAUNCHPAD_METHOD})",
                            "to": LAUNCHPAD_FACTORY,
                            "method": LAUNCHPAD_METHOD,
                            "source": "factory_calldata",
                        }
                        add_candidate(
                            pre_meta["address"],
                            t_name,
                            t_sym,
                            "factory_calldata",
                            merged_tags,
                            pre_meta=pre_meta,
                        )
            if hit_stop:
                break
            npp = data.get("next_page_params")
            if not npp:
                break
            params = npp

    tasks = [
        (walk_tokens_query, ("zkx", "tokens_zkx", 30)),
        (walk_tokens_query, ("fun", "tokens_fun", 80)),
        (walk_tokens_query, ("liberty fun", "tokens_libfun", 3)),
        (walk_tokens_query, ("libertyfun", "tokens_libfun", 3)),
        (walk_search_query, ("zkx", "search_zkx", 4)),
        (walk_search_query, ("fun", "search_fun", 2)),
        (walk_factory, ()),
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        futures = [ex.submit(fn, *args) for fn, args in tasks]
        for fut in futures:
            fut.result()

    return candidates, stats


def fetch_token_creation_meta(cand):
    """Resolve creation tx, timestamp, deployer, and deployment type for a token."""
    if cand.get("pre_meta"):
        return cand["pre_meta"]

    addr = cand["address"]
    try:
        addr_info = api_get(f"/addresses/{addr}")
    except Exception as e:
        return {
            "address": addr,
            "name": cand.get("name", ""),
            "symbol": cand.get("symbol", ""),
            "creation_tx": None,
            "timestamp": "",
            "deployer": "",
            "deployment_type": "unknown",
            "error": str(e),
        }

    creation_tx = addr_info.get("creation_tx_hash")
    creator = addr_info.get("creator_address_hash") or ""
    token_obj = addr_info.get("token") or {}
    name = cand.get("name") or token_obj.get("name") or addr_info.get("name") or ""
    symbol = cand.get("symbol") or token_obj.get("symbol") or ""

    if not creation_tx:
        return {
            "address": addr,
            "name": name,
            "symbol": symbol,
            "creation_tx": None,
            "timestamp": "",
            "deployer": creator,
            "deployment_type": "unknown (no creation_tx_hash)",
        }

    try:
        ctx = api_get(f"/transactions/{creation_tx}")
    except Exception as e:
        return {
            "address": addr,
            "name": name,
            "symbol": symbol,
            "creation_tx": creation_tx,
            "timestamp": "",
            "deployer": creator,
            "deployment_type": "unknown",
            "error": str(e),
        }

    deployer = ((ctx.get("from") or {}).get("hash") or creator or "")
    to_hash = ((ctx.get("to") or {}).get("hash") or "")
    method = ctx.get("method") or ""
    tx_types = ctx.get("tx_types") or []
    created_hash = ((ctx.get("created_contract") or {}).get("hash") or "")

    if (created_hash and created_hash.lower() == addr.lower()) or (
        not to_hash and "contract_creation" in tx_types
    ):
        dep_type = "direct deployment"
    elif to_hash:
        dep_type = f"factory ({to_hash}, method={method or 'N/A'})"
    else:
        dep_type = "direct deployment" if "contract_creation" in tx_types else "unknown"

    return {
        "address": addr,
        "name": name,
        "symbol": symbol,
        "creation_tx": creation_tx,
        "timestamp": normalize_ts(ctx.get("timestamp")),
        "deployer": deployer,
        "deployment_type": dep_type,
        "to": to_hash,
        "method": method,
    }


def _seed_tracked_pcash_deployers(state):
    """Ensure all 8 pre-seeded PulseChain Cash $FUN deployers exist in state."""
    tracked = state.setdefault("tracked_pcash_deployers", {})
    if not isinstance(tracked, dict):
        tracked = {}
        state["tracked_pcash_deployers"] = tracked
    for addr, meta in DEFAULT_TRACKED_PCASH_DEPLOYERS.items():
        al = addr.lower()
        existing = tracked.get(al)
        if not existing:
            tracked[al] = json.loads(json.dumps(meta))
        else:
            merged_pools = sorted(set(existing.get("pools") or []) | set(meta.get("pools") or []))
            existing["pools"] = merged_pools
            existing.setdefault("tokens", [])
            existing.setdefault("source", meta.get("source", "preseeded"))
    return tracked


def safe_addr(obj):
    if isinstance(obj, str):
        return obj.lower()
    if isinstance(obj, dict):
        return str(obj.get("hash") or obj.get("address") or obj.get("address_hash") or "").lower()
    return ""


def parse_token_amount(tt):
    total = tt.get("total")
    if isinstance(total, dict):
        raw_val = total.get("value")
        decimals = total.get("decimals")
        try:
            val_int = int(raw_val or 0)
            dec_int = int(decimals) if decimals not in (None, "") else 18
            if dec_int < 0 or dec_int > 36:
                dec_int = 18
            return val_int / (10 ** dec_int)
        except (ValueError, TypeError):
            return 0.0
    try:
        return int(tt.get("value") or 0) / (10 ** 18)
    except (ValueError, TypeError):
        return 0.0


def is_fun_token_obj(tok):
    if not isinstance(tok, dict):
        return False
    return "FUN" in match_watched_tokens(tok.get("name") or "", tok.get("symbol") or "")


def is_watched_token_obj(tok):
    if not isinstance(tok, dict):
        return False
    return bool(match_watched_tokens(tok.get("name") or "", tok.get("symbol") or ""))


def is_lp_router_call(tx):
    to_addr = safe_addr(tx.get("to"))
    if to_addr not in LP_ROUTERS:
        return False
    method = str(tx.get("method") or "").lower()
    raw_input = str(tx.get("raw_input") or "").lower()
    selector = raw_input[:10] if len(raw_input) >= 10 else ""
    return selector in LP_SELECTORS or any(kw in method for kw in LP_METHOD_KEYWORDS)


def is_swap_router_or_dex(addr, to_obj=None):
    al = (addr or "").lower()
    if al == PITEAS_ROUTER or al in LP_ROUTERS or al in BRIDGE_ROUTERS:
        return True
    if isinstance(to_obj, dict):
        name = str(to_obj.get("name") or "").lower()
        if any(k in name for k in ("router", "swap", "pulsex", "piteas", "pair", "pool")):
            return True
    return False


def paginate_items(path, params=None, max_pages=3, stop_before_ts=None, stop_tx_hash=None):
    results = []
    cur_params = dict(params) if params else None
    stop_tx_low = (stop_tx_hash or "").lower()
    stop_ts_norm = normalize_ts(stop_before_ts) if stop_before_ts else ""
    for _ in range(max_pages):
        try:
            data = api_get(path, cur_params)
        except Exception:
            break
        items = data.get("items") or []
        if not items:
            break
        hit_stop = False
        for it in items:
            h = str(it.get("hash") or it.get("tx_hash") or it.get("transaction_hash") or "").lower()
            ts_norm = normalize_ts(it.get("timestamp"))
            if stop_tx_low and h == stop_tx_low:
                hit_stop = True
                break
            if stop_ts_norm and ts_norm and ts_norm <= stop_ts_norm:
                hit_stop = True
                break
            results.append(it)
        if hit_stop:
            break
        npp = data.get("next_page_params")
        if not isinstance(npp, dict) or not npp:
            break
        cur_params = {**(params or {}), **npp}
    return results


def get_addr_txs(addr, tx_cache):
    al = (addr or "").lower()
    if not al:
        return []
    if al not in tx_cache:
        try:
            tx_cache[al] = (api_get(f"/addresses/{al}/transactions") or {}).get("items") or []
        except Exception:
            tx_cache[al] = []
    return tx_cache[al]


def get_addr_itxs(addr, itx_cache):
    al = (addr or "").lower()
    if not al:
        return []
    if al not in itx_cache:
        try:
            itx_cache[al] = (api_get(f"/addresses/{al}/internal-transactions") or {}).get("items") or []
        except Exception:
            itx_cache[al] = []
    return itx_cache[al]


def get_addr_tts(addr, tt_cache):
    al = (addr or "").lower()
    if not al:
        return []
    if al not in tt_cache:
        try:
            tt_cache[al] = (api_get(f"/addresses/{al}/token-transfers") or {}).get("items") or []
        except Exception:
            tt_cache[al] = []
    return tt_cache[al]


def get_tx_tts(tx, tx_tt_cache):
    if not isinstance(tx, dict):
        return []
    tx_hash = str(tx.get("hash") or "").lower()
    embedded = tx.get("token_transfers")
    if isinstance(embedded, list) and embedded:
        if tx_hash:
            tx_tt_cache[tx_hash] = embedded
        return embedded
    if not tx_hash:
        return []
    if tx_hash in tx_tt_cache:
        return tx_tt_cache[tx_hash]
    tts = []
    try:
        tts = (api_get(f"/transactions/{tx_hash}/token-transfers") or {}).get("items") or []
    except Exception:
        tts = []
    if not tts:
        try:
            full = api_get(f"/transactions/{tx_hash}") or {}
            if isinstance(full.get("token_transfers"), list):
                tts = full["token_transfers"]
        except Exception:
            tts = []
    tx_tt_cache[tx_hash] = tts
    return tts


def extract_tx_watched_tokens_and_wpls(tx, sender_low, tx_tt_cache, fun_only=True):
    """Return (matched_tokens_list, wpls_sent_by_sender) for a transaction."""
    tts = get_tx_tts(tx, tx_tt_cache)
    seen = {}
    wpls_sent = 0.0
    s_low = (sender_low or "").lower()
    for tt in tts:
        tok = tt.get("token") or {}
        ta = safe_addr(tok)
        if not ta:
            continue
        if ta == WPLS_TOKEN and s_low and safe_addr(tt.get("from")) == s_low:
            wpls_sent += parse_token_amount(tt)
        matched = is_fun_token_obj(tok) if fun_only else is_watched_token_obj(tok)
        if matched and ta not in seen:
            seen[ta] = {
                "address": ta,
                "name": tok.get("name") or "",
                "symbol": tok.get("symbol") or "",
                "tags": match_watched_tokens(tok.get("name") or "", tok.get("symbol") or ""),
            }
    return list(seen.values()), wpls_sent


def check_pcash_funding(addr, tx_cache, itx_cache, tt_cache, pcash_cache, check_hop1=True):
    """Check whether addr was funded by any of the 24 PulseChain Cash contracts or bridges."""
    al = (addr or "").lower()
    if not al:
        return {
            "address": "",
            "is_pcash_funded": False,
            "is_direct_pcash": False,
            "is_bridge_funded": False,
            "pcock_100k_total": 0.0,
            "pools": [],
            "hop1_pools": [],
            "bridges": [],
            "pool_labels": [],
        }

    cache_key = (al, bool(check_hop1))
    if cache_key in pcash_cache:
        return pcash_cache[cache_key]

    pools = []
    bridges = []
    hop1_pools = []
    pcock_100k_total = 0.0

    # 1. Internal transactions (native PLS PulseChain Cash pools)
    for itx in get_addr_itxs(al, itx_cache):
        fh = safe_addr(itx.get("from"))
        th = safe_addr(itx.get("to"))
        if th and th != al:
            continue
        try:
            val_pls = int(itx.get("value") or 0) / 1e18
        except (ValueError, TypeError):
            val_pls = 0.0
        if val_pls <= 0:
            continue
        if fh in PCASH_CONTRACTS:
            pools.append({
                "pool": fh,
                "label": PCASH_CONTRACTS[fh],
                "asset": "PLS",
                "amount": val_pls,
                "timestamp": normalize_ts(itx.get("timestamp")),
                "tx_hash": str(itx.get("transaction_hash") or itx.get("hash") or "").lower(),
                "source": "internal_tx",
            })
        elif fh in BRIDGE_ROUTERS:
            bridges.append({
                "router": fh,
                "label": BRIDGE_ROUTERS[fh],
                "asset": "PLS",
                "amount": val_pls,
                "timestamp": normalize_ts(itx.get("timestamp")),
                "tx_hash": str(itx.get("transaction_hash") or itx.get("hash") or "").lower(),
                "source": "internal_tx",
            })

    # 2. ERC-20 token transfers (PCOCK, pDAI, HEX, USDC Tornado pools)
    for tt in get_addr_tts(al, tt_cache):
        fh = safe_addr(tt.get("from"))
        th = safe_addr(tt.get("to"))
        if th != al:
            continue
        amt = parse_token_amount(tt)
        if amt <= 0:
            continue
        tok = tt.get("token") or {}
        sym = tok.get("symbol") or "ERC20"
        tx_h = str(tt.get("tx_hash") or tt.get("transaction_hash") or "").lower()
        if fh in PCASH_CONTRACTS:
            pools.append({
                "pool": fh,
                "label": PCASH_CONTRACTS[fh],
                "asset": sym,
                "amount": amt,
                "timestamp": normalize_ts(tt.get("timestamp")),
                "tx_hash": tx_h,
                "source": "token_transfer",
            })
            if fh == PCASH_PCOCK_100K:
                pcock_100k_total += amt
        elif fh in BRIDGE_ROUTERS:
            bridges.append({
                "router": fh,
                "label": BRIDGE_ROUTERS[fh],
                "asset": sym,
                "amount": amt,
                "timestamp": normalize_ts(tt.get("timestamp")),
                "tx_hash": tx_h,
                "source": "token_transfer",
            })

    # 3. Direct transactions (collect EOA funders for hop-1 check too)
    eoa_funders = set()
    for tx in get_addr_txs(al, tx_cache):
        try:
            val_pls = int(tx.get("value") or 0) / 1e18
        except (ValueError, TypeError):
            val_pls = 0.0
        if val_pls <= 0:
            continue
        f_obj = tx.get("from") or {}
        fh = safe_addr(f_obj)
        th = safe_addr(tx.get("to"))
        if th != al or not fh:
            continue
        tx_h = str(tx.get("hash") or "").lower()
        if fh in PCASH_CONTRACTS:
            pools.append({
                "pool": fh,
                "label": PCASH_CONTRACTS[fh],
                "asset": "PLS",
                "amount": val_pls,
                "timestamp": normalize_ts(tx.get("timestamp")),
                "tx_hash": tx_h,
                "source": "tx",
            })
        elif fh in BRIDGE_ROUTERS:
            bridges.append({
                "router": fh,
                "label": BRIDGE_ROUTERS[fh],
                "asset": "PLS",
                "amount": val_pls,
                "timestamp": normalize_ts(tx.get("timestamp")),
                "tx_hash": tx_h,
                "source": "tx",
            })
        elif f_obj.get("is_contract") is not True and fh not in IGNORED_BOT_WALLETS:
            eoa_funders.add(fh)

    if check_hop1 and not pools and eoa_funders:
        for funder in sorted(eoa_funders)[:5]:
            sub = check_pcash_funding(funder, tx_cache, itx_cache, tt_cache, pcash_cache, check_hop1=False)
            for p in sub["pools"]:
                hop1_pools.append({**p, "via_eoa": funder})

    pool_labels = sorted({p["label"] for p in pools + hop1_pools})
    res = {
        "address": al,
        "is_pcash_funded": bool(pools or hop1_pools),
        "is_direct_pcash": bool(pools),
        "is_bridge_funded": bool(bridges),
        "pcock_100k_total": pcock_100k_total,
        "pools": pools,
        "hop1_pools": hop1_pools,
        "bridges": bridges,
        "pool_labels": pool_labels,
    }
    pcash_cache[cache_key] = res
    return res


def trace_deployer(deployer_addr, child_eoas, tx_cache, itx_cache=None, tt_cache=None, pcash_cache=None):
    """Trace deployer up to 3 hops across EOA PLS transfers + check all 24 PCash pools/bridge."""
    if itx_cache is None:
        itx_cache = {}
    if tt_cache is None:
        tt_cache = {}
    if pcash_cache is None:
        pcash_cache = {}

    if not deployer_addr:
        return {
            "relationship": "unrelated (no deployer address)",
            "hop_order": None,
            "hop_path": [],
            "mixer_hits": [],
            "hop1_mixer_hits": [],
            "bridge_hits": [],
            "is_pcash_funded": False,
            "pcash_pools": [],
            "pcash_funding": {},
        }

    start = deployer_addr.lower()
    if start in WATCHED_WALLETS:
        return {
            "relationship": f"direct match: {WATCHED_WALLETS[start]['label']} ({deployer_addr})",
            "hop_order": 0,
            "hop_path": [f"{deployer_addr} ({WATCHED_WALLETS[start]['label']})"],
            "mixer_hits": [],
            "hop1_mixer_hits": [],
            "bridge_hits": [],
            "is_pcash_funded": False,
            "pcash_pools": [],
            "pcash_funding": {},
        }
    if start in child_eoas:
        info = child_eoas[start]
        return {
            "relationship": (
                f"direct match (tracked child EOA of {info.get('parent_label', info.get('parent'))}, "
                f"funding tx {info.get('funding_tx')})"
            ),
            "hop_order": 0,
            "hop_path": [f"{info.get('parent')} -> {deployer_addr}"],
            "mixer_hits": [],
            "hop1_mixer_hits": [],
            "bridge_hits": [],
            "is_pcash_funded": False,
            "pcash_pools": [],
            "pcash_funding": {},
        }

    visited = {start}
    queue = collections.deque([(start, 0, [])])
    expanded = 0
    best_match = None
    mixer_hits = []
    hop1_mixer_hits = []
    bridge_hits = []
    seen_special = set()

    while queue and expanded < MAX_TRACE_NODES:
        node, hop, path = queue.popleft()
        if hop >= MAX_TRACE_HOPS:
            continue
        expanded += 1
        txs = get_addr_txs(node, tx_cache)
        for tx in txs:
            frm = tx.get("from") or {}
            to = tx.get("to") or {}
            frm_h = (frm.get("hash") or "").lower()
            to_h = (to.get("hash") or "").lower()
            tx_h = tx.get("hash") or ""
            val_raw = tx.get("value") or "0"
            try:
                val_int = int(val_raw)
            except ValueError:
                val_int = 0

            if frm_h == node:
                neighbor = to_h
                neighbor_obj = to
                direction = "->"
            elif to_h == node:
                neighbor = frm_h
                neighbor_obj = frm
                direction = "<-"
            else:
                continue

            if not neighbor or neighbor == ZERO_ADDR:
                continue

            if neighbor in PCASH_CONTRACTS:
                key = (neighbor, tx_h.lower())
                if key not in seen_special:
                    seen_special.add(key)
                    p_label = PCASH_CONTRACTS[neighbor]
                    hit_str = (
                        f"hop {hop + 1}: {short_addr(node)} {direction} {p_label} {short_addr(neighbor)} "
                        f"({format_pls(val_raw)}, tx {short_addr(tx_h)})"
                    )
                    mixer_hits.append(hit_str)
                    if hop == 0:
                        hop1_mixer_hits.append(hit_str)
                continue

            if neighbor == BRIDGE_ROUTER_ADDR:
                key = (BRIDGE_ROUTER_ADDR, tx_h.lower())
                if key not in seen_special:
                    seen_special.add(key)
                    bridge_hits.append(
                        f"hop {hop + 1}: {short_addr(node)} {direction} bridge/router {short_addr(BRIDGE_ROUTER_ADDR)} "
                        f"({format_pls(val_raw)}, tx {short_addr(tx_h)})"
                    )
                continue

            if val_int <= 0:
                continue

            edge_desc = f"{short_addr(node)} {direction} {short_addr(neighbor)} ({format_pls(val_raw)}, tx {short_addr(tx_h)})"
            new_path = path + [edge_desc]

            # Check if neighbor matches watched wallet or tracked child EOA
            if best_match is None and neighbor in WATCHED_WALLETS:
                best_match = (
                    hop + 1,
                    f"{WATCHED_WALLETS[neighbor]['label']} ({neighbor})",
                    new_path,
                )
            elif best_match is None and neighbor in child_eoas:
                info = child_eoas[neighbor]
                best_match = (
                    hop + 1,
                    f"tracked child EOA {neighbor} (parent: {info.get('parent_label')})",
                    new_path,
                )

            if (
                not neighbor_obj.get("is_contract")
                and neighbor not in IGNORED_BOT_WALLETS
                and neighbor not in visited
                and hop + 1 < MAX_TRACE_HOPS
            ):
                visited.add(neighbor)
                queue.append((neighbor, hop + 1, new_path))

        if best_match is not None and best_match[0] <= hop + 1:
            break

    # Also inspect PulseChain Cash internal txs & ERC-20 Tornado token transfers
    pcash_funding = check_pcash_funding(start, tx_cache, itx_cache, tt_cache, pcash_cache, check_hop1=True)
    for p in pcash_funding["pools"]:
        key = (p["pool"], p.get("tx_hash") or p["source"], p["asset"])
        if key not in seen_special:
            seen_special.add(key)
            amt_str = f"{p['amount']:,.2f} {p['asset']}" if p["amount"] < 1000 else f"{p['amount']:,.0f} {p['asset']}"
            hit_str = f"hop 1: {short_addr(start)} <- {p['label']} {short_addr(p['pool'])} ({amt_str}, {p['source']})"
            mixer_hits.append(hit_str)
            hop1_mixer_hits.append(hit_str)
    for p in pcash_funding["hop1_pools"]:
        key = (p["pool"], p.get("tx_hash") or p["source"], p.get("via_eoa"))
        if key not in seen_special:
            seen_special.add(key)
            amt_str = f"{p['amount']:,.2f} {p['asset']}" if p["amount"] < 1000 else f"{p['amount']:,.0f} {p['asset']}"
            hit_str = (
                f"hop 2: {short_addr(start)} <- {short_addr(p['via_eoa'])} <- "
                f"{p['label']} {short_addr(p['pool'])} ({amt_str}, {p['source']})"
            )
            mixer_hits.append(hit_str)
    for b in pcash_funding["bridges"]:
        if b["router"] == BRIDGE_ROUTER_ADDR:
            key = (b["router"], b.get("tx_hash") or b["source"])
            if key not in seen_special:
                seen_special.add(key)
                amt_str = f"{b['amount']:,.0f} {b['asset']}"
                bridge_hits.append(
                    f"hop 1: {short_addr(start)} <- bridge/router {short_addr(BRIDGE_ROUTER_ADDR)} ({amt_str}, {b['source']})"
                )

    notes = []
    if best_match:
        h_ord, target_desc, m_path = best_match
        suffix = {1: "1st-order", 2: "2nd-order", 3: "3rd-order"}.get(h_ord, f"{h_ord}th-order")
        rel = f"{suffix} EOA link to {target_desc}"
        hop_path = m_path
        hop_order = h_ord
    elif pcash_funding["is_pcash_funded"] or mixer_hits or bridge_hits:
        parts = []
        if pcash_funding["is_pcash_funded"]:
            parts.append(f"PulseChain Cash funding ({', '.join(pcash_funding['pool_labels'])})")
        elif mixer_hits:
            parts.append("same mixer funding pattern (0x232d...9086)")
        if bridge_hits:
            parts.append("same bridge/router funding pattern (0x5281...C54c)")
        rel = " + ".join(parts)
        hop_path = mixer_hits + bridge_hits
        hop_order = None
    else:
        rel = "unrelated (within 3-hop EOA PLS trace)"
        hop_path = []
        hop_order = None

    if best_match and (mixer_hits or bridge_hits):
        if mixer_hits:
            notes.append(f"also saw PCash/mixer hit: {mixer_hits[0]}")
        if bridge_hits:
            notes.append(f"also saw bridge/router hit: {bridge_hits[0]}")
        rel += " (" + "; ".join(notes) + ")"

    return {
        "relationship": rel,
        "hop_order": hop_order,
        "hop_path": hop_path,
        "mixer_hits": mixer_hits,
        "hop1_mixer_hits": hop1_mixer_hits,
        "bridge_hits": bridge_hits,
        "is_pcash_funded": pcash_funding["is_pcash_funded"],
        "pcash_pools": pcash_funding["pool_labels"],
        "pcash_funding": pcash_funding,
    }


def scan_wallet_for_creations(addr, label, baseline_tx, baseline_ts, watermark_tx, depth, child_map, new_children, seen_zkx_tokens, reported_creations, tx_cache, first_page_cache=None):
    """Scan a single wallet (watched or child EOA) for token/contract creations only.

    Silently discovers outgoing PLS transfers to new EOA children (does NOT alert on funding).
    """
    creations = []
    newest_tx = None
    params = None
    stop_tx = (watermark_tx or baseline_tx or "").lower()
    use_ts_stop = bool(baseline_ts) and not watermark_tx
    norm_base_ts = normalize_ts(baseline_ts) if use_ts_stop else ""

    for _ in range(2):
        if params is None and first_page_cache and addr in first_page_cache:
            items, npp = first_page_cache[addr]
        elif params is None and addr in tx_cache:
            items = tx_cache[addr]
            npp = None
        else:
            data = api_get(f"/addresses/{addr}/transactions", params)
            items = data.get("items") or []
            npp = data.get("next_page_params")
            if params is None:
                tx_cache[addr] = items

        if not items:
            break

        hit_stop = False
        for tx in items:
            tx_hash = (tx.get("hash") or "").lower()
            if newest_tx is None and tx_hash:
                newest_tx = tx_hash

            if stop_tx and tx_hash == stop_tx:
                hit_stop = True
                break

            tx_ts_raw = tx.get("timestamp")
            tx_ts = normalize_ts(tx_ts_raw)
            if use_ts_stop and tx_ts and tx_ts <= norm_base_ts:
                hit_stop = True
                break

            frm = tx.get("from") or {}
            to = tx.get("to")
            frm_h = (frm.get("hash") or "").lower()
            to_h = ((to or {}).get("hash") or "").lower()
            tx_types = tx.get("tx_types") or []
            method = (tx.get("method") or "").lower()
            raw_input = tx.get("raw_input") or ""
            selector = raw_input[:10].lower() if raw_input.lower().startswith("0x") and len(raw_input) >= 10 else ""
            val_raw = tx.get("value") or "0"
            try:
                val_int = int(val_raw)
            except ValueError:
                val_int = 0

            # Silently discover child EOAs funded by this wallet (NO alert!)
            if (
                depth < 2
                and frm_h == addr
                and to is not None
                and not to.get("is_contract")
                and val_int > 0
                and to_h
                and to_h != ZERO_ADDR
                and to_h not in PCASH_CONTRACTS
                and to_h not in BRIDGE_ROUTERS
                and to_h not in IGNORED_BOT_WALLETS
                and to_h not in WATCHED_WALLETS
                and to_h not in child_map
                and to_h not in new_children
            ):
                new_children[to_h] = {
                    "parent": addr,
                    "parent_label": label,
                    "funding_tx": tx_hash,
                    "funding_ts": tx_ts,
                    "depth": depth + 1,
                }

            # Only flag actual token/contract creations initiated by this wallet
            if frm_h != addr:
                continue
            if tx_hash in reported_creations:
                continue

            is_direct_creation = bool(
                tx.get("created_contract")
                or to is None
                or "contract_creation" in tx_types
                or "token_creation" in tx_types
            )
            is_launchpad_creation = (method == LAUNCHPAD_METHOD) or (selector == LAUNCHPAD_METHOD)
            is_launchpad_other = (to_h == LAUNCHPAD_FACTORY) and not is_launchpad_creation
            is_possible_factory = (
                "contract_call" in tx_types and "token_transfer" in tx_types
            )

            if not (is_direct_creation or is_launchpad_creation or is_launchpad_other or is_possible_factory):
                continue

            created_token_addr = ((tx.get("created_contract") or {}).get("hash") or "")
            token_name = ""
            token_symbol = ""
            dep_type = ""
            event_type = "creation"
            admin_method = ""
            admin_selector = ""
            confirmed = False

            if is_direct_creation:
                confirmed = True
                dep_type = "direct deployment"
                if created_token_addr:
                    try:
                        ainfo = api_get(f"/addresses/{created_token_addr}")
                        tok = ainfo.get("token") or {}
                        token_name = tok.get("name") or ainfo.get("name") or ""
                        token_symbol = tok.get("symbol") or ""
                    except Exception:
                        pass
            elif is_launchpad_creation:
                confirmed = True
                dep_type = f"factory ({to_h or LAUNCHPAD_FACTORY} / {LAUNCHPAD_METHOD})"
                d_name, d_sym, _ = decode_factory_0x209edd3b(raw_input)
                token_name = d_name
                token_symbol = d_sym
                try:
                    detail = api_get(f"/transactions/{tx_hash}")
                    for tt in detail.get("token_transfers") or []:
                        tt_from = ((tt.get("from") or {}).get("hash") or "").lower()
                        tt_type = (tt.get("type") or "").lower()
                        tok = tt.get("token") or {}
                        if tt_from == ZERO_ADDR or tt_type == "token_minting":
                            created_token_addr = tok.get("address") or created_token_addr
                            token_name = tok.get("name") or token_name
                            token_symbol = tok.get("symbol") or token_symbol
                            break
                except Exception:
                    pass
            elif is_launchpad_other:
                detail = None
                try:
                    detail = api_get(f"/transactions/{tx_hash}")
                except Exception:
                    pass
                for tt in (detail or tx).get("token_transfers") or []:
                    tt_from = ((tt.get("from") or {}).get("hash") or "").lower()
                    tt_type = (tt.get("type") or "").lower()
                    tok = tt.get("token") or {}
                    if tt_from == ZERO_ADDR or tt_type == "token_minting":
                        created_token_addr = tok.get("address") or created_token_addr
                        token_name = tok.get("name") or token_name
                        token_symbol = tok.get("symbol") or token_symbol
                        break
                _, _, detail_label = describe_factory_admin_method(tx, detail)
                if created_token_addr:
                    confirmed = True
                    event_type = "creation"
                    dep_type = f"factory ({LAUNCHPAD_FACTORY} / {detail_label})"
                else:
                    confirmed = True
                    event_type = "factory_admin"
                    admin_method, admin_selector, admin_detail = describe_factory_admin_method(tx, detail)
                    created_token_addr = LAUNCHPAD_FACTORY
                    token_name = f"Factory Admin: {admin_method}"
                    token_symbol = "ADMIN"
                    dep_type = f"factory admin ({LAUNCHPAD_FACTORY} / {admin_detail})"
            elif is_possible_factory:
                try:
                    detail = api_get(f"/transactions/{tx_hash}")
                    for tt in detail.get("token_transfers") or []:
                        tt_from = ((tt.get("from") or {}).get("hash") or "").lower()
                        tt_type = (tt.get("type") or "").lower()
                        tok = tt.get("token") or {}
                        t_addr = tok.get("address")
                        if (tt_from == ZERO_ADDR or tt_type == "token_minting") and t_addr:
                            ainfo = api_get(f"/addresses/{t_addr}")
                            if (ainfo.get("creation_tx_hash") or "").lower() == tx_hash:
                                confirmed = True
                                created_token_addr = t_addr
                                token_name = tok.get("name") or ainfo.get("name") or ""
                                token_symbol = tok.get("symbol") or ""
                                dep_type = f"factory ({to_h or 'unknown'}, method={method or 'N/A'})"
                                break
                except Exception:
                    pass

            if not confirmed:
                continue

            if event_type != "factory_admin" and created_token_addr and created_token_addr.lower() in seen_zkx_tokens:
                # Merge watched-wallet label into the Check 1 ZKX finding to avoid duplicates
                seen_zkx_tokens[created_token_addr.lower()]["watched_wallet_match"] = label
                continue

            entry = {
                "token_address": created_token_addr or "(contract creation / check tx)",
                "name": token_name or "(unknown)",
                "symbol": token_symbol or "(unknown)",
                "creation_tx": tx_hash,
                "timestamp": tx_ts or "(pending/null)",
                "deployer": frm.get("hash") or addr,
                "wallet_label": label,
                "depth": depth,
                "deployment_type": dep_type,
                "event_type": event_type,
            }
            if event_type == "factory_admin":
                entry["admin_method"] = admin_method
                entry["admin_selector"] = admin_selector
                entry["target_contract"] = LAUNCHPAD_FACTORY
            creations.append(entry)

        if hit_stop or not npp:
            break
        params = npp

    return creations, newest_tx


def classify_token_signal(rec, known_spam_deployers, batch_counts, hist_counts):
    """Return (is_high_signal, reason) for a newly discovered ZKX/FUN token."""
    dep = (rec.get("deployer") or "").lower()
    trace = rec.get("trace") or {}
    matched = rec.get("matched_tokens") or []
    is_fun_only = ("FUN" in matched) and ("ZKX" not in matched)

    # Always high-signal if directly or 1st-3rd order EOA-linked to a watched wallet / child EOA
    if trace.get("hop_order") is not None:
        return True, trace.get("relationship") or "EOA link to watched wallet"

    # Suppress repeat/known copycat spammers (when not EOA-linked)
    if (
        (dep and dep in known_spam_deployers)
        or (dep and batch_counts.get(dep, 0) >= 2)
        or (dep and hist_counts.get(dep, 0) >= 2)
    ):
        if is_fun_only and trace.get("is_pcash_funded"):
            return False, "PCash-funded FUN tracked (awaiting LP >= 1M PLS or >= 500M twin handoff)"
        return False, "known/repeat ZKX/FUN copycat deployer"

    # FUN anti-spam rule: bare PulseChain Cash funding is silently tracked until LP/handoff confirms
    if is_fun_only:
        if trace.get("bridge_hits"):
            return True, "bridge/router funding pattern (0x5281...C54c)"
        if trace.get("is_pcash_funded"):
            return False, "PCash-funded FUN tracked (awaiting LP >= 1M PLS or >= 500M twin handoff)"
        return False, "low-signal / unrelated copycat"

    # ZKX: preserve fresh non-spammer bridge/router and hop-1 mixer/PCash funding alerts
    if trace.get("bridge_hits"):
        return True, "bridge/router funding pattern (0x5281...C54c)"
    if trace.get("hop1_mixer_hits"):
        return True, "fresh deployer with direct hop-1 mixer/PCash link"

    return False, "low-signal / unrelated copycat"


def run_launch_confirmation_checks(
    state,
    new_tokens,
    combined_children,
    tx_cache,
    itx_cache,
    tt_cache,
    tx_tt_cache,
    pcash_cache,
    watermarks,
    new_watermarks,
    update_cache_only=False,
):
    """High-certainty launch-confirmation checks (L1-L5), never suppressed by spam lists."""
    tracked_deployers = state.setdefault("tracked_pcash_deployers", {})
    reported_launch_alerts = state.setdefault("reported_launch_alerts", {})
    token_cache = state.setdefault("token_cache", {})
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # 0. Auto-persist newly discovered PCash-funded $FUN deployers (even if in known_spam_deployers)
    for rec in new_tokens:
        matched = rec.get("matched_tokens") or []
        trace = rec.get("trace") or {}
        if "FUN" in matched and trace.get("is_pcash_funded"):
            dep = (rec.get("deployer") or "").lower()
            if not dep:
                continue
            tok_addr = (rec.get("address") or "").lower()
            ts = normalize_ts(rec.get("timestamp"))
            pools = trace.get("pcash_pools") or []
            entry = tracked_deployers.setdefault(
                dep,
                {"pools": [], "tokens": [], "source": "discovered", "first_seen_ts": ts or now_iso},
            )
            entry["pools"] = sorted(set(entry.get("pools") or []) | set(pools))
            if tok_addr.startswith("0x"):
                entry["tokens"] = sorted(set(entry.get("tokens") or []) | {tok_addr})
            if ts and ts > str(entry.get("last_seen_ts") or ""):
                entry["last_seen_ts"] = ts

    # 1. Parallel prefetch of transactions and token-transfers (main-thread cache writes)
    watched_depth2 = {}
    for w_addr, w_meta in WATCHED_WALLETS.items():
        watched_depth2[w_addr.lower()] = {
            "label": w_meta["label"],
            "baseline_tx": w_meta.get("baseline_tx") or "",
            "baseline_ts": w_meta.get("baseline_ts") or "",
        }
    for c_addr, c_info in combined_children.items():
        if c_info.get("depth", 1) <= 2:
            watched_depth2[c_addr.lower()] = {
                "label": f"Child EOA (depth {c_info.get('depth', 1)}, funded by {c_info.get('parent_label', short_addr(c_info.get('parent')))})",
                "baseline_tx": c_info.get("funding_tx") or "",
                "baseline_ts": c_info.get("funding_ts") or "",
            }

    prefetch_tx_addrs = [
        a for a in list(tracked_deployers.keys()) + [SUSPECT_C941_ADDR] if a not in tx_cache
    ]
    prefetch_tt_addrs = [
        a
        for a in list(tracked_deployers.keys()) + [SUSPECT_C941_ADDR] + list(watched_depth2.keys())
        if a not in tt_cache
    ]

    def _fetch_tx_pair(addr):
        try:
            items = (api_get(f"/addresses/{addr}/transactions") or {}).get("items") or []
        except Exception:
            items = []
        return addr, items

    def _fetch_tt_pair(addr):
        try:
            items = (api_get(f"/addresses/{addr}/token-transfers") or {}).get("items") or []
        except Exception:
            items = []
        return addr, items

    jobs = []
    if prefetch_tx_addrs or prefetch_tt_addrs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for a in dict.fromkeys(prefetch_tx_addrs):
                jobs.append(("tx", ex.submit(_fetch_tx_pair, a)))
            for a in dict.fromkeys(prefetch_tt_addrs):
                jobs.append(("tt", ex.submit(_fetch_tt_pair, a)))
            for kind, fut in jobs:
                addr, items = fut.result()
                if kind == "tx":
                    tx_cache[addr] = items
                else:
                    tt_cache[addr] = items

    emitted = []
    seen_dkeys = set()
    seen_tx_tok = set()

    def _emit(alert):
        dkey = alert.get("dedup_key") or ""
        if not dkey or dkey in reported_launch_alerts or dkey in seen_dkeys:
            return
        tx_h = (alert.get("tx_hash") or "").lower()
        tok_a = (alert.get("token_address") or "").lower()
        if tx_h and tok_a and (tx_h, tok_a) in seen_tx_tok:
            return
        seen_dkeys.add(dkey)
        if tx_h and tok_a:
            seen_tx_tok.add((tx_h, tok_a))
        emitted.append(alert)

    # --- L1: Tracked PulseChain Cash deployers (delayed & immediate LP + twin handoff) ---
    for dep in sorted(tracked_deployers.keys()):
        meta = tracked_deployers.get(dep) or {}
        pools = meta.get("pools") or []
        pool_str = ", ".join(pools) if pools else "PulseChain Cash"

        for tx in get_addr_txs(dep, tx_cache):
            ts = normalize_ts(tx.get("timestamp"))
            if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
                continue
            if safe_addr(tx.get("from")) != dep:
                continue
            if not is_lp_router_call(tx):
                continue
            fun_toks, wpls_sent = extract_tx_watched_tokens_and_wpls(tx, dep, tx_tt_cache, fun_only=True)
            if not fun_toks:
                continue
            try:
                native_pls = int(tx.get("value") or 0) / 1e18
            except (ValueError, TypeError):
                native_pls = 0.0
            effective_pls = max(native_pls, wpls_sent)
            if effective_pls < MIN_LP_PLS:
                continue
            tx_h = str(tx.get("hash") or "").lower()
            router_addr = safe_addr(tx.get("to"))
            router_label = LP_ROUTERS.get(router_addr, router_addr)
            pls_kind = "PLS" if native_pls >= wpls_sent else "WPLS"
            for tok in fun_toks:
                _emit({
                    "category": "pcash_deployer_lp",
                    "is_warning": False,
                    "title": f"PCash-funded FUN deployer added {effective_pls:,.0f} {pls_kind} LP",
                    "token_address": tok["address"],
                    "token_name": tok.get("name") or "",
                    "token_symbol": tok.get("symbol") or "",
                    "wallet": dep,
                    "tx_hash": tx_h,
                    "timestamp": ts,
                    "reason": f"{pool_str}; {router_label} ({effective_pls:,.0f} {pls_kind})",
                    "dedup_key": f"lp|{tx_h}|{tok['address']}",
                })

        for tt in get_addr_tts(dep, tt_cache):
            ts = normalize_ts(tt.get("timestamp"))
            if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
                continue
            if safe_addr(tt.get("to")) != dep:
                continue
            tok = tt.get("token") or {}
            if not is_fun_token_obj(tok):
                continue
            amt = parse_token_amount(tt)
            if amt < MIN_SUPPLY_HANDOFF:
                continue
            from_obj = tt.get("from") or {}
            sender = safe_addr(from_obj)
            if not sender or sender == ZERO_ADDR or from_obj.get("is_contract") is True:
                continue
            ta = safe_addr(tok)
            tx_h = str(tt.get("tx_hash") or tt.get("transaction_hash") or "").lower()
            sf = check_pcash_funding(sender, tx_cache, itx_cache, tt_cache, pcash_cache, check_hop1=False)
            if sf["pcock_100k_total"] >= MIN_PCOCK_100K_WITHDRAWAL:
                twin_tag = "100k PCOCK twin"
            elif sf["is_pcash_funded"]:
                twin_tag = "PCash twin"
            else:
                twin_tag = "EOA twin"
            _emit({
                "category": "pcash_twin_handoff",
                "is_warning": False,
                "title": f"{twin_tag} handed off {amt:,.0f} FUN to PCash deployer",
                "token_address": ta,
                "token_name": tok.get("name") or "",
                "token_symbol": tok.get("symbol") or "",
                "wallet": dep,
                "sender": sender,
                "tx_hash": tx_h,
                "timestamp": ts,
                "reason": f"{short_addr(sender)} -> {short_addr(dep)} ({pool_str}); {amt:,.0f} {tok.get('symbol') or 'FUN'}",
                "dedup_key": f"handoff|{tx_h}|{ta}",
            })

    # Non-PCash deployers discovered in this batch receiving >=500M FUN from a PCash-funded twin EOA
    checked_new_deps = set()
    for rec in new_tokens:
        if "FUN" not in (rec.get("matched_tokens") or []):
            continue
        dep = (rec.get("deployer") or "").lower()
        if not dep or dep in tracked_deployers or dep in checked_new_deps:
            continue
        checked_new_deps.add(dep)
        for tt in get_addr_tts(dep, tt_cache):
            ts = normalize_ts(tt.get("timestamp"))
            if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
                continue
            if safe_addr(tt.get("to")) != dep:
                continue
            tok = tt.get("token") or {}
            if not is_fun_token_obj(tok):
                continue
            amt = parse_token_amount(tt)
            if amt < MIN_SUPPLY_HANDOFF:
                continue
            from_obj = tt.get("from") or {}
            sender = safe_addr(from_obj)
            if not sender or sender == ZERO_ADDR or from_obj.get("is_contract") is True:
                continue
            sf = check_pcash_funding(sender, tx_cache, itx_cache, tt_cache, pcash_cache, check_hop1=False)
            if not sf["is_pcash_funded"]:
                continue
            ta = safe_addr(tok)
            tx_h = str(tt.get("tx_hash") or tt.get("transaction_hash") or "").lower()
            twin_tag = "100k PCOCK twin" if sf["pcock_100k_total"] >= MIN_PCOCK_100K_WITHDRAWAL else "PCash twin"
            _emit({
                "category": "pcash_twin_handoff",
                "is_warning": False,
                "title": f"{twin_tag} handed off {amt:,.0f} FUN to deployer",
                "token_address": ta,
                "token_name": tok.get("name") or "",
                "token_symbol": tok.get("symbol") or "",
                "wallet": dep,
                "sender": sender,
                "tx_hash": tx_h,
                "timestamp": ts,
                "reason": f"{short_addr(sender)} ({', '.join(sf['pool_labels'])}) -> {short_addr(dep)}; {amt:,.0f} {tok.get('symbol') or 'FUN'}",
                "dedup_key": f"handoff|{tx_h}|{ta}",
            })

    # --- L2: Suspect $FUN twin 0xC941a96e... (#08 handoff vs PiteasRouter/DEX dump invalidation) ---
    c941_wm = (watermarks.get(SUSPECT_C941_ADDR) or "").lower()
    c941_stop_tx = c941_wm or SUSPECT_C941_BASELINE_TX
    c941_txs = get_addr_txs(SUSPECT_C941_ADDR, tx_cache)
    newest_c941_tx = None
    for tx in c941_txs:
        tx_h = str(tx.get("hash") or "").lower()
        if newest_c941_tx is None and tx_h:
            newest_c941_tx = tx_h
        if c941_stop_tx and tx_h == c941_stop_tx:
            break
        ts = normalize_ts(tx.get("timestamp"))
        if ts and ts <= SUSPECT_C941_BASELINE_TS:
            break
        if safe_addr(tx.get("from")) != SUSPECT_C941_ADDR:
            continue
        to_obj = tx.get("to") or {}
        to_addr = safe_addr(to_obj)
        tts = get_tx_tts(tx, tx_tt_cache)
        handled = False
        for tt in tts:
            tok = tt.get("token") or {}
            ta = safe_addr(tok)
            tt_from = safe_addr(tt.get("from"))
            tt_to = safe_addr(tt.get("to"))
            amt = parse_token_amount(tt)
            if tt_from != SUSPECT_C941_ADDR:
                continue
            if (ta == FUN_08_TOKEN or is_fun_token_obj(tok)) and amt >= MIN_SUPPLY_HANDOFF:
                if (
                    tt_to == SUSPECT_BE53_ADDR
                    or tt_to in watched_depth2
                    or tt_to in tracked_deployers
                ):
                    dest_label = (
                        watched_depth2[tt_to]["label"]
                        if tt_to in watched_depth2
                        else ("0xbe5387a6 (suspect FUN deployer)" if tt_to == SUSPECT_BE53_ADDR else f"PCash deployer {short_addr(tt_to)}")
                    )
                    _emit({
                        "category": "suspect_twin_handoff",
                        "is_warning": False,
                        "title": "Suspect twin 0xC941 handed off FUN supply",
                        "token_address": ta,
                        "token_name": tok.get("name") or "",
                        "token_symbol": tok.get("symbol") or "FUN",
                        "wallet": SUSPECT_C941_ADDR,
                        "tx_hash": tx_h,
                        "timestamp": ts,
                        "reason": f"0xC941a96e transferred {amt:,.0f} {tok.get('symbol') or 'FUN'} to {dest_label} ({tt_to})",
                        "dedup_key": f"c941_handoff|{tx_h}",
                    })
                    handled = True
                    break
                if ta == FUN_08_TOKEN and (is_swap_router_or_dex(to_addr, to_obj) or is_swap_router_or_dex(tt_to)):
                    _emit({
                        "category": "suspect_twin_dump_warning",
                        "is_warning": True,
                        "title": "FUN #08 DUMPED/SWAPPED by 0xC941a96e",
                        "token_address": FUN_08_TOKEN,
                        "token_name": tok.get("name") or "FUN",
                        "token_symbol": tok.get("symbol") or "FUN",
                        "wallet": SUSPECT_C941_ADDR,
                        "tx_hash": tx_h,
                        "timestamp": ts,
                        "reason": f"INVALIDATION: 0xC941a96e dumped {amt:,.0f} FUN #08 via {to_obj.get('name') or to_addr}",
                        "dedup_key": f"c941_dump|{tx_h}",
                    })
                    handled = True
                    break
        if handled:
            continue
        if is_swap_router_or_dex(to_addr, to_obj):
            fun08_sold = sum(
                parse_token_amount(tt)
                for tt in tts
                if safe_addr(tt.get("token")) == FUN_08_TOKEN and safe_addr(tt.get("from")) == SUSPECT_C941_ADDR
            )
            if fun08_sold > 0:
                _emit({
                    "category": "suspect_twin_dump_warning",
                    "is_warning": True,
                    "title": "FUN #08 SOLD via router by 0xC941a96e",
                    "token_address": FUN_08_TOKEN,
                    "token_name": "FUN",
                    "token_symbol": "FUN",
                    "wallet": SUSPECT_C941_ADDR,
                    "tx_hash": tx_h,
                    "timestamp": ts,
                    "reason": f"INVALIDATION: 0xC941a96e sold {fun08_sold:,.0f} FUN #08 via {to_obj.get('name') or to_addr}",
                    "dedup_key": f"c941_dump|{tx_h}",
                })
    if newest_c941_tx:
        new_watermarks[SUSPECT_C941_ADDR] = newest_c941_tx

    # --- L3: Liberty V3 NonfungiblePositionManager direct LP check ---
    v3_txs = paginate_items(
        f"/addresses/{LIBERTY_V3_POS_MANAGER}/transactions",
        max_pages=3,
        stop_before_ts=LAUNCH_CONFIRM_BASELINE_TS,
        stop_tx_hash=state.get("last_v3_lp_tx"),
    )
    newest_v3_tx = str(v3_txs[0].get("hash") or "").lower() if v3_txs else None
    for tx in v3_txs:
        ts = normalize_ts(tx.get("timestamp"))
        if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
            continue
        method = str(tx.get("method") or "").lower()
        raw_input = str(tx.get("raw_input") or "").lower()
        selector = raw_input[:10] if len(raw_input) >= 10 else ""
        if selector not in LP_SELECTORS and not any(kw in method for kw in LP_METHOD_KEYWORDS):
            continue
        sender = safe_addr(tx.get("from"))
        fun_toks, wpls_sent = extract_tx_watched_tokens_and_wpls(tx, sender, tx_tt_cache, fun_only=True)
        if not fun_toks:
            continue
        try:
            native_pls = int(tx.get("value") or 0) / 1e18
        except (ValueError, TypeError):
            native_pls = 0.0
        effective_pls = max(native_pls, wpls_sent)
        pls_kind = "PLS" if native_pls >= wpls_sent else "WPLS"
        tx_h = str(tx.get("hash") or "").lower()

        if sender in watched_depth2:
            w_label = watched_depth2[sender]["label"]
            for tok in fun_toks:
                _emit({
                    "category": "liberty_v3_lp_core",
                    "is_warning": False,
                    "title": f"Liberty V3 FUN LP added by {w_label}",
                    "token_address": tok["address"],
                    "token_name": tok.get("name") or "",
                    "token_symbol": tok.get("symbol") or "",
                    "wallet": sender,
                    "tx_hash": tx_h,
                    "timestamp": ts,
                    "reason": f"{w_label} added {effective_pls:,.0f} {pls_kind} on Liberty V3 PositionManager",
                    "dedup_key": f"v3_lp|{tx_h}|{tok['address']}",
                })
            continue

        if effective_pls < MIN_LP_PLS:
            continue
        sf = check_pcash_funding(sender, tx_cache, itx_cache, tt_cache, pcash_cache, check_hop1=True)
        if sender in tracked_deployers or sf["is_pcash_funded"] or sf["is_bridge_funded"]:
            src_parts = []
            if sender in tracked_deployers:
                src_parts.append("tracked PCash deployer")
            if sf["is_pcash_funded"]:
                src_parts.append("PCash:" + ", ".join(sf["pool_labels"]))
            if sf["is_bridge_funded"]:
                src_parts.append("Bridge:" + ", ".join(sorted({b["label"] for b in sf["bridges"]})))
            src_str = "; ".join(src_parts)
            for tok in fun_toks:
                _emit({
                    "category": "liberty_v3_lp_pcash",
                    "is_warning": False,
                    "title": f"Liberty V3 FUN LP ({effective_pls:,.0f} {pls_kind}) by PCash/bridge wallet",
                    "token_address": tok["address"],
                    "token_name": tok.get("name") or "",
                    "token_symbol": tok.get("symbol") or "",
                    "wallet": sender,
                    "tx_hash": tx_h,
                    "timestamp": ts,
                    "reason": f"{src_str}; {effective_pls:,.0f} {pls_kind} on Liberty V3 PositionManager",
                    "dedup_key": f"v3_lp|{tx_h}|{tok['address']}",
                })

    # --- L4: PulseChain Cash 100k PCOCK pool twin monitor ---
    pcock_tts = paginate_items(
        f"/addresses/{PCASH_PCOCK_100K}/token-transfers",
        max_pages=3,
        stop_before_ts=LAUNCH_CONFIRM_BASELINE_TS,
    )
    pcock_totals = {}
    for tt in pcock_tts:
        ts = normalize_ts(tt.get("timestamp"))
        if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
            continue
        if safe_addr(tt.get("from")) != PCASH_PCOCK_100K:
            continue
        recipient = safe_addr(tt.get("to"))
        if not recipient:
            continue
        pcock_totals[recipient] = pcock_totals.get(recipient, 0.0) + parse_token_amount(tt)

    for recipient, total_pcock in pcock_totals.items():
        if total_pcock < MIN_PCOCK_100K_WITHDRAWAL:
            continue
        for tt in get_addr_tts(recipient, tt_cache):
            ts = normalize_ts(tt.get("timestamp"))
            if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
                continue
            if safe_addr(tt.get("from")) != recipient:
                continue
            dest = safe_addr(tt.get("to"))
            if not dest or dest == ZERO_ADDR:
                continue
            tok = tt.get("token") or {}
            if not is_fun_token_obj(tok):
                continue
            amt = parse_token_amount(tt)
            if amt < MIN_SUPPLY_HANDOFF:
                continue
            ta = safe_addr(tok)
            tx_h = str(tt.get("tx_hash") or tt.get("transaction_hash") or "").lower()

            deployer = (token_cache.get(ta) or {}).get("deployer") or ""
            deployer = deployer.lower()
            if not deployer:
                try:
                    ad = api_get(f"/addresses/{ta}") or {}
                    ctx = str(ad.get("creation_tx_hash") or "").lower()
                    if ctx:
                        txd = api_get(f"/transactions/{ctx}") or {}
                        deployer = safe_addr(txd.get("from"))
                except Exception:
                    deployer = ""

            dest_has_lp = False
            if dest != deployer and dest not in watched_depth2 and dest not in tracked_deployers:
                for dtx in get_addr_txs(dest, tx_cache):
                    dts = normalize_ts(dtx.get("timestamp"))
                    if not (dts and dts > LAUNCH_CONFIRM_BASELINE_TS):
                        continue
                    if safe_addr(dtx.get("from")) != dest or not is_lp_router_call(dtx):
                        continue
                    d_toks, d_wpls = extract_tx_watched_tokens_and_wpls(dtx, dest, tx_tt_cache, fun_only=True)
                    try:
                        d_nat = int(dtx.get("value") or 0) / 1e18
                    except (ValueError, TypeError):
                        d_nat = 0.0
                    if max(d_nat, d_wpls) >= MIN_LP_PLS and any(t["address"] == ta for t in d_toks):
                        dest_has_lp = True
                        break

            if (deployer and dest == deployer) or dest in watched_depth2 or dest in tracked_deployers or dest_has_lp:
                _emit({
                    "category": "pcock_100k_twin_handoff",
                    "is_warning": False,
                    "title": f"100k PCOCK twin handed off {amt:,.0f} FUN to deployer/LP wallet",
                    "token_address": ta,
                    "token_name": tok.get("name") or "",
                    "token_symbol": tok.get("symbol") or "FUN",
                    "wallet": recipient,
                    "tx_hash": tx_h,
                    "timestamp": ts,
                    "reason": f"{short_addr(recipient)} ({total_pcock:,.0f} PCOCK withdrawn) -> {short_addr(dest)}",
                    "dedup_key": f"pcock_handoff|{tx_h}|{ta}",
                })

    # --- L5: Watched wallets & depth<=2 child EOAs LP additions + incoming >=500M FUN handoffs ---
    for w_addr, w_info in watched_depth2.items():
        w_label = w_info["label"]
        stop_tx = (watermarks.get(w_addr) or w_info.get("baseline_tx") or "").lower()
        norm_base_ts = normalize_ts(w_info.get("baseline_ts")) if not watermarks.get(w_addr) else ""

        for tx in get_addr_txs(w_addr, tx_cache):
            tx_h = str(tx.get("hash") or "").lower()
            if stop_tx and tx_h == stop_tx:
                break
            ts = normalize_ts(tx.get("timestamp"))
            if ts and ts <= LAUNCH_CONFIRM_BASELINE_TS:
                break
            if norm_base_ts and ts and ts <= norm_base_ts:
                break
            if safe_addr(tx.get("from")) != w_addr:
                continue
            if not is_lp_router_call(tx):
                continue
            matched_toks, wpls_sent = extract_tx_watched_tokens_and_wpls(tx, w_addr, tx_tt_cache, fun_only=False)
            if not matched_toks:
                continue
            try:
                native_pls = int(tx.get("value") or 0) / 1e18
            except (ValueError, TypeError):
                native_pls = 0.0
            effective_pls = max(native_pls, wpls_sent)
            pls_kind = "PLS" if native_pls >= wpls_sent else "WPLS"
            router_label = LP_ROUTERS.get(safe_addr(tx.get("to")), safe_addr(tx.get("to")))
            for tok in matched_toks:
                tags_str = "/".join(tok.get("tags") or ["TOKEN"])
                _emit({
                    "category": "watched_wallet_lp",
                    "is_warning": False,
                    "title": f"{w_label} added {tags_str} LP",
                    "token_address": tok["address"],
                    "token_name": tok.get("name") or "",
                    "token_symbol": tok.get("symbol") or "",
                    "wallet": w_addr,
                    "tx_hash": tx_h,
                    "timestamp": ts,
                    "reason": f"{router_label} ({effective_pls:,.0f} {pls_kind})",
                    "dedup_key": f"watched_lp|{tx_h}|{tok['address']}",
                })

        for tt in get_addr_tts(w_addr, tt_cache):
            ts = normalize_ts(tt.get("timestamp"))
            if not (ts and ts > LAUNCH_CONFIRM_BASELINE_TS):
                continue
            if safe_addr(tt.get("to")) != w_addr:
                continue
            sender = safe_addr(tt.get("from"))
            if not sender or sender == ZERO_ADDR or sender in watched_depth2:
                continue
            tok = tt.get("token") or {}
            if not is_fun_token_obj(tok):
                continue
            amt = parse_token_amount(tt)
            if amt < MIN_SUPPLY_HANDOFF:
                continue
            ta = safe_addr(tok)
            tx_h = str(tt.get("tx_hash") or tt.get("transaction_hash") or "").lower()
            _emit({
                "category": "watched_wallet_handoff",
                "is_warning": False,
                "title": f"Large FUN handoff ({amt:,.0f}) to {w_label}",
                "token_address": ta,
                "token_name": tok.get("name") or "",
                "token_symbol": tok.get("symbol") or "FUN",
                "wallet": w_addr,
                "sender": sender,
                "tx_hash": tx_h,
                "timestamp": ts,
                "reason": f"{short_addr(sender)} sent {amt:,.0f} {tok.get('symbol') or 'FUN'} to {w_label}",
                "dedup_key": f"watched_handoff|{tx_h}|{ta}",
            })

    if not update_cache_only:
        for alert in emitted:
            reported_launch_alerts[alert["dedup_key"]] = {
                "reported_at": now_iso,
                "category": alert["category"],
                "title": alert["title"],
                "token_address": alert.get("token_address"),
                "wallet": alert.get("wallet"),
                "tx_hash": alert.get("tx_hash"),
                "timestamp": alert.get("timestamp"),
                "reason": alert.get("reason"),
            }
        if newest_v3_tx:
            state["last_v3_lp_tx"] = newest_v3_tx

    return emitted


def run_scan(state, update_cache_only=False, high_signal_only=True, mark_seen_mode=False):
    tx_cache = {}
    itx_cache = {}
    tt_cache = {}
    tx_tt_cache = {}
    pcash_cache = {}
    trace_memo = {}
    token_cache = state.setdefault("token_cache", {})
    if "reported_tokens" not in state:
        state["reported_tokens"] = dict(state.pop("reported_zkx_tokens", {}))
    else:
        state.pop("reported_zkx_tokens", None)
    reported_tokens = state.setdefault("reported_tokens", {})
    reported_creations = state.setdefault("reported_wallet_creations", {})
    state.setdefault("reported_launch_alerts", {})
    watermarks = state.setdefault("wallet_watermarks", {})
    child_eoas = state.setdefault("child_eoas", {})
    known_spam_deployers = state.setdefault("known_spam_deployers", {})
    tracked_pcash_deployers = _seed_tracked_pcash_deployers(state)

    # --- Check 1: Check B (all new ZKX/FUN tokens anywhere on PulseChain) ---
    candidates, scan_stats = gather_token_candidates(state)

    to_fetch = [c for low, c in candidates.items() if low not in token_cache or c.get("pre_meta")]
    if to_fetch:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for meta in ex.map(fetch_token_creation_meta, to_fetch):
                key = (meta.get("address") or "").lower()
                if key:
                    token_cache[key] = meta

    new_tokens = []
    seen_tokens_map = {}
    for low in sorted(candidates.keys()):
        meta = token_cache.get(low) or {}
        ts = normalize_ts(meta.get("timestamp"))
        if ts and ts > TOKEN_BASELINE_TS and low not in reported_tokens:
            record = dict(meta)
            record["sources"] = candidates[low].get("sources", [])
            record["matched_tokens"] = candidates[low].get("matched_tokens", [])
            new_tokens.append(record)
            seen_tokens_map[low] = record

    # Sort newest first
    new_tokens.sort(key=lambda r: r.get("timestamp") or "", reverse=True)

    # Trace deployer up to 3 hops + check all 24 PulseChain Cash pools (memoized per unique deployer)
    for rec in new_tokens:
        dep_low = (rec.get("deployer") or "").lower()
        if dep_low not in trace_memo:
            trace_memo[dep_low] = trace_deployer(
                rec.get("deployer"), child_eoas, tx_cache, itx_cache, tt_cache, pcash_cache
            )
        rec["trace"] = trace_memo[dep_low]

    # Classify high-signal vs spam/low-signal
    batch_counts = collections.Counter(
        (rec.get("deployer") or "").lower() for rec in new_tokens if rec.get("deployer")
    )
    hist_counts = collections.Counter(
        (meta.get("deployer") or "").lower()
        for meta in token_cache.values()
        if meta.get("deployer") and (meta.get("timestamp") or "") > TOKEN_BASELINE_TS
    )

    alert_tokens = []
    suppressed_tokens = []
    for rec in new_tokens:
        is_hs, reason = classify_token_signal(rec, known_spam_deployers, batch_counts, hist_counts)
        rec["high_signal"] = is_hs
        rec["signal_reason"] = reason
        if is_hs or not high_signal_only:
            alert_tokens.append(rec)
        else:
            suppressed_tokens.append(rec)

    # --- Check 2: Superset (any new token/contract creation from watched wallets + child EOAs) ---
    new_wallet_creations = []
    discovered_children = {}
    new_watermarks = {}
    first_page_cache = {}

    prefetch_addrs = [
        a
        for a in list(WATCHED_WALLETS.keys())
        + [ca for ca, ci in child_eoas.items() if ci.get("depth", 1) <= 2]
        if a not in tx_cache
    ]
    if prefetch_addrs:
        def _prefetch_wallet(w_addr):
            try:
                data = api_get(f"/addresses/{w_addr}/transactions") or {}
            except Exception:
                data = {}
            return w_addr, (data.get("items") or []), data.get("next_page_params")

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            for w_addr, items, npp in ex.map(_prefetch_wallet, dict.fromkeys(prefetch_addrs)):
                first_page_cache[w_addr] = (items, npp)
                tx_cache[w_addr] = items

    for addr, meta in WATCHED_WALLETS.items():
        found, newest_tx = scan_wallet_for_creations(
            addr=addr,
            label=meta["label"],
            baseline_tx=meta["baseline_tx"],
            baseline_ts=meta["baseline_ts"],
            watermark_tx=watermarks.get(addr),
            depth=0,
            child_map=child_eoas,
            new_children=discovered_children,
            seen_zkx_tokens=seen_tokens_map,
            reported_creations=reported_creations,
            tx_cache=tx_cache,
            first_page_cache=first_page_cache,
        )
        new_wallet_creations.extend(found)
        if newest_tx:
            new_watermarks[addr] = newest_tx

    # Check existing + newly discovered child EOAs (up to depth 2)
    combined_children = dict(child_eoas)
    combined_children.update(discovered_children)
    depth2_children = {}
    for c_addr, c_info in list(combined_children.items()):
        c_depth = c_info.get("depth", 1)
        if c_depth > 2:
            continue
        c_label = f"Child EOA (depth {c_depth}, funded by {c_info.get('parent_label', short_addr(c_info.get('parent')))})"
        found, newest_tx = scan_wallet_for_creations(
            addr=c_addr,
            label=c_label,
            baseline_tx=c_info.get("funding_tx", ""),
            baseline_ts=c_info.get("funding_ts", ""),
            watermark_tx=watermarks.get(c_addr),
            depth=c_depth,
            child_map=combined_children,
            new_children=depth2_children,
            seen_zkx_tokens=seen_tokens_map,
            reported_creations=reported_creations,
            tx_cache=tx_cache,
            first_page_cache=first_page_cache,
        )
        new_wallet_creations.extend(found)
        if newest_tx:
            new_watermarks[c_addr] = newest_tx

    # Also check newly discovered depth-2 children for creations
    for c_addr, c_info in depth2_children.items():
        c_label = f"Child EOA (depth 2, funded by {c_info.get('parent_label', short_addr(c_info.get('parent')))})"
        found, newest_tx = scan_wallet_for_creations(
            addr=c_addr,
            label=c_label,
            baseline_tx=c_info.get("funding_tx", ""),
            baseline_ts=c_info.get("funding_ts", ""),
            watermark_tx=watermarks.get(c_addr),
            depth=2,
            child_map=combined_children,
            new_children={},
            seen_zkx_tokens=seen_tokens_map,
            reported_creations=reported_creations,
            tx_cache=tx_cache,
            first_page_cache=first_page_cache,
        )
        new_wallet_creations.extend(found)
        if newest_tx:
            new_watermarks[c_addr] = newest_tx

    # --- Check 3: High-certainty launch confirmations (L1-L5, bypasses spam suppression) ---
    all_children = dict(combined_children)
    all_children.update(depth2_children)
    launch_alerts = run_launch_confirmation_checks(
        state=state,
        new_tokens=new_tokens,
        combined_children=all_children,
        tx_cache=tx_cache,
        itx_cache=itx_cache,
        tt_cache=tt_cache,
        tx_tt_cache=tx_tt_cache,
        pcash_cache=pcash_cache,
        watermarks=watermarks,
        new_watermarks=new_watermarks,
        update_cache_only=update_cache_only,
    )

    summary = {
        "candidates_total": len(candidates),
        "token_cache_size": len(token_cache),
        "new_count": len(new_tokens),
        "high_signal_count": len(alert_tokens),
        "suppressed_count": len(suppressed_tokens),
        "wallet_creations_count": len(new_wallet_creations),
        "launch_alerts_count": len(launch_alerts),
        "tracked_pcash_deployers_total": len(tracked_pcash_deployers),
        "children_tracked_existing": len(child_eoas),
        "children_discovered_this_run": len(discovered_children) + len(depth2_children),
        "scan_stats": scan_stats,
        "new_watermarks": new_watermarks,
        "discovered_children": {**discovered_children, **depth2_children},
        "high_signal_only": high_signal_only,
    }

    if not update_cache_only:
        child_eoas.update(discovered_children)
        child_eoas.update(depth2_children)
        watermarks.update(new_watermarks)
        if scan_stats.get("newest_factory_tx"):
            state["last_factory_tx"] = scan_stats["newest_factory_tx"]
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        # Record ALL discovered post-baseline ZKX/FUN tokens so low-signal spam is never re-traced
        for rec in new_tokens:
            key = (rec.get("address") or "").lower()
            if key:
                reported_tokens[key] = {
                    "reported_at": now_iso,
                    "name": rec.get("name"),
                    "symbol": rec.get("symbol"),
                    "matched_tokens": rec.get("matched_tokens", []),
                    "timestamp": rec.get("timestamp"),
                    "creation_tx": rec.get("creation_tx"),
                    "deployer": rec.get("deployer"),
                    "high_signal": bool(rec.get("high_signal")),
                    "signal_reason": rec.get("signal_reason"),
                }

        # Update spammer suppression list
        if mark_seen_mode:
            for rec in new_tokens:
                dep = (rec.get("deployer") or "").lower()
                trace = rec.get("trace") or {}
                if dep and trace.get("hop_order") is None:
                    known_spam_deployers[dep] = {
                        "added_at": now_iso,
                        "reason": "baseline ZKX/FUN spam/copycat flood",
                        "count": max(batch_counts.get(dep, 0), hist_counts.get(dep, 0)),
                    }
        else:
            for rec in suppressed_tokens:
                dep = (rec.get("deployer") or "").lower()
                if dep and (batch_counts.get(dep, 0) >= 2 or hist_counts.get(dep, 0) >= 2):
                    known_spam_deployers[dep] = {
                        "added_at": now_iso,
                        "reason": "repeat ZKX/FUN copycat deployer",
                        "count": max(batch_counts.get(dep, 0), hist_counts.get(dep, 0)),
                    }

        for cr in new_wallet_creations:
            tx_h = (cr.get("creation_tx") or "").lower()
            if tx_h:
                rec = {
                    "reported_at": now_iso,
                    "token_address": cr.get("token_address"),
                    "wallet_label": cr.get("wallet_label"),
                }
                if cr.get("event_type") == "factory_admin":
                    rec["event_type"] = "factory_admin"
                    rec["admin_method"] = cr.get("admin_method")
                reported_creations[tx_h] = rec

    summary["known_spam_deployers_total"] = len(known_spam_deployers)
    return alert_tokens, new_wallet_creations, launch_alerts, summary


def token_quick_links(addr):
    if addr and addr.startswith("0x") and len(addr) == 42:
        return (
            f"https://scan.pulsechain.com/token/{addr}",
            f"https://app.pulsex.com/swap?outputCurrency={addr}",
        )
    return None, None


def format_report(new_tokens, new_wallet_creations, summary, launch_alerts=None, include_stats=False):
    launch_alerts = launch_alerts or []
    wallet_token_creations = [cr for cr in new_wallet_creations if cr.get("event_type") != "factory_admin"]
    factory_admin_actions = [cr for cr in new_wallet_creations if cr.get("event_type") == "factory_admin"]
    lines = []
    suppressed = summary.get("suppressed_count", 0)
    if not new_tokens and not new_wallet_creations and not launch_alerts:
        if summary.get("high_signal_only", True):
            lines.append("No new high-signal ZKX/FUN tokens, launch confirmations, or watched-wallet token creations found.")
        else:
            lines.append("No new ZKX/FUN tokens, launch confirmations, or watched-wallet token creations found.")
        if suppressed:
            lines.append(f"(Filtered out {suppressed} low-signal / spam ZKX/FUN copycat token(s).)")
        if include_stats:
            lines.append(
                f"(ZKX/FUN candidates cached: {summary['candidates_total']}, "
                f"token_cache: {summary['token_cache_size']}, "
                f"factory txs scanned: {summary['scan_stats']['factory_txs_scanned']}, "
                f"known_spam_deployers: {summary.get('known_spam_deployers_total', 0)}, "
                f"tracked_pcash_deployers: {summary.get('tracked_pcash_deployers_total', 0)}, "
                f"child EOAs discovered silently: {summary['children_discovered_this_run']})"
            )
        return "\n".join(lines)

    label_prefix = "high-signal " if summary.get("high_signal_only", True) else ""
    header = (
        f"PulseChain Monitor Alert: {len(launch_alerts)} launch confirmation/warning(s), "
        f"{len(new_tokens)} new {label_prefix}ZKX/FUN token(s), "
        f"{len(wallet_token_creations)} watched-wallet/child token creation(s)"
    )
    if factory_admin_actions:
        header += f", {len(factory_admin_actions)} factory admin action(s)"
    lines.append(header)
    if suppressed:
        lines.append(f"(Filtered out {suppressed} low-signal / spam ZKX/FUN copycat token(s).)")
    lines.append("")

    if launch_alerts:
        lines.append("## High-Certainty Launch Confirmations & Warnings")
        for i, al in enumerate(launch_alerts, 1):
            badge = "WARNING / INVALIDATION" if al.get("is_warning") else "HIGH CERTAINTY"
            scan_url, pulsex_url = token_quick_links(al.get("token_address"))
            lines.append(f"{i}. **[{badge}] {al.get('title')}**")
            lines.append(f"   - Token CA: `{al.get('token_address') or '(unknown)'}`")
            lines.append(f"   - Wallet/Deployer: `{al.get('wallet') or '(unknown)'}`")
            lines.append(f"   - Reason: {al.get('reason') or ''}")
            lines.append(f"   - TX: `{al.get('tx_hash') or '(unknown)'}`")
            lines.append(f"   - Timestamp: `{al.get('timestamp') or ''}`")
            if scan_url:
                lines.append(f"   - PulseScan: {scan_url}")
                lines.append(f"   - PulseX: {pulsex_url}")
        lines.append("")

    if new_tokens:
        lines.append("## New ZKX / FUN Tokens (Check B)")
        for i, tok in enumerate(new_tokens, 1):
            trace = tok.get("trace") or {}
            scan_url, pulsex_url = token_quick_links(tok.get("address"))
            tag = "/".join(tok.get("matched_tokens") or ["TOKEN"])
            lines.append(f"{i}. **[{tag}] {tok.get('name') or '(no name)'}** ({tok.get('symbol') or '(no symbol)'})")
            lines.append(f"   - Token: `{tok.get('address')}`")
            lines.append(f"   - Creation TX: `{tok.get('creation_tx')}`")
            lines.append(f"   - Timestamp: `{tok.get('timestamp')}`")
            lines.append(f"   - Deployer: `{tok.get('deployer')}`")
            lines.append(f"   - Method: {tok.get('deployment_type')}")
            lines.append(f"   - Signal: {tok.get('signal_reason', 'unknown')}")
            lines.append(f"   - Relationship: {trace.get('relationship', 'unknown')}")
            if trace.get("hop_path"):
                lines.append(f"   - Path: {' | '.join(trace['hop_path'][:5])}")
            if tok.get("watched_wallet_match"):
                lines.append(f"   - Watched-wallet match: {tok['watched_wallet_match']}")
            if scan_url:
                lines.append(f"   - PulseScan: {scan_url}")
                lines.append(f"   - PulseX: {pulsex_url}")
            lines.append(f"   - Sources: {', '.join(tok.get('sources') or [])}")
        lines.append("")

    if wallet_token_creations:
        lines.append("## Watched-Wallet / Child-EOA Token & Contract Creations")
        for i, cr in enumerate(wallet_token_creations, 1):
            scan_url, pulsex_url = token_quick_links(cr.get("token_address"))
            lines.append(f"{i}. **{cr.get('name')}** ({cr.get('symbol')}) — {cr.get('wallet_label')}")
            lines.append(f"   - Token/Contract: `{cr.get('token_address')}`")
            lines.append(f"   - Creation TX: `{cr.get('creation_tx')}`")
            lines.append(f"   - Timestamp: `{cr.get('timestamp')}`")
            lines.append(f"   - Deployer: `{cr.get('deployer')}`")
            lines.append(f"   - Method: {cr.get('deployment_type')}")
            if scan_url:
                lines.append(f"   - PulseScan: {scan_url}")
                lines.append(f"   - PulseX: {pulsex_url}")
        lines.append("")

    if factory_admin_actions:
        lines.append("## Liberty Launchpad Factory Admin Actions")
        for i, act in enumerate(factory_admin_actions, 1):
            tx_h = act.get("creation_tx") or ""
            lines.append(f"{i}. **[FACTORY ADMIN] {act.get('admin_method') or act.get('name')}** — {act.get('wallet_label')}")
            lines.append(f"   - Factory Contract: `{act.get('target_contract') or act.get('token_address')}`")
            lines.append(f"   - Caller: `{act.get('deployer')}`")
            lines.append(f"   - Action: {act.get('deployment_type')}")
            lines.append(f"   - TX: `{tx_h}`")
            lines.append(f"   - Timestamp: `{act.get('timestamp')}`")
            if tx_h.startswith("0x"):
                lines.append(f"   - PulseScan TX: https://scan.pulsechain.com/tx/{tx_h}")
        lines.append("")

    if include_stats:
        lines.append(
            f"Stats: candidates={summary['candidates_total']}, "
            f"cache={summary['token_cache_size']}, "
            f"factory_txs={summary['scan_stats']['factory_txs_scanned']}, "
            f"factory_hits={summary['scan_stats']['factory_matches']}, "
            f"known_spam_deployers={summary.get('known_spam_deployers_total', 0)}, "
            f"tracked_pcash_deployers={summary.get('tracked_pcash_deployers_total', 0)}, "
            f"children_existing={summary['children_tracked_existing']}, "
            f"children_discovered={summary['children_discovered_this_run']}"
        )
    return "\n".join(lines)


def format_telegram(new_tokens, new_wallet_creations, launch_alerts=None):
    launch_alerts = launch_alerts or []
    wallet_token_creations = [cr for cr in new_wallet_creations if cr.get("event_type") != "factory_admin"]
    factory_admin_actions = [cr for cr in new_wallet_creations if cr.get("event_type") == "factory_admin"]
    parts = []
    if launch_alerts:
        parts.append(f"{len(launch_alerts)} launch confirmation/warning(s)")
    if new_tokens:
        parts.append(f"{len(new_tokens)} ZKX/FUN")
    if wallet_token_creations:
        parts.append(f"{len(wallet_token_creations)} watched-wallet creation(s)")
    if factory_admin_actions:
        parts.append(f"{len(factory_admin_actions)} factory admin action(s)")
    header = "PulseChain Alert: " + (", ".join(parts) if parts else "no events")
    lines = [header]

    # Always place launch confirmations & dump warnings FIRST so they are never truncated
    for al in launch_alerts[:10]:
        badge = "WARNING / INVALIDATION" if al.get("is_warning") else "HIGH CERTAINTY"
        scan_url, pulsex_url = token_quick_links(al.get("token_address"))
        link_block = f"\nPulseScan: {scan_url}\nPulseX: {pulsex_url}" if scan_url else ""
        lines.append(
            f"\n[{badge}] {al.get('title')}\n"
            f"CA: {al.get('token_address') or '?'}\n"
            f"Wallet: {al.get('wallet') or '?'}\n"
            f"Reason: {al.get('reason') or ''}\n"
            f"Time: {al.get('timestamp') or ''}\n"
            f"TX: {al.get('tx_hash') or ''}"
            f"{link_block}"
        )

    for tok in new_tokens[:10]:
        trace = tok.get("trace") or {}
        scan_url, pulsex_url = token_quick_links(tok.get("address"))
        tag = "/".join(tok.get("matched_tokens") or ["TOKEN"])
        link_block = f"\nPulseScan: {scan_url}\nPulseX: {pulsex_url}" if scan_url else ""
        lines.append(
            f"\n[{tag}] {tok.get('name') or '?'} ({tok.get('symbol') or '?'})\n"
            f"Addr: {tok.get('address')}\n"
            f"Time: {tok.get('timestamp')}\n"
            f"Deployer: {tok.get('deployer')}\n"
            f"Via: {tok.get('deployment_type')}\n"
            f"Signal: {tok.get('signal_reason', 'unknown')}\n"
            f"Rel: {trace.get('relationship', 'unknown')}"
            f"{link_block}"
        )
    for act in factory_admin_actions[:10]:
        tx_h = act.get("creation_tx") or ""
        tx_link = f"\nPulseScan TX: https://scan.pulsechain.com/tx/{tx_h}" if tx_h.startswith("0x") else ""
        lines.append(
            f"\n[FACTORY ADMIN] {act.get('admin_method') or act.get('name')}\n"
            f"Wallet: {act.get('wallet_label')}\n"
            f"Contract: {act.get('target_contract') or act.get('token_address')}\n"
            f"Action: {act.get('deployment_type')}\n"
            f"Time: {act.get('timestamp')}\n"
            f"TX: {tx_h}"
            f"{tx_link}"
        )
    for cr in wallet_token_creations[:10]:
        scan_url, pulsex_url = token_quick_links(cr.get("token_address"))
        link_block = f"\nPulseScan: {scan_url}\nPulseX: {pulsex_url}" if scan_url else ""
        lines.append(
            f"\n[WATCHED] {cr.get('name')} ({cr.get('symbol')})\n"
            f"Wallet: {cr.get('wallet_label')}\n"
            f"Addr: {cr.get('token_address')}\n"
            f"Time: {cr.get('timestamp')}\n"
            f"TX: {cr.get('creation_tx')}"
            f"{link_block}"
        )
    return "\n".join(lines)


def send_gmail(to_addr, subject, body_md):
    if not shutil.which("gmail"):
        return ("not_configured", "gmail CLI not installed")
    try:
        proc = subprocess.run(
            ["gmail", "mutate", "send", "--to", to_addr, "--subject", subject, "--md", "--body", body_md],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as e:
        return ("error", str(e))

    combined = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode == 0:
        return ("sent", combined)

    low = combined.lower()
    if "agy_unattended" in low or "unattended" in low:
        try:
            dproc = subprocess.run(
                ["gmail", "mutate", "create-draft", "--to", to_addr, "--subject", subject, "--md", "--body", body_md],
                capture_output=True,
                text=True,
                timeout=30,
            )
            d_out = (dproc.stdout + "\n" + dproc.stderr).strip()
            if dproc.returncode == 0:
                return ("draft_fallback", d_out)
            return ("error", f"send blocked ({combined}); draft failed ({d_out})")
        except Exception as e:
            return ("error", f"send blocked ({combined}); draft error ({e})")

    if "403" in low or "insufficient" in low or "scope" in low:
        return ("readonly_error", combined)

    return ("error", combined)


def get_telegram_token():
    tok = (
        os.environ.get("TELEGRAM_BOT_TOKEN_RAW")
        or os.environ.get("TELEGRAM_BOT_TOKEN")
        or ""
    ).strip()
    if tok.startswith("bot") and ":" in tok and tok[3:].split(":", 1)[0].isdigit():
        tok = tok[3:]
    return tok


def discover_telegram_chat_id(token):
    url = f"https://api.telegram.org/bot{token}/getUpdates"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not data.get("ok"):
        raise RuntimeError(f"getUpdates failed: {data}")
    results = data.get("result") or []
    for upd in reversed(results):
        msg = upd.get("message") or upd.get("edited_message") or upd.get("channel_post") or {}
        chat = msg.get("chat") or {}
        if chat.get("id") is not None:
            return str(chat["id"])
    return None


def send_telegram(text, chat_id=None):
    token = get_telegram_token()
    if not token:
        return ("not_configured", "TELEGRAM_BOT_TOKEN_RAW / TELEGRAM_BOT_TOKEN not set")

    config = load_json(CONFIG_PATH, {})
    target_chat = chat_id or os.environ.get("TELEGRAM_CHAT_ID") or config.get("telegram_chat_id")
    if not target_chat:
        return ("not_configured", "telegram_chat_id not set in config or TELEGRAM_CHAT_ID")

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": str(target_chat),
            "text": text[:4000],
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            if body.get("ok"):
                return ("sent", f"message_id={body.get('result', {}).get('message_id')}")
            return ("error", json.dumps(body))
    except urllib.error.HTTPError as e:
        return ("error", f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')}")
    except Exception as e:
        return ("error", str(e))


def run_self_test():
    """Run 10 offline unit tests with mocked api_get (zero network or state-file writes)."""
    global api_get
    orig_api_get = api_get

    def _tt(tok_addr, name, symbol, frm, to, amount_whole, tx_h, ts, decimals=18, from_is_contract=False):
        return {
            "token": {"address": tok_addr, "name": name, "symbol": symbol},
            "from": {"hash": frm, "is_contract": from_is_contract},
            "to": {"hash": to, "is_contract": False},
            "total": {"value": str(int(amount_whole * (10 ** decimals))), "decimals": str(decimals)},
            "tx_hash": tx_h,
            "timestamp": ts,
        }

    def _make_mock(routes):
        def _mock(path, params=None, retries=3):
            if callable(routes):
                return routes(path, params)
            val = routes.get(path)
            if callable(val):
                return val(params)
            return json.loads(json.dumps(val)) if val is not None else {"items": []}
        return _mock

    passed = 0
    try:
        # 1. PNS-style PCash deployer already in known_spam_deployers + token in reported_tokens adds 7.09M PLS LP
        dep1 = "0xbe5387a643a52ef8761808460af64cc6ceefae95"
        tok1 = "0x1111111111111111111111111111111111111111"
        tx1 = "0xaaaa000000000000000000000000000000000000000000000000000000000001"
        state1 = json.loads(json.dumps(DEFAULT_STATE))
        state1["known_spam_deployers"][dep1] = {"reason": "repeat copycat", "count": 67}
        state1["reported_tokens"][tok1] = {"name": "FUN", "symbol": "FUN"}
        _seed_tracked_pcash_deployers(state1)
        api_get = _make_mock({
            f"/addresses/{dep1}/transactions": {"items": [{
                "hash": tx1,
                "timestamp": "2026-12-31T01:00:00Z",
                "from": {"hash": dep1, "is_contract": False},
                "to": {"hash": "0x165c3410fc91ef562c50559f7d2289febed552d9", "is_contract": True, "name": "PulseXRouter02"},
                "method": "addLiquidityETH",
                "raw_input": "0xf305d719" + "0" * 64,
                "value": str(int(7_090_000 * 10**18)),
                "token_transfers": [_tt(tok1, "Liberty Fun", "FUN", dep1, "0x9999999999999999999999999999999999999999", 700_000_000, tx1, "2026-12-31T01:00:00Z")],
            }]},
        })
        alerts1 = run_launch_confirmation_checks(state1, [], {}, {}, {}, {}, {}, {}, {}, {})
        assert len(alerts1) == 1 and alerts1[0]["category"] == "pcash_deployer_lp", f"Test 1 failed: {alerts1}"
        tg1 = format_telegram([], [], alerts1)
        assert tok1 in tg1 and "scan.pulsechain.com/token/" + tok1 in tg1 and "app.pulsex.com/swap?outputCurrency=" + tok1 in tg1, f"Test 1 TG failed: {tg1}"
        passed += 1

        # 2. Bare PCash-funded $FUN creation (no LP/handoff) -> 0 Telegram alerts + auto-added to tracked_pcash_deployers
        dep2 = "0x2222222222222222222222222222222222222222"
        tok2 = "0x2222222222222222222222222222222222222200"
        state2 = json.loads(json.dumps(DEFAULT_STATE))
        _seed_tracked_pcash_deployers(state2)
        api_get = _make_mock({
            f"/addresses/{dep2}/internal-transactions": {"items": [{
                "from": {"hash": "0x1f84befbf777fc0e106a51f2947cf09b6834474f"},
                "to": {"hash": dep2},
                "value": str(int(995_000 * 10**18)),
                "timestamp": "2026-12-31T00:01:00Z",
                "transaction_hash": "0xbbbb0001",
            }]},
            f"/addresses/{dep2}/transactions": {"items": []},
            f"/addresses/{dep2}/token-transfers": {"items": []},
        })
        tr2 = trace_deployer(dep2, {}, {}, {}, {}, {})
        assert tr2["is_pcash_funded"] is True, f"Test 2 trace failed: {tr2}"
        rec2 = {"address": tok2, "name": "FakeFun", "symbol": "FUN", "deployer": dep2, "matched_tokens": ["FUN"], "timestamp": "2026-12-31T00:05:00Z", "trace": tr2}
        hs2, reason2 = classify_token_signal(rec2, {}, collections.Counter({dep2: 1}), collections.Counter({dep2: 1}))
        assert hs2 is False and "PCash-funded FUN tracked" in reason2, f"Test 2 classify failed: {hs2} {reason2}"
        alerts2 = run_launch_confirmation_checks(state2, [rec2], {}, {}, {}, {}, {}, {}, {}, {})
        assert alerts2 == [] and dep2 in state2["tracked_pcash_deployers"], f"Test 2 alerts/state failed: {alerts2} {dep2 in state2['tracked_pcash_deployers']}"
        passed += 1

        # 3. Delayed +4h scrolled-off-factory LP add (2.5M PLS) AND non-PCash EOA 700M FUN handoff to tracked PCash deployer
        tok3a = "0x3333333333333333333333333333333333333301"
        tok3b = "0x3333333333333333333333333333333333333302"
        tx3a = "0xcccc000000000000000000000000000000000000000000000000000000000001"
        tx3b = "0xcccc000000000000000000000000000000000000000000000000000000000002"
        twin3 = "0x3333333333333333333333333333333333333399"
        api_get = _make_mock({
            f"/addresses/{dep2}/transactions": {"items": [{
                "hash": tx3a,
                "timestamp": "2026-12-31T04:05:00Z",
                "from": {"hash": dep2, "is_contract": False},
                "to": {"hash": "0x165c3410fc91ef562c50559f7d2289febed552d9", "is_contract": True},
                "method": "addLiquidityETH",
                "raw_input": "0xf305d719" + "0" * 64,
                "value": str(int(2_500_000 * 10**18)),
                "token_transfers": [_tt(tok3a, "Delayed FUN", "FUN", dep2, "0x8888888888888888888888888888888888888888", 600_000_000, tx3a, "2026-12-31T04:05:00Z")],
            }]},
            f"/addresses/{dep2}/token-transfers": {"items": [
                _tt(tok3b, "Twin FUN", "FUN", twin3, dep2, 700_000_000, tx3b, "2026-12-31T04:10:00Z", from_is_contract=False),
            ]},
        })
        alerts3 = run_launch_confirmation_checks(state2, [], {}, {}, {}, {}, {}, {}, {}, {})
        cats3 = {a["category"] for a in alerts3}
        assert cats3 == {"pcash_deployer_lp", "pcash_twin_handoff"}, f"Test 3 failed: {alerts3}"
        passed += 1

        # 4. 0xC941a96e... selling #08 on PiteasRouter -> dump warning; handing 800M #08 to 0xbe5387a6... -> handoff alert
        tx4_dump = "0xdddd000000000000000000000000000000000000000000000000000000000001"
        tx4_ho = "0xdddd000000000000000000000000000000000000000000000000000000000002"
        state4 = json.loads(json.dumps(DEFAULT_STATE))
        _seed_tracked_pcash_deployers(state4)
        api_get = _make_mock({
            f"/addresses/{SUSPECT_C941_ADDR}/transactions": {"items": [
                {
                    "hash": tx4_dump,
                    "timestamp": "2026-12-31T02:00:00Z",
                    "from": {"hash": SUSPECT_C941_ADDR, "is_contract": False},
                    "to": {"hash": PITEAS_ROUTER, "is_contract": True, "name": "PiteasRouter"},
                    "method": "swap",
                    "raw_input": "0x12345678",
                    "value": "0",
                    "token_transfers": [_tt(FUN_08_TOKEN, "FUN", "FUN", SUSPECT_C941_ADDR, PITEAS_ROUTER, 50_000_000, tx4_dump, "2026-12-31T02:00:00Z")],
                },
                {
                    "hash": tx4_ho,
                    "timestamp": "2026-12-31T01:55:00Z",
                    "from": {"hash": SUSPECT_C941_ADDR, "is_contract": False},
                    "to": {"hash": FUN_08_TOKEN, "is_contract": True},
                    "method": "transfer",
                    "raw_input": "0xa9059cbb",
                    "value": "0",
                    "token_transfers": [_tt(FUN_08_TOKEN, "FUN", "FUN", SUSPECT_C941_ADDR, SUSPECT_BE53_ADDR, 800_000_000, tx4_ho, "2026-12-31T01:55:00Z")],
                },
            ]},
        })
        alerts4 = run_launch_confirmation_checks(state4, [], {}, {}, {}, {}, {}, {}, {}, {})
        cats4 = {a["category"] for a in alerts4}
        assert "suspect_twin_dump_warning" in cats4 and "suspect_twin_handoff" in cats4, f"Test 4 failed: {alerts4}"
        assert any(a["is_warning"] for a in alerts4 if a["category"] == "suspect_twin_dump_warning")
        passed += 1

        # 5. Liberty V3 PositionManager multicall (5M PLS native AND 2M WPLS) by PCash wallet alerts; unlinked wallet silent
        v3_pcash = "0x5555555555555555555555555555555555555501"
        v3_unlinked = "0x5555555555555555555555555555555555555502"
        tok5a = "0x55555555555555555555555555555555555555a1"
        tok5b = "0x55555555555555555555555555555555555555a2"
        tok5c = "0x55555555555555555555555555555555555555a3"
        state5 = json.loads(json.dumps(DEFAULT_STATE))
        _seed_tracked_pcash_deployers(state5)
        api_get = _make_mock({
            f"/addresses/{LIBERTY_V3_POS_MANAGER}/transactions": {"items": [
                {
                    "hash": "0xeeee0001", "timestamp": "2026-12-31T03:00:00Z",
                    "from": {"hash": v3_pcash}, "to": {"hash": LIBERTY_V3_POS_MANAGER},
                    "method": "multicall", "raw_input": "0xac9650d8", "value": str(int(5_000_000 * 10**18)),
                    "token_transfers": [_tt(tok5a, "FUN", "FUN", v3_pcash, LIBERTY_V3_POS_MANAGER, 100_000_000, "0xeeee0001", "2026-12-31T03:00:00Z")],
                },
                {
                    "hash": "0xeeee0002", "timestamp": "2026-12-31T02:59:00Z",
                    "from": {"hash": v3_pcash}, "to": {"hash": LIBERTY_V3_POS_MANAGER},
                    "method": "multicall", "raw_input": "0xac9650d8", "value": "0",
                    "token_transfers": [
                        _tt(tok5b, "FUN", "FUN", v3_pcash, LIBERTY_V3_POS_MANAGER, 100_000_000, "0xeeee0002", "2026-12-31T02:59:00Z"),
                        _tt(WPLS_TOKEN, "Wrapped Pulse", "WPLS", v3_pcash, LIBERTY_V3_POS_MANAGER, 2_000_000, "0xeeee0002", "2026-12-31T02:59:00Z"),
                    ],
                },
                {
                    "hash": "0xeeee0003", "timestamp": "2026-12-31T02:58:00Z",
                    "from": {"hash": v3_unlinked}, "to": {"hash": LIBERTY_V3_POS_MANAGER},
                    "method": "multicall", "raw_input": "0xac9650d8", "value": str(int(5_000_000 * 10**18)),
                    "token_transfers": [_tt(tok5c, "FUN", "FUN", v3_unlinked, LIBERTY_V3_POS_MANAGER, 100_000_000, "0xeeee0003", "2026-12-31T02:58:00Z")],
                },
            ]},
            f"/addresses/{v3_pcash}/internal-transactions": {"items": [{
                "from": {"hash": "0x6aafe506aba3b25f0acd936c4dd9e9184d3ebb27"},
                "to": {"hash": v3_pcash}, "value": str(int(9_950_000 * 10**18)),
                "timestamp": "2026-12-30T12:00:00Z",
            }]},
        })
        alerts5 = run_launch_confirmation_checks(state5, [], {}, {}, {}, {}, {}, {}, {}, {})
        assert len(alerts5) == 2 and {a["token_address"] for a in alerts5} == {tok5a, tok5b}, f"Test 5 failed: {alerts5}"
        passed += 1

        # 6. 100k PCOCK pool 2x99.5k PCOCK withdrawal + 700M FUN handoff to deployer
        twin6 = "0x6666666666666666666666666666666666666601"
        dep6 = "0x6666666666666666666666666666666666666602"
        tok6 = "0x66666666666666666666666666666666666666a1"
        state6 = json.loads(json.dumps(DEFAULT_STATE))
        _seed_tracked_pcash_deployers(state6)
        state6["token_cache"][tok6] = {"address": tok6, "deployer": dep6}
        api_get = _make_mock({
            f"/addresses/{PCASH_PCOCK_100K}/token-transfers": {"items": [
                _tt("0xc10a4ed9b4042222d69ff0b374eddd47ed90fc1f", "PCOCK", "PCOCK", PCASH_PCOCK_100K, twin6, 99_500, "0xffff0001", "2026-12-31T05:00:00Z"),
                _tt("0xc10a4ed9b4042222d69ff0b374eddd47ed90fc1f", "PCOCK", "PCOCK", PCASH_PCOCK_100K, twin6, 99_500, "0xffff0002", "2026-12-31T05:01:00Z"),
            ]},
            f"/addresses/{twin6}/token-transfers": {"items": [
                _tt(tok6, "Liberty Fun", "FUN", twin6, dep6, 700_000_000, "0xffff0003", "2026-12-31T05:05:00Z"),
            ]},
        })
        alerts6 = run_launch_confirmation_checks(state6, [], {}, {}, {}, {}, {}, {}, {}, {})
        assert len(alerts6) == 1 and alerts6[0]["category"] == "pcock_100k_twin_handoff" and alerts6[0]["token_address"] == tok6, f"Test 6 failed: {alerts6}"
        passed += 1

        # 7. Unsolicited 10,000 FUN dust to watched wallet 0x775160... -> 0 alerts
        w7 = "0x775160b6462c3e2e83cfffaa75f4c701a9b9cea9"
        state7 = json.loads(json.dumps(DEFAULT_STATE))
        _seed_tracked_pcash_deployers(state7)
        api_get = _make_mock({
            f"/addresses/{w7}/token-transfers": {"items": [
                _tt("0x77777777777777777777777777777777777777a1", "Dust FUN", "FUN", "0x7777777777777777777777777777777777777799", w7, 10_000, "0x1234", "2026-12-31T06:00:00Z"),
            ]},
        })
        alerts7 = run_launch_confirmation_checks(state7, [], {}, {}, {}, {}, {}, {}, {}, {})
        assert alerts7 == [], f"Test 7 failed: {alerts7}"
        passed += 1

        # 8. Regression: watched-wallet EOA link still alerts immediately; repeat unlinked copycat suppressed
        hs8a, _ = classify_token_signal(
            {"deployer": "0x8888", "matched_tokens": ["FUN"], "trace": {"hop_order": 1, "relationship": "1st-order EOA link to Liberty DEX deployer"}},
            {"0x8888": {"reason": "spam"}}, collections.Counter({"0x8888": 5}), collections.Counter({"0x8888": 5}),
        )
        hs8b, _ = classify_token_signal(
            {"deployer": "0x9999", "matched_tokens": ["ZKX"], "trace": {"hop_order": None, "bridge_hits": [], "hop1_mixer_hits": []}},
            {}, collections.Counter({"0x9999": 3}), collections.Counter({"0x9999": 3}),
        )
        assert hs8a is True and hs8b is False, f"Test 8 failed: hs8a={hs8a}, hs8b={hs8b}"
        passed += 1

        # 9. Non-creation Launchpad Factory calls (decoded pause() and undecoded unpause()) -> factory_admin actions
        w9 = "0xdf4cdb4d01df387cce9682e765dca1412e1b6301"
        tx9_pause = "0x9999000000000000000000000000000000000000000000000000000000000001"
        tx9_unpause = "0x9999000000000000000000000000000000000000000000000000000000000002"
        api_get = _make_mock({
            f"/addresses/{w9}/transactions": {"items": [
                {
                    "hash": tx9_pause,
                    "timestamp": "2027-01-01T03:50:35Z",
                    "from": {"hash": w9, "is_contract": False},
                    "to": {"hash": LAUNCHPAD_FACTORY, "is_contract": True},
                    "tx_types": ["contract_call"],
                    "method": "pause",
                    "raw_input": "0x8456cb59",
                    "value": "0",
                },
                {
                    "hash": tx9_unpause,
                    "timestamp": "2027-01-01T03:55:00Z",
                    "from": {"hash": w9, "is_contract": False},
                    "to": {"hash": LAUNCHPAD_FACTORY, "is_contract": True},
                    "tx_types": ["contract_call"],
                    "method": "",
                    "raw_input": "0x3f4ba83a",
                    "value": "0",
                },
            ]},
            f"/transactions/{tx9_pause}": {
                "decoded_input": {"method_call": "pause()"},
                "method": "pause",
                "raw_input": "0x8456cb59",
                "token_transfers": [],
            },
            f"/transactions/{tx9_unpause}": {
                "decoded_input": None,
                "method": "",
                "raw_input": "0x3f4ba83a",
                "token_transfers": [],
            },
        })
        found9, _ = scan_wallet_for_creations(
            w9, "Liberty Launchpad Factory Deployer", "", "2027-01-01T00:00:00Z", "", 0, {}, {}, {}, {}, {}
        )
        assert len(found9) == 2, f"Test 9 count failed: {found9}"
        assert all(ev.get("event_type") == "factory_admin" for ev in found9), f"Test 9 event_type failed: {found9}"
        assert [ev.get("admin_method") for ev in found9] == ["pause()", "unpause()"], f"Test 9 methods failed: {found9}"
        for ev in found9:
            vals = [str(v) for v in ev.values()]
            assert "(unknown)" not in vals and "(contract creation / check tx)" not in vals, f"Test 9 bad placeholders: {ev}"
        rep9 = format_report([], found9, {"high_signal_only": True, "suppressed_count": 0})
        assert "## Liberty Launchpad Factory Admin Actions" in rep9, f"Test 9 report header missing: {rep9}"
        assert "[FACTORY ADMIN]" in rep9 and "scan.pulsechain.com/tx/" in rep9 and "factory admin action(s)" in rep9, f"Test 9 report content failed: {rep9}"
        assert "app.pulsex.com/swap" not in rep9 and "Watched-Wallet / Child-EOA Token & Contract Creations" not in rep9, f"Test 9 report leak: {rep9}"
        tg9 = format_telegram([], found9)
        assert "[FACTORY ADMIN]" in tg9 and "factory admin action(s)" in tg9 and "scan.pulsechain.com/tx/" in tg9, f"Test 9 TG failed: {tg9}"
        assert "app.pulsex.com/swap" not in tg9 and "[WATCHED]" not in tg9, f"Test 9 TG leak: {tg9}"
        passed += 1

        # 10. Regression: actual 0x209edd3b factory token creation stays a creation with token/PulseX links
        tx10 = "0x1010000000000000000000000000000000000000000000000000000000000001"
        tok10 = "0x1010101010101010101010101010101010101010"
        api_get = _make_mock({
            f"/addresses/{w9}/transactions": {"items": [{
                "hash": tx10,
                "timestamp": "2027-01-01T04:00:00Z",
                "from": {"hash": w9, "is_contract": False},
                "to": {"hash": LAUNCHPAD_FACTORY, "is_contract": True},
                "tx_types": ["contract_call", "token_transfer"],
                "method": LAUNCHPAD_METHOD,
                "raw_input": LAUNCHPAD_METHOD + "0" * 64,
                "value": "0",
            }]},
            f"/transactions/{tx10}": {
                "token_transfers": [
                    {**_tt(tok10, "Launch FUN", "LFUN", ZERO_ADDR, w9, 1_000_000, tx10, "2027-01-01T04:00:00Z"), "type": "token_minting"}
                ],
            },
        })
        found10, _ = scan_wallet_for_creations(
            w9, "Liberty Launchpad Factory Deployer", "", "2027-01-01T00:00:00Z", "", 0, {}, {}, {}, {}, {}
        )
        assert len(found10) == 1 and found10[0]["event_type"] == "creation" and found10[0]["token_address"].lower() == tok10, f"Test 10 failed: {found10}"
        tg10 = format_telegram([], found10)
        assert "[WATCHED]" in tg10 and f"scan.pulsechain.com/token/{tok10}" in tg10 and f"app.pulsex.com/swap?outputCurrency={tok10}" in tg10, f"Test 10 TG failed: {tg10}"
        passed += 1

        print(f"SELF-TEST PASSED: {passed}/10 assertions OK (PCash contracts registered: {len(PCASH_CONTRACTS)}, watched wallets: {len(WATCHED_WALLETS)}).")
        return 0
    finally:
        api_get = orig_api_get


def main():
    parser = argparse.ArgumentParser(description="PulseChain New-Token Monitor")
    parser.add_argument("--check", action="store_true", help="Run full check and notify on new high-signal items")
    parser.add_argument("--all-signals", action="store_true", help="Bypass high-signal filter and include all new ZKX/FUN tokens")
    parser.add_argument("--dry-run", action="store_true", help="Scan and cache token metadata only; do not alert or advance watermarks")
    parser.add_argument("--mark-seen", action="store_true", help="Mark all currently found post-baseline items and deployers as seen without alerting")
    parser.add_argument("--no-notify", action="store_true", help="Do not send Gmail or Telegram alerts")
    parser.add_argument("--test-gmail", metavar="EMAIL", help="Send a test notification via Gmail")
    parser.add_argument("--test-telegram", action="store_true", help="Discover chat ID if needed and send a test Telegram alert")
    parser.add_argument("--chat-id", help="Explicit Telegram chat ID to save and use with --test-telegram")
    parser.add_argument("--self-test", action="store_true", help="Run offline mocked unit tests and exit")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    high_signal_only = not args.all_signals
    watched_count = len(WATCHED_WALLETS)

    if args.test_gmail:
        body = (
            "# [TEST] PulseChain New-Token Monitor\n\n"
            "Your cloud PulseChain monitor successfully sent this test notification.\n\n"
            "- **Scope:** High-signal new ZKX/FUN tokens (watched wallets, 1st-3rd-order EOA links, bridge/router, or fresh ZKX hop-1 mixer/PCash links; bare FUN copycat spam suppressed), "
            "high-certainty launch confirmations (all 24 PulseChain Cash pools, >= 1M PLS LP adds on PulseX/Liberty V3, >= 500M FUN twin handoffs, 100k PCOCK twin check, 0xC941 #08 handoff/dump warning), "
            f"+ any new token/contract creations from the {watched_count} watched wallets and their newly funded child EOAs.\n"
            "- **Noise filter:** Plain PLS transfers / wallet funding and bare PCash FUN spam do **not** trigger alerts.\n"
            "- **Schedule:** Running on GitHub Actions."
        )
        status, detail = send_gmail(args.test_gmail, "[TEST] PulseChain New-Token Monitor", body)
        print(f"GMAIL_STATUS: {status}")
        print(f"GMAIL_DETAIL: {detail}")
        sys.exit(0 if status in ("sent", "draft_fallback") else 1)

    if args.test_telegram:
        token = get_telegram_token()
        if not token:
            print("TELEGRAM_STATUS: not_configured")
            print("TELEGRAM_DETAIL: TELEGRAM_BOT_TOKEN_RAW / TELEGRAM_BOT_TOKEN environment variable is not set.")
            sys.exit(1)
        config = load_json(CONFIG_PATH, {})
        chat_id = args.chat_id or os.environ.get("TELEGRAM_CHAT_ID") or config.get("telegram_chat_id")
        if not chat_id:
            try:
                chat_id = discover_telegram_chat_id(token)
            except Exception as e:
                print("TELEGRAM_STATUS: error")
                print(f"TELEGRAM_DETAIL: Failed to call getUpdates: {e}")
                sys.exit(1)
            if not chat_id:
                print("TELEGRAM_STATUS: no_chat_id")
                print("TELEGRAM_DETAIL: No messages found in bot getUpdates. Send /start to your bot and try again.")
                sys.exit(1)
        if not os.environ.get("TELEGRAM_CHAT_ID"):
            config["telegram_chat_id"] = str(chat_id)
            save_json(CONFIG_PATH, config)
        msg = (
            "[TEST] PulseChain New-Token Monitor\n\n"
            "Telegram alerts are connected! You will be alerted on:\n"
            "- High-certainty FUN launch confirmations across all 24 PulseChain Cash pools (>= 1M PLS LP adds on PulseX/Liberty V3, >= 500M FUN twin handoffs, 100k PCOCK twin check, 0xC941 #08 handoff vs PiteasRouter dump warning)\n"
            "- High-signal new ZKX/FUN tokens (watched wallets, 1st-3rd order EOA links, bridge/router; bare FUN copycat spam suppressed)\n"
            f"- Any new token/contract creation from the {watched_count} watched wallets or their funded child EOAs\n"
            "(Plain PLS transfers/funding and bare PCash FUN spam are ignored. Alerts include PulseScan + PulseX links.)"
        )
        status, detail = send_telegram(msg, chat_id=chat_id)
        print(f"TELEGRAM_CHAT_ID: {chat_id}")
        print(f"TELEGRAM_STATUS: {status}")
        print(f"TELEGRAM_DETAIL: {detail}")
        sys.exit(0 if status == "sent" else 1)

    state = load_json(STATE_PATH, DEFAULT_STATE)
    config = load_json(CONFIG_PATH, {})

    if args.dry_run:
        new_tokens, new_creations, launch_alerts, summary = run_scan(
            state, update_cache_only=True, high_signal_only=high_signal_only
        )
        save_json(STATE_PATH, state)
        if args.json:
            print(json.dumps({"launch_alerts": launch_alerts, "new_tokens": new_tokens, "new_wallet_creations": new_creations, "summary": summary}, indent=2))
        else:
            print(format_report(new_tokens, new_creations, summary, launch_alerts=launch_alerts, include_stats=True))
        return

    if args.mark_seen:
        alert_tokens, new_creations, launch_alerts, summary = run_scan(
            state,
            update_cache_only=False,
            high_signal_only=high_signal_only,
            mark_seen_mode=True,
        )
        save_json(STATE_PATH, state)
        print(
            f"Marked baseline seen: {summary['new_count']} ZKX/FUN token(s) "
            f"({len(alert_tokens)} would have been high-signal), "
            f"{len(launch_alerts)} launch confirmation/warning(s), "
            f"{summary['known_spam_deployers_total']} spam/baseline deployer(s) suppressed, "
            f"{summary['tracked_pcash_deployers_total']} PCash deployer(s) tracked, "
            f"{len(new_creations)} watched-wallet creation(s), "
            f"{summary['children_discovered_this_run']} child EOA(s) tracked silently."
        )
        if new_creations:
            print("WATCHED-WALLET CREATIONS FOUND DURING MARK-SEEN:")
            print(json.dumps(new_creations, indent=2))
        return

    # Default: --check
    new_tokens, new_creations, launch_alerts, summary = run_scan(
        state, update_cache_only=False, high_signal_only=high_signal_only
    )
    save_json(STATE_PATH, state)

    report = format_report(new_tokens, new_creations, summary, launch_alerts=launch_alerts, include_stats=False)
    if args.json:
        print(json.dumps({"launch_alerts": launch_alerts, "new_tokens": new_tokens, "new_wallet_creations": new_creations, "summary": summary}, indent=2))
    else:
        print(report)

    if (new_tokens or new_creations or launch_alerts) and not args.no_notify:
        tg_status, tg_detail = send_telegram(format_telegram(new_tokens, new_creations, launch_alerts=launch_alerts))
        print(f"\nTelegram: {tg_status} ({tg_detail})")
        gmail_to = config.get("gmail_to")
        if gmail_to:
            subj = (
                f"PulseChain Alert: {len(launch_alerts)} launch confirm/warn, "
                f"{len(new_tokens)} new ZKX/FUN, "
                f"{len(new_creations)} watched-wallet token creation(s)"
            )
            gm_status, gm_detail = send_gmail(gmail_to, subj, report)
            print(f"Gmail: {gm_status} ({gm_detail})")


if __name__ == "__main__":
    main()
