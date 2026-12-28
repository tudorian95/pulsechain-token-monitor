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
}

DEFAULT_STATE = {
    "token_cache": {},
    "factory_tx_cache": {},
    "reported_tokens": {},
    "reported_wallet_creations": {},
    "wallet_watermarks": {},
    "child_eoas": {},
    "known_spam_deployers": {},
    "last_factory_tx": None,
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


def trace_deployer(deployer_addr, child_eoas, tx_cache):
    """Trace deployer up to 3 hops across EOA PLS transfers + check mixer/bridge."""
    if not deployer_addr:
        return {
            "relationship": "unrelated (no deployer address)",
            "hop_order": None,
            "hop_path": [],
            "mixer_hits": [],
            "hop1_mixer_hits": [],
            "bridge_hits": [],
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
        }

    visited = {start}
    queue = collections.deque([(start, 0, [])])
    expanded = 0
    best_match = None
    mixer_hits = []
    hop1_mixer_hits = []
    bridge_hits = []
    seen_special = set()

    def get_txs(node_addr):
        if node_addr not in tx_cache:
            try:
                data = api_get(f"/addresses/{node_addr}/transactions")
                tx_cache[node_addr] = data.get("items") or []
            except Exception:
                tx_cache[node_addr] = []
        return tx_cache[node_addr]

    while queue and expanded < MAX_TRACE_NODES:
        node, hop, path = queue.popleft()
        if hop >= MAX_TRACE_HOPS:
            continue
        expanded += 1
        txs = get_txs(node)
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

            if neighbor == MIXER_ADDR:
                key = (MIXER_ADDR, tx_h)
                if key not in seen_special:
                    seen_special.add(key)
                    hit_str = (
                        f"hop {hop + 1}: {short_addr(node)} {direction} mixer {short_addr(MIXER_ADDR)} "
                        f"({format_pls(val_raw)}, tx {short_addr(tx_h)})"
                    )
                    mixer_hits.append(hit_str)
                    if hop == 0:
                        hop1_mixer_hits.append(hit_str)
                continue

            if neighbor == BRIDGE_ROUTER_ADDR:
                key = (BRIDGE_ROUTER_ADDR, tx_h)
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
            # Keep searching remaining queued nodes at this hop only if no mixer/bridge found yet;
            # stopping once we found shortest EOA link avoids redundant calls.
            break

    notes = []
    if best_match:
        h_ord, target_desc, m_path = best_match
        suffix = {1: "1st-order", 2: "2nd-order", 3: "3rd-order"}.get(h_ord, f"{h_ord}th-order")
        rel = f"{suffix} EOA link to {target_desc}"
        hop_path = m_path
        hop_order = h_ord
    elif mixer_hits or bridge_hits:
        parts = []
        if mixer_hits:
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
            notes.append(f"also saw mixer hit: {mixer_hits[0]}")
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
                and to_h not in {ZERO_ADDR, MIXER_ADDR, BRIDGE_ROUTER_ADDR}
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
            is_launchpad_call = (to_h == LAUNCHPAD_FACTORY) or (method == LAUNCHPAD_METHOD)
            is_possible_factory = (
                "contract_call" in tx_types and "token_transfer" in tx_types
            )

            if not (is_direct_creation or is_launchpad_call or is_possible_factory):
                continue

            created_token_addr = ((tx.get("created_contract") or {}).get("hash") or "")
            token_name = ""
            token_symbol = ""
            dep_type = ""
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
            elif is_launchpad_call:
                confirmed = True
                dep_type = f"factory ({LAUNCHPAD_FACTORY} / {LAUNCHPAD_METHOD})"
                d_name, d_sym, _ = decode_factory_0x209edd3b(tx.get("raw_input") or "")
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

            if created_token_addr and created_token_addr.lower() in seen_zkx_tokens:
                # Merge watched-wallet label into the Check 1 ZKX finding to avoid duplicates
                seen_zkx_tokens[created_token_addr.lower()]["watched_wallet_match"] = label
                continue

            creations.append(
                {
                    "token_address": created_token_addr or "(contract creation / check tx)",
                    "name": token_name or "(unknown)",
                    "symbol": token_symbol or "(unknown)",
                    "creation_tx": tx_hash,
                    "timestamp": tx_ts or "(pending/null)",
                    "deployer": frm.get("hash") or addr,
                    "wallet_label": label,
                    "depth": depth,
                    "deployment_type": dep_type,
                }
            )

        if hit_stop or not npp:
            break
        params = npp

    return creations, newest_tx


def classify_token_signal(rec, known_spam_deployers, batch_counts, hist_counts):
    """Return (is_high_signal, reason) for a newly discovered ZKX/FUN token."""
    dep = (rec.get("deployer") or "").lower()
    trace = rec.get("trace") or {}

    # Always high-signal if directly or 1st-3rd order EOA-linked to a watched wallet / child EOA
    if trace.get("hop_order") is not None:
        return True, trace.get("relationship") or "EOA link to watched wallet"

    # Suppress repeat/known copycat spammers (when not EOA-linked)
    if (
        (dep and dep in known_spam_deployers)
        or (dep and batch_counts.get(dep, 0) >= 2)
        or (dep and hist_counts.get(dep, 0) >= 2)
    ):
        return False, "known/repeat ZKX/FUN copycat deployer"

    # Fresh non-spammer deployers with bridge/router or direct hop-1 mixer funding
    if trace.get("bridge_hits"):
        return True, "bridge/router funding pattern (0x5281...C54c)"
    if trace.get("hop1_mixer_hits"):
        return True, "fresh deployer with direct hop-1 mixer link (0x232d...9086)"

    return False, "low-signal / unrelated copycat"


def run_scan(state, update_cache_only=False, high_signal_only=True, mark_seen_mode=False):
    tx_cache = {}
    trace_memo = {}
    token_cache = state.setdefault("token_cache", {})
    if "reported_tokens" not in state:
        state["reported_tokens"] = dict(state.pop("reported_zkx_tokens", {}))
    else:
        state.pop("reported_zkx_tokens", None)
    reported_tokens = state.setdefault("reported_tokens", {})
    reported_creations = state.setdefault("reported_wallet_creations", {})
    watermarks = state.setdefault("wallet_watermarks", {})
    child_eoas = state.setdefault("child_eoas", {})
    known_spam_deployers = state.setdefault("known_spam_deployers", {})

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

    # Trace deployer up to 3 hops (memoized per unique deployer)
    for rec in new_tokens:
        dep_low = (rec.get("deployer") or "").lower()
        if dep_low not in trace_memo:
            trace_memo[dep_low] = trace_deployer(rec.get("deployer"), child_eoas, tx_cache)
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
            data = api_get(f"/addresses/{w_addr}/transactions")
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

    summary = {
        "candidates_total": len(candidates),
        "token_cache_size": len(token_cache),
        "new_count": len(new_tokens),
        "high_signal_count": len(alert_tokens),
        "suppressed_count": len(suppressed_tokens),
        "wallet_creations_count": len(new_wallet_creations),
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
                reported_creations[tx_h] = {
                    "reported_at": now_iso,
                    "token_address": cr.get("token_address"),
                    "wallet_label": cr.get("wallet_label"),
                }

    summary["known_spam_deployers_total"] = len(known_spam_deployers)
    return alert_tokens, new_wallet_creations, summary


def token_quick_links(addr):
    if addr and addr.startswith("0x") and len(addr) == 42:
        return (
            f"https://scan.pulsechain.com/token/{addr}",
            f"https://app.pulsex.com/swap?outputCurrency={addr}",
        )
    return None, None


def format_report(new_tokens, new_wallet_creations, summary, include_stats=False):
    lines = []
    suppressed = summary.get("suppressed_count", 0)
    if not new_tokens and not new_wallet_creations:
        if summary.get("high_signal_only", True):
            lines.append("No new high-signal ZKX/FUN tokens or watched-wallet token creations found.")
        else:
            lines.append("No new ZKX/FUN tokens or watched-wallet token creations found.")
        if suppressed:
            lines.append(f"(Filtered out {suppressed} low-signal / spam ZKX/FUN copycat token(s).)")
        if include_stats:
            lines.append(
                f"(ZKX/FUN candidates cached: {summary['candidates_total']}, "
                f"token_cache: {summary['token_cache_size']}, "
                f"factory txs scanned: {summary['scan_stats']['factory_txs_scanned']}, "
                f"known_spam_deployers: {summary.get('known_spam_deployers_total', 0)}, "
                f"child EOAs discovered silently: {summary['children_discovered_this_run']})"
            )
        return "\n".join(lines)

    label_prefix = "high-signal " if summary.get("high_signal_only", True) else ""
    lines.append(
        f"PulseChain New-Token Alert: {len(new_tokens)} new {label_prefix}ZKX/FUN token(s), "
        f"{len(new_wallet_creations)} watched-wallet/child token creation(s)"
    )
    if suppressed:
        lines.append(f"(Filtered out {suppressed} low-signal / spam ZKX/FUN copycat token(s).)")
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

    if new_wallet_creations:
        lines.append("## Watched-Wallet / Child-EOA Token & Contract Creations")
        for i, cr in enumerate(new_wallet_creations, 1):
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

    if include_stats:
        lines.append(
            f"Stats: candidates={summary['candidates_total']}, "
            f"cache={summary['token_cache_size']}, "
            f"factory_txs={summary['scan_stats']['factory_txs_scanned']}, "
            f"factory_hits={summary['scan_stats']['factory_matches']}, "
            f"known_spam_deployers={summary.get('known_spam_deployers_total', 0)}, "
            f"children_existing={summary['children_tracked_existing']}, "
            f"children_discovered={summary['children_discovered_this_run']}"
        )
    return "\n".join(lines)


def format_telegram(new_tokens, new_wallet_creations):
    lines = [
        f"PulseChain New-Token Alert: {len(new_tokens)} ZKX/FUN, {len(new_wallet_creations)} watched-wallet creation(s)"
    ]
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
    for cr in new_wallet_creations[:10]:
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
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = parser.parse_args()

    high_signal_only = not args.all_signals
    watched_count = len(WATCHED_WALLETS)

    if args.test_gmail:
        body = (
            "# [TEST] PulseChain New-Token Monitor\n\n"
            "Your cloud PulseChain monitor successfully sent this test notification.\n\n"
            "- **Scope:** High-signal new ZKX/FUN tokens (watched wallets, 1st-3rd-order EOA links, bridge/router, or fresh hop-1 mixer links; repeat copycat spammers suppressed) "
            f"+ any new token/contract creations from the {watched_count} watched wallets and their newly funded child EOAs.\n"
            "- **Noise filter:** Plain PLS transfers / wallet funding do **not** trigger alerts.\n"
            "- **Schedule:** Ready to activate every 15 minutes (`*/15 * * * *`)."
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
            "- High-signal new ZKX/FUN tokens (watched wallets, 1st-3rd order EOA links, bridge/router, or fresh hop-1 mixer links; repeat copycats suppressed)\n"
            f"- Any new token/contract creation from the {watched_count} watched wallets or their funded child EOAs\n"
            "(Plain PLS transfers/funding are ignored. Alerts include PulseScan + PulseX links.)"
        )
        status, detail = send_telegram(msg, chat_id=chat_id)
        print(f"TELEGRAM_CHAT_ID: {chat_id}")
        print(f"TELEGRAM_STATUS: {status}")
        print(f"TELEGRAM_DETAIL: {detail}")
        sys.exit(0 if status == "sent" else 1)

    state = load_json(STATE_PATH, DEFAULT_STATE)
    config = load_json(CONFIG_PATH, {})

    if args.dry_run:
        new_tokens, new_creations, summary = run_scan(
            state, update_cache_only=True, high_signal_only=high_signal_only
        )
        save_json(STATE_PATH, state)
        if args.json:
            print(json.dumps({"new_tokens": new_tokens, "new_wallet_creations": new_creations, "summary": summary}, indent=2))
        else:
            print(format_report(new_tokens, new_creations, summary, include_stats=True))
        return

    if args.mark_seen:
        alert_tokens, new_creations, summary = run_scan(
            state,
            update_cache_only=False,
            high_signal_only=high_signal_only,
            mark_seen_mode=True,
        )
        save_json(STATE_PATH, state)
        print(
            f"Marked baseline seen: {summary['new_count']} ZKX/FUN token(s) "
            f"({len(alert_tokens)} would have been high-signal), "
            f"{summary['known_spam_deployers_total']} spam/baseline deployer(s) suppressed, "
            f"{len(new_creations)} watched-wallet creation(s), "
            f"{summary['children_discovered_this_run']} child EOA(s) tracked silently."
        )
        if new_creations:
            print("WATCHED-WALLET CREATIONS FOUND DURING MARK-SEEN:")
            print(json.dumps(new_creations, indent=2))
        return

    # Default: --check
    new_tokens, new_creations, summary = run_scan(
        state, update_cache_only=False, high_signal_only=high_signal_only
    )
    save_json(STATE_PATH, state)

    report = format_report(new_tokens, new_creations, summary, include_stats=False)
    if args.json:
        print(json.dumps({"new_tokens": new_tokens, "new_wallet_creations": new_creations, "summary": summary}, indent=2))
    else:
        print(report)

    if (new_tokens or new_creations) and not args.no_notify:
        tg_status, tg_detail = send_telegram(format_telegram(new_tokens, new_creations))
        print(f"\nTelegram: {tg_status} ({tg_detail})")
        gmail_to = config.get("gmail_to")
        if gmail_to:
            subj = (
                f"PulseChain Alert: {len(new_tokens)} new ZKX/FUN, "
                f"{len(new_creations)} watched-wallet token creation(s)"
            )
            gm_status, gm_detail = send_gmail(gmail_to, subj, report)
            print(f"Gmail: {gm_status} ({gm_detail})")


if __name__ == "__main__":
    main()
