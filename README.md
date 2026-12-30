# PulseChain New-Token Monitor

Automated high-signal PulseChain new-token monitor running on **GitHub Actions** every 5 minutes against the PulseScan API v2 (`https://api.scan.pulsechain.com/api/v2`).

## What it monitors
1. **High-certainty `FUN` launch confirmations & warnings (bypasses spam suppression):**
   - Inspects all **24 PulseChain Cash contracts** across both `/internal-transactions` (native PLS pools) and `/token-transfers` (ERC-20 Tornado pools including `100k PCOCK`, `100k pDAI`, HEX, and USDC).
   - Maintains a persistent `tracked_pcash_deployers` list in `pulsechain_monitor_state.json` (8 pre-seeded deployers + auto-discovered PCash-funded `FUN` deployers) and re-checks them every run so **delayed LP adds or supply handoffs** hours/days after creation are caught even if the token scrolled off the launchpad factory page or the deployer was previously flagged as spam.
   - Fires high-certainty Telegram alerts (exact CA + PulseScan/PulseX links) on:
     - `>= 1,000,000 PLS`/`WPLS` LP additions for `FUN` on PulseX V2/V1, Liberty V3 `NonfungiblePositionManager` (`0x19b13479...`), or Liberty V2 Router by tracked/PCash/bridge/watched wallets.
     - `>= 500,000,000` `FUN` supply handoffs from twin EOAs to tracked PCash deployers or watched wallets (including `100k PCOCK` pool `0x00c301ba...` withdrawals `>= 2×99,500 PCOCK`).
     - Suspect twin `0xC941a96e...` either handing off `>= 500M` `FUN` (`#08` confirmation) **or** selling/dumping `#08` via `PiteasRouter`/DEX (invalidation warning).
   - Bare PCash-funded `FUN` copycat creations (without LP/handoff) are silently tracked with **zero false-positive alerts**.
2. **High-signal new `ZKX` and `FUN` tokens anywhere on PulseChain:**
   - Full ERC-20 `/tokens` scans for `zkx`, `fun`, `"liberty fun"`, and `libertyfun` (with a desc → asc fallback if page caps are reached), `/search` queries, and Liberty Launchpad factory (`0x8e14d787bdbd70A681ba4CAab006741c17838670`, method `0x209edd3b`) calldata decoding.
   - `FUN` matching uses standalone word `fun`, `libertyfun`, or 4-letter `[a-z]fun` symbols to exclude unrelated English words (`fund`, `function`, `fungible`, etc.).
   - Each deployer is traced up to **3 hops** across EOA PLS transfers and checked against all 24 PulseChain Cash contracts (`0x232d...9086` router + pools) and bridge/router (`0x5281...C54c`). Repeat copycat spammers and unrelated low-signal tokens are suppressed and cached in `pulsechain_monitor_state.json`.
3. **Watched-wallet & child-EOA token/contract creations:**
   - Tracks **20** LibertySwap ecosystem wallets (including DEX & PNS twin buyers `0xaC20f636...` and `0xD3824259...`) plus silently discovered funded child EOAs (depth up to 2). Plain PLS transfers and unsolicited dust do **not** alert — only actual token/contract deployments, LP adds, or `>= 500M` `FUN` handoffs.

## Schedule & Notifications
- **Schedule:** Every 5 minutes (`*/5 * * * *`, GitHub Actions' minimum scheduled interval), or faster via `workflow_dispatch` (e.g. `cron-job.org`).
- **Notifications:** Telegram alerts (launch confirmations and dump warnings placed first so they are never truncated) with direct PulseScan and PulseX links. State updates are committed automatically to `pulsechain_monitor_state.json`.

## Required Repository Secrets
Configure these under **Settings → Secrets and variables → Actions**:
- `TELEGRAM_BOT_TOKEN_RAW` — Telegram Bot API token
- `TELEGRAM_CHAT_ID` — Target Telegram chat ID

## Local Self-Test & Manual Runs
Run the offline mocked unit test suite (no network calls, no state writes):
```bash
python3 pulsechain_monitor.py --self-test
```
Go to **Actions → PulseChain New-Token Monitor → Run workflow**:
- `test_telegram = false` (default): runs a normal `--check` scan.
- `test_telegram = true`: sends a `--test-telegram` verification alert.
