# PulseChain New-Token Monitor

Automated high-signal PulseChain new-token monitor running on **GitHub Actions** every 5 minutes against the PulseScan API v2 (`https://api.scan.pulsechain.com/api/v2`).

## What it monitors
1. **High-signal new `ZKX` and `FUN` tokens anywhere on PulseChain:**
   - Full ERC-20 `/tokens` scans for `zkx`, `fun`, `"liberty fun"`, and `libertyfun` (with a desc → asc fallback if page caps are reached), `/search` queries, and Liberty Launchpad factory (`0x8e14d787bdbd70A681ba4CAab006741c17838670`, method `0x209edd3b`) calldata decoding.
   - `FUN` matching uses standalone word `fun`, `libertyfun`, or 4-letter `[a-z]fun` symbols to exclude unrelated English words (`fund`, `function`, `fungible`, etc.).
   - Each deployer is traced up to **3 hops** across EOA PLS transfers and checked against mixer (`0x232d...9086`) and bridge/router (`0x5281...C54c`). Repeat copycat spammers and unrelated low-signal tokens are suppressed and cached in `pulsechain_monitor_state.json`.
2. **Watched-wallet & child-EOA token/contract creations:**
   - Tracks 18 LibertySwap ecosystem wallets plus silently discovered funded child EOAs (depth up to 2). Plain PLS transfers and funding do **not** alert — only actual token or contract deployments (direct or via any factory).

## Schedule & Notifications
- **Schedule:** Every 5 minutes (`2-59/5 * * * *`, GitHub Actions' minimum scheduled interval, offset off `:00` to avoid queue spikes).
- **Notifications:** Telegram alerts with direct PulseScan and PulseX links. State updates are committed automatically to `pulsechain_monitor_state.json` only when new tokens or wallet activity appear.

## Required Repository Secrets
Configure these under **Settings → Secrets and variables → Actions**:
- `TELEGRAM_BOT_TOKEN_RAW` — Telegram Bot API token
- `TELEGRAM_CHAT_ID` — Target Telegram chat ID

## Manual Runs & Testing
Go to **Actions → PulseChain New-Token Monitor → Run workflow**:
- `test_telegram = false` (default): runs a normal `--check` scan.
- `test_telegram = true`: sends a `--test-telegram` verification alert.
