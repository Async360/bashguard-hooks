#!/usr/bin/env bash
#
# Wrapper invoked by Claude Code's PreToolUse hook (see
# claude-code-hook-config.json in this directory). Claude Code pipes the
# hook's JSON payload to this script's stdin; we pass it straight through to
# check-command.js, which loads bashguard-hooks' analyzer directly and turns
# the verdict into Claude Code's expected block/ask/allow signal.
#
# Kept as a thin shell shim (rather than putting the logic here directly) so
# the "command" field in claude-code-hook-config.json can point at a single
# executable regardless of how the hook is registered.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec node "$SCRIPT_DIR/check-command.js"
