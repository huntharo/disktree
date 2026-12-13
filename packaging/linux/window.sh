#!/usr/bin/env bash
# Run inside Xvfb with Mesa's software Vulkan driver. A live process alone
# doesn't tell us GPUI was able to render the source chooser.
set -euo pipefail
export XDG_RUNTIME_DIR
XDG_RUNTIME_DIR=$(mktemp -d)
disktree &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -rf "$XDG_RUNTIME_DIR"' EXIT
timeout 45 xdotool search --sync --onlyvisible --name 'Choose a source'
kill -0 "$pid"
