#!/usr/bin/env bash
# Run inside Xvfb with Mesa's software Vulkan driver. A live process alone
# doesn't tell us GPUI was able to render the source chooser.
set -euo pipefail
export XDG_RUNTIME_DIR
XDG_RUNTIME_DIR=$(mktemp -d)
disktree &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -rf "$XDG_RUNTIME_DIR"' EXIT

# GPUI sets the title before drawing. Wait for pixels inside the chooser,
# including when the window is larger than Xvfb's virtual screen.
window=$(timeout 45 xdotool search --sync --onlyvisible --limit 1 \
    --name 'Choose a source')
python3 - "$window" "$pid" <<'PY'
import os
import subprocess
import sys
import time

from PIL import ImageGrab

geometry = subprocess.check_output(
    ["xdotool", "getwindowgeometry", "--shell", sys.argv[1]], text=True
)
bounds = dict(line.split("=", 1) for line in geometry.splitlines())
x, y, w, h = (int(bounds[k]) for k in ("X", "Y", "WIDTH", "HEIGHT"))
deadline = time.monotonic() + 45
while time.monotonic() < deadline:
    os.kill(int(sys.argv[2]), 0)
    frame = ImageGrab.grab(bbox=(x, y, x + w, y + h), xdisplay="")
    # More than a few flat colors distinguishes antialiased text and icons
    # from the initial clear, borders and black padding outside the display.
    if frame.getcolors(maxcolors=8) is None:
        break
    time.sleep(0.1)
else:
    sys.exit("Source chooser stayed blank for 45 seconds")
PY
kill -0 "$pid"
