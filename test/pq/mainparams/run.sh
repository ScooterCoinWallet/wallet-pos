#!/usr/bin/env bash
# Enter a fresh private user/network/PID namespace before any node or build.
set -euo pipefail
SOURCE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export GIT_TERMINAL_PROMPT=0
export PYTHONDONTWRITEBYTECODE=1
unset DISPLAY WAYLAND_DISPLAY
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
if [[ "${MAINPARAMS_NAMESPACED:-0}" != 1 ]]; then
  export MAINPARAMS_NAMESPACED=1
  exec unshare -Urnpf --mount-proc bash "$SOURCE/run.sh" "$@"
fi
ip link set lo up
exec python3 -B "$SOURCE/mainparams.py" "$@"
