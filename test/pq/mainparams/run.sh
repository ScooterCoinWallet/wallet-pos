#!/usr/bin/env bash
# Enter a fresh private user/network/PID namespace before any node or build.
set -euo pipefail
SOURCE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export GIT_TERMINAL_PROMPT=0
export PYTHONDONTWRITEBYTECODE=1
unset DISPLAY WAYLAND_DISPLAY
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
# The long-run controller enters one persistent namespace only for start/resume;
# status and stop deliberately communicate with that namespace through files.
if [[ "${1:-}" == "--mode" && "${2:-}" == "longrun" ]]; then
  shift 2
  exec python3 -B "$SOURCE/longrun.py" "$@"
fi
if [[ "${1:-}" == "--self-test" && "${2:-}" == "longrun-unit" ]]; then
  # The fake-RPC cases use loopback too, so give them the same isolated
  # network namespace contract as the node suites.
  if [[ "${MAINPARAMS_NAMESPACED:-0}" != 1 ]]; then
    export MAINPARAMS_NAMESPACED=1
    exec unshare -Urnpf --mount-proc bash "$SOURCE/run.sh" "$@"
  fi
  ip link set lo up
  exec python3 -B "$SOURCE/longrun.py" --self-test unit
fi
if [[ "${MAINPARAMS_NAMESPACED:-0}" != 1 ]]; then
  export MAINPARAMS_NAMESPACED=1
  exec unshare -Urnpf --mount-proc bash "$SOURCE/run.sh" "$@"
fi
ip link set lo up
exec python3 -B "$SOURCE/mainparams.py" "$@"
