#!/usr/bin/env bash
# Run released R and P in a private user/network/PID namespace.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
export GIT_TERMINAL_PROMPT=0
export PYTHONDONTWRITEBYTECODE=1
unset DISPLAY WAYLAND_DISPLAY
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
if [[ "${RELEASENET_NAMESPACED:-0}" != 1 ]]; then
    exec unshare -Urnpf --mount-proc env RELEASENET_NAMESPACED=1 bash "$here/run.sh" "$@"
fi
ip link set lo up
exec python3 -B "$here/releasenet.py" "$@"
