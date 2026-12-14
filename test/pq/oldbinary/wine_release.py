#!/usr/bin/env python3
# Execute the verified v0.20.1 Windows daemon/CLI in a private user-space Wine prefix.
"""Headless Wine launcher used as the R daemon or CLI by the PQ harness."""

import os
from pathlib import Path
import subprocess
import sys


def required(name):
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is required; see test/pq/oldbinary/README.md")
    return Path(value).resolve()


ROOT = required("PQ_OLD_WINE_ROOT")
RELEASE = required("PQ_OLD_RELEASE_ROOT")
PREFIX = required("PQ_OLD_WINEPREFIX")
WINE = ROOT / "usr/lib/wine/wine64"
SERVER = ROOT / "usr/lib/wine/wineserver64"
DLLS = ROOT / "usr/lib/x86_64-linux-gnu/wine"
LIB = ROOT / "usr/lib/x86_64-linux-gnu"


def environment():
    if not WINE.is_file() or not SERVER.is_file() or not DLLS.is_dir():
        raise SystemExit("incomplete user-space Wine root")
    PREFIX.mkdir(mode=0o700, parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "WINEPREFIX": str(PREFIX),
        "WINELOADER": str(WINE),
        "WINESERVER": str(SERVER),
        "WINEDLLPATH": str(DLLS),
        "WINEDLLOVERRIDES": "mscoree,mshtml=;winemenubuilder.exe=d",
        "WINEDEBUG": "-all",
        "LD_LIBRARY_PATH": str(LIB) + ":" + str(DLLS),
    })
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env.pop(name, None)
    return env


def winepath(path, env):
    result = subprocess.run([str(WINE), "winepath.exe", "-w", str(Path(path).resolve())],
                            env=env, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=60, check=False)
    if result.returncode or not result.stdout.strip():
        raise RuntimeError(f"winepath failed with exit {result.returncode}: {result.stderr.strip()}")
    return result.stdout.strip().splitlines()[-1]


def translated(arguments, env):
    output = []
    path_options = {"-datadir", "-conf", "-pid", "-debuglogfile"}
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        name, separator, value = argument.partition("=")
        if name in path_options and separator:
            output.append(name + "=" + winepath(value, env))
        elif name in path_options:
            if index + 1 >= len(arguments):
                raise SystemExit(f"missing value for {name}")
            index += 1
            output.extend([name, winepath(arguments[index], env)])
        else:
            output.append(argument)
        index += 1
    return output


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("--daemon", "--cli"):
        raise SystemExit("usage: wine_release.py --daemon|--cli [node arguments]")
    env = environment()
    binary = RELEASE / ("scootercoind.exe" if sys.argv[1] == "--daemon" else "scootercoin-cli.exe")
    if not binary.is_file():
        raise SystemExit(f"release executable not found: {binary.name}")
    command = [str(WINE), winepath(binary, env)] + translated(sys.argv[2:], env)
    completed = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, check=False)
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
