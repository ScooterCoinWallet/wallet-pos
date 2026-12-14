#!/usr/bin/env python3
# Run directly after building the daemon, CLI and test/config.ini. The script
# re-executes itself in a loopback-only network/PID namespace when necessary:
#   BITCOIND=/absolute/src/scootercoind BITCOINCLI=/absolute/src/scootercoin-cli \
#     python3 test/pq/version_identity_test.py --configfile=test/config.ini --tmpdir=FRESH_DIR
"""Pin the beta CLI/RPC identity and the real loopback P2P version handshake."""

import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FRAMEWORK = Path(os.environ.get("PQ_FUNCTIONAL_FRAMEWORK", HERE.parent / "functional")).resolve()
sys.path.insert(0, str(FRAMEWORK))

from test_framework.mininode import P2PInterface  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402

VERSION = "v0.21.0-beta1"
SUBVERSION = "/Scootercoin:0.21.0(beta1; testnode0)/"
WARNING_PARTS = (
    "BETA TEST BUILD",
    "beta 1 of the post-quantum wallet",
    "not a stable release",
    "Post-quantum (PQ) features are OFF by default.",
)


def interfaces():
    output = subprocess.check_output(["ip", "-o", "link", "show"], text=True)
    return [line.split(": ")[1] for line in output.splitlines()]


def enter_isolated_namespace():
    if interfaces() != ["lo"]:
        result = subprocess.run([
            "unshare", "-Urnpf", "--mount-proc", sys.executable,
            str(Path(__file__).resolve()), *sys.argv[1:],
        ], check=False)
        sys.exit(result.returncode)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    assert_equal(interfaces(), ["lo"])
    print("network namespace interfaces: [lo]; loopback is UP", flush=True)


def daemon_count():
    result = subprocess.run(["pgrep", "-xc", "scootercoind"], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    return int(result.stdout.strip() or "0")


class ScooterCoinP2PInterface(P2PInterface):
    def peer_connect(self, dstaddr, dstport, *, net):
        connect = super().peer_connect(dstaddr, dstport, net=net)
        self.magic_bytes = b"\xf1\xed\x86\xc2"
        return connect


class VersionIdentityTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-server=1", "-dnsseed=0", "-discover=0", "-listenonion=0",
            "-onlynet=ipv4", "-listen=1", "-persistmempool=0",
        ]]

    def import_deterministic_coinbase_privkeys(self):
        # This identity-only test creates no coinbase transactions. The stock
        # framework's Bitcoin-deterministic keys are not valid ScooterCoin WIFs.
        self.log.info("Skipping unused deterministic coinbase key imports")

    def check_loopback_peers(self, when):
        peers = self.nodes[0].getpeerinfo()
        assert peers, "the synthetic P2P peer must be connected"
        assert all(peer["addr"].startswith("127.0.0.1:") for peer in peers), peers
        self.log.info("%s peers are loopback only: %s", when,
                      [peer["addr"] for peer in peers])

    def run_test(self):
        assert_equal(interfaces(), ["lo"])
        for binary in (self.options.scootercoind, self.options.bitcoincli):
            result = subprocess.run([binary, "-version"], text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=30, check=False)
            assert_equal(result.returncode, 0)
            assert VERSION in result.stdout, result.stdout
            for warning in WARNING_PARTS:
                assert warning in result.stdout, result.stdout
            assert result.stdout.count(VERSION) == 1, result.stdout
            self.log.info("fixed beta identity verified for %s", Path(binary).name)

        network = self.nodes[0].getnetworkinfo()
        assert_equal(network["version"], 210000)
        assert_equal(network["subversion"], SUBVERSION)
        assert_equal(network["protocolversion"], 70015)

        # Positional CLI arguments must convert the sixth createwallet parameter
        # to JSON true, not leave it as a string for the RPC compatibility path.
        created = self.nodes[0].cli.createwallet(
            "cli-pq-enabled", False, False, "", True, True)
        assert_equal(created["name"], "cli-pq-enabled")
        wallet_info = self.nodes[0].cli("-rpcwallet=cli-pq-enabled").getwalletinfo()
        assert_equal(wallet_info["pq_enabled"], True)
        # JSON null selects the default false. Without the conversion entry the
        # RPC receives the string "null" and rejects it, proving the conversion.
        created_default = self.nodes[0].cli.createwallet(
            "cli-pq-default", False, False, "", True, "null")
        assert_equal(created_default["name"], "cli-pq-default")
        default_info = self.nodes[0].cli("-rpcwallet=cli-pq-default").getwalletinfo()
        assert_equal(default_info["pq_enabled"], False)
        self.log.info("createwallet positional pq_enabled=true/null verified through scootercoin-cli")

        peer = self.nodes[0].add_p2p_connection(ScooterCoinP2PInterface())
        self.check_loopback_peers("start")
        version_message = peer.last_message["version"]
        assert_equal(version_message.nVersion, 70015)
        assert_equal(version_message.strSubVer.decode(), SUBVERSION)
        assert_equal(version_message.nServices, int(network["localservices"], 16))
        self.log.info("version handshake: protocol=%d services=%016x subversion=%s",
                      version_message.nVersion, version_message.nServices,
                      version_message.strSubVer.decode())

        self.check_loopback_peers("end")
        assert_equal(interfaces(), ["lo"])


if __name__ == "__main__":
    enter_isolated_namespace()
    assert_equal(daemon_count(), 0)
    exit_code = 1
    try:
        VersionIdentityTest().main()
    except SystemExit as exc:
        exit_code = int(exc.code or 0)
    finally:
        leftovers = daemon_count()
        print(f"pgrep: {leftovers} daemons at version_identity_test.py exit", flush=True)
        print(f"network namespace interfaces at exit: {interfaces()}", flush=True)
    if leftovers:
        exit_code = 1
    sys.exit(exit_code)
