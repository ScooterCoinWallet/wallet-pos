#!/usr/bin/env bash
# Run isolated PQ suites; example: ./run.sh --u U/scootercoind --p P/scootercoind --suite all --profile mldsa65 --workdir WORK/run-01
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
self=$here/run.sh
original_args=("$@")
suite=all
profile=mldsa65
cap=${PQ_CAP:-weight}
cap_weight=${PQ_CAP_WEIGHT:-}
cap_count=${PQ_CAP_COUNT:-}
cap_window=${PQ_CAP_WINDOW:-}
cap_window_max=${PQ_CAP_WINDOW_MAX:-}
u_daemon=${PQ_U_DAEMON:-}
p_daemon=${PQ_P_DAEMON:-}
u_cli=${PQ_U_CLI:-}
p_cli=${PQ_P_CLI:-}
old_daemon=${PQ_OLD_DAEMON:-}
old_cli=${PQ_OLD_CLI:-}
old_asset_sha256=${PQ_OLD_ASSET_SHA256:-266ca41e262ae7929ec36eb7bf963071f606b775f1e1a0ca82d172cd23b65fd9}
p_source_commit=${PQ_P_SOURCE_COMMIT:-}
workdir=
build_dir=${PQ_BUILD_DIR:-$here/build}
oqs_harness=${PQ_OQS_HARNESS:-}
verify_bench=${PQ_VERIFY_BENCH:-}

usage() {
    cat >&2 <<'EOF'
usage: run.sh --u U_DAEMON --p P_DAEMON --workdir FRESH_DIR
              [--suite consensus|cap|lanes|wallet|fas0|pqwallet|beta|readiness|mixed-pre|mixed-post|mixed|all] [--profile mldsa65|mldsa44]
              [--old R_DAEMON_WRAPPER] [--old-cli R_CLI_WRAPPER]
              [--cap weight|count] [--cap-weight WU] [--cap-count N]
              [--cap-window Y] [--cap-window-max X]
              [--build-dir HARNESS_BUILD]
              [--u-cli U_CLI] [--p-cli P_CLI]
              [--oqs-harness OQS_HARNESS_SO] [--verify-bench PQ_VERIFY_BENCH]
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --u) u_daemon=${2:?missing value for --u}; shift 2 ;;
        --p) p_daemon=${2:?missing value for --p}; shift 2 ;;
        --u-cli) u_cli=${2:?missing value for --u-cli}; shift 2 ;;
        --p-cli) p_cli=${2:?missing value for --p-cli}; shift 2 ;;
        --old) old_daemon=${2:?missing value for --old}; shift 2 ;;
        --old-cli) old_cli=${2:?missing value for --old-cli}; shift 2 ;;
        --suite) suite=${2:?missing value for --suite}; shift 2 ;;
        --profile) profile=${2:?missing value for --profile}; shift 2 ;;
        --cap) cap=${2:?missing value for --cap}; shift 2 ;;
        --cap-weight) cap_weight=${2:?missing value for --cap-weight}; shift 2 ;;
        --cap-count) cap_count=${2:?missing value for --cap-count}; shift 2 ;;
        --cap-window) cap_window=${2:?missing value for --cap-window}; shift 2 ;;
        --cap-window-max) cap_window_max=${2:?missing value for --cap-window-max}; shift 2 ;;
        --workdir) workdir=${2:?missing value for --workdir}; shift 2 ;;
        --build-dir) build_dir=${2:?missing value for --build-dir}; shift 2 ;;
        --oqs-harness) oqs_harness=${2:?missing value for --oqs-harness}; shift 2 ;;
        --verify-bench) verify_bench=${2:?missing value for --verify-bench}; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

[[ -n $u_daemon && -n $p_daemon && -n $workdir ]] || usage
[[ $suite == consensus || $suite == cap || $suite == lanes || $suite == wallet || $suite == fas0 || $suite == pqwallet || $suite == beta || $suite == readiness || $suite == mixed-pre || $suite == mixed-post || $suite == mixed || $suite == all ]] || usage
if [[ $suite == mixed-pre || $suite == mixed-post || $suite == mixed ]]; then
    [[ -n $old_daemon ]] || { echo "mixed suites require --old R_DAEMON_WRAPPER" >&2; usage; }
    [[ $p_source_commit =~ ^[0-9a-f]{40}$ ]] || { echo "mixed receipts require PQ_P_SOURCE_COMMIT" >&2; exit 2; }
fi
[[ $profile == mldsa65 || $profile == mldsa44 ]] || usage
[[ $cap == weight || $cap == count ]] || usage
[[ ! -e $workdir ]] || { echo "workdir must be fresh: $workdir" >&2; exit 2; }

u_daemon=$(readlink -f -- "$u_daemon")
p_daemon=$(readlink -f -- "$p_daemon")
u_cli=$(readlink -f -- "${u_cli:-$(dirname -- "$u_daemon")/scootercoin-cli}")
p_cli=$(readlink -f -- "${p_cli:-$(dirname -- "$p_daemon")/scootercoin-cli}")
if [[ -n $old_daemon ]]; then
    old_daemon=$(readlink -f -- "$old_daemon")
fi
if [[ -n $old_cli ]]; then
    old_cli=$(readlink -f -- "$old_cli")
fi
build_dir=$(readlink -f -- "$build_dir")
oqs_harness=$(readlink -f -- "${oqs_harness:-$build_dir/oqs-harness.so}")
verify_bench=$(readlink -f -- "${verify_bench:-$build_dir/pq-verify-bench}")
workdir=$(readlink -m -- "$workdir")
for executable in "$u_daemon" "$p_daemon" "$u_cli" "$p_cli" "$verify_bench"; do
    [[ -x $executable ]] || { echo "not executable: $executable" >&2; exit 1; }
done
if [[ -n $old_daemon ]]; then
    [[ -x $old_daemon ]] || { echo "not executable: $old_daemon" >&2; exit 1; }
fi
if [[ -n $old_cli ]]; then
    [[ -x $old_cli ]] || { echo "not executable: $old_cli" >&2; exit 1; }
fi
[[ -r $oqs_harness ]] || { echo "liboqs harness binding not readable: $oqs_harness" >&2; exit 1; }

interfaces=$(ip -o link show | awk -F': ' '{print $2}')
if [[ $interfaces != lo ]]; then
    exec unshare -Urnpf --mount-proc "$self" "${original_args[@]}"
fi
[[ $interfaces == lo ]] || { echo "network namespace must contain loopback only" >&2; exit 1; }
ip link set lo up
ip -o link show lo | grep -q '<LOOPBACK,UP' || { echo "failed to bring loopback up" >&2; exit 1; }
echo "network namespace interfaces: [$interfaces]; loopback is UP"
[[ $(pgrep -xc scootercoind || true) == 0 ]] || { echo "a scootercoind process already exists" >&2; exit 1; }
[[ -z $(pgrep -a wine || true) ]] || { echo "a Wine process already exists" >&2; exit 1; }

unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
export PQ_U_DAEMON=$u_daemon PQ_P_DAEMON=$p_daemon
export PQ_U_CLI=$u_cli PQ_P_CLI=$p_cli
export PQ_OLD_DAEMON=$old_daemon PQ_OLD_CLI=$old_cli
export PQ_OLD_ASSET_SHA256=$old_asset_sha256 PQ_P_SOURCE_COMMIT=$p_source_commit
export PQ_OQS_HARNESS=$oqs_harness PQ_VERIFY_BENCH=$verify_bench
export PQ_PROFILE=$profile PQ_CAP=$cap
export PQ_CAP_WEIGHT=$cap_weight PQ_CAP_COUNT=$cap_count
export PQ_CAP_WINDOW=$cap_window PQ_CAP_WINDOW_MAX=$cap_window_max
mkdir -p -m 700 -- "$workdir"

check_daemons() {
    local when=$1 left
    left=$(pgrep -xc scootercoind || true)
    echo "pgrep: $left daemons $when"
    [[ $left == 0 ]]
}

check_interfaces() {
    local when=$1 current
    current=$(ip -o link show | awk -F': ' '{print $2}')
    echo "network namespace interfaces $when: [$current]"
    [[ $current == lo ]]
}

check_wine() {
    local when=$1 processes count
    processes=$(pgrep -a wine || true)
    if [[ -n $processes ]]; then
        count=$(wc -l <<<"$processes")
    else
        count=0
    fi
    echo "pgrep: $count Wine processes $when"
    [[ $count == 0 ]]
}

save_excerpts() {
    local suite_name=$1 run_dir=$2 node log
    if [[ $suite_name == mixed* ]]; then
        for node in R P1 P2; do
            log=$run_dir/$node/regtest/debug.log
            [[ -f $log ]] || continue
            grep -E 'bad-block-type|bad-proof-of-work|bad-proof-of-stake|InvalidChainFound|CreateCoinStake|CheckStake|Shutdown: done' \
                "$log" >"$run_dir/node-$node-excerpt.log" || true
        done
    elif [[ $suite_name == consensus || $suite_name == cap || $suite_name == cap_staker_retry || $suite_name == lanes_* ]]; then
        for node in U P fresh-U fresh-P window-P A B; do
            log=$run_dir/$node/regtest/debug.log
            [[ -f $log ]] || continue
            grep -E 'pqmldsa|pqcap|PQ window|ThreadStakeMiner|pq-lane|PQ-lane|PQ rolling|ML-DSA-44|ML-DSA-65|mandatory-script-verify-flag-failed|Witness version reserved|Failed signature check|InvalidChainFound|coinstake-input-output|Shutdown: done' \
                "$log" >"$run_dir/node-$node-excerpt.log" || true
        done
    else
        for node in U P R O I A B restore-dump restore-bdb failed undefined failed-U undefined-U; do
            log=$run_dir/$node/regtest/debug.log
            [[ -f $log ]] || continue
            grep -E 'CreateCoinStake : added kernel|CheckStake\(\) : new proof-of-stake block found|Skipping mature PQ wallet output|Shutdown: done' \
                "$log" | sed -E 's/[[:blank:]]+$//' >"$run_dir/node-$node-excerpt.log" || true
        done
    fi
}

run_suite() {
    local suite_name=$1 script=$2 suite_status=0
    local suite_dir=$workdir/$suite_name
    mkdir -m 700 -- "$suite_dir"
    echo "== PQ suite: $suite_name profile=$profile cap=$cap =="
    PQ_WORKDIR=$suite_dir python3 -B -u "$here/$script" run-01 --profile "$profile" || suite_status=$?
    save_excerpts "$suite_name" "$suite_dir/run/run-01"
    check_interfaces "after $suite_name" || suite_status=1
    check_daemons "after $suite_name" || suite_status=1
    check_wine "after $suite_name" || suite_status=1
    return "$suite_status"
}

run_version_identity() {
    local suite_dir=$workdir/beta_version_identity suite_status=0 config_file run_dir
    mkdir -m 700 -- "$suite_dir"
    mkdir -m 700 -- "$suite_dir/run"
    config_file=$suite_dir/config.ini
    run_dir=$suite_dir/run/run-01
    printf '[environment]\nBUILDDIR=%s\nEXEEXT=\nRPCAUTH=\n' "$(cd "$here/../.." && pwd)" >"$config_file"
    echo "== PQ suite: beta_version_identity profile=$profile cap=$cap =="
    BITCOIND=$p_daemon BITCOINCLI=$p_cli PQ_WORKDIR=$suite_dir \
        python3 -B -u "$here/version_identity_test.py" --configfile="$config_file" \
        --tmpdir="$run_dir" --nocleanup >"$suite_dir/version-identity.log" 2>&1 || suite_status=$?
    echo "version_identity_test.py exit=$suite_status; log=$suite_dir/version-identity.log"
    if [[ $suite_status != 0 ]]; then
        tail -40 "$suite_dir/version-identity.log"
    fi
    check_interfaces "after beta_version_identity" || suite_status=1
    check_daemons "after beta_version_identity" || suite_status=1
    check_wine "after beta_version_identity" || suite_status=1
    return "$suite_status"
}

run_mixed_group() {
    local group=$1 test found=0 test_name
    for test in "$here"/mixed_${group}_*_test.py; do
        [[ -f $test ]] || continue
        found=1
        test_name=${test##*/}
        run_suite "${test_name%.py}" "$test_name" || status=$?
    done
    if [[ $found == 0 ]]; then
        echo "no mixed-$group tests present"
    fi
}

status=0
if [[ $suite == consensus || $suite == all ]]; then
    run_suite consensus pq_softfork_test.py || status=$?
fi
if [[ $suite == cap || $suite == all ]]; then
    run_suite cap pq_cap_test.py || status=$?
    if [[ $cap == count ]]; then
        run_suite cap_staker_retry pq_staker_retry_test.py || status=$?
    fi
fi
if [[ $suite == lanes || $suite == all ]]; then
    for lane_test in "$here"/pq_lane_*_test.py; do
        [[ -f $lane_test ]] || continue
        lane_name=${lane_test##*/}
        run_suite "lanes_${lane_name%_test.py}" "$lane_name" || status=$?
    done
fi
if [[ $suite == wallet || $suite == all ]]; then
    run_suite wallet pq_wallet_test.py || status=$?
fi
if [[ $suite == fas0 || $suite == all ]]; then
    run_suite fas0_policy fas0_policy_test.py || status=$?
    run_suite fas0_exposure fas0_exposure_test.py || status=$?
    run_suite fas0_signing fas0_signing_test.py || status=$?
    run_suite fas0_cache fas0_cache_test.py || status=$?
    run_suite fas0_deep_chain fas0_deep_chain_test.py || status=$?
    run_suite fas0_integration fas0_integration_test.py || status=$?
fi
if [[ $suite == pqwallet || $suite == all ]]; then
    run_suite pqwallet_keystore pq_wallet_keystore_test.py || status=$?
    run_suite pqwallet_preactive pq_preactive_test.py || status=$?
    run_suite pqwallet_spend pq_wallet_spend_test.py || status=$?
    run_suite pqwallet_migration pq_migration_test.py || status=$?
fi
if [[ $suite == beta || $suite == all ]]; then
    run_suite beta_optin_wallet pq_optin_wallet.py || status=$?
    run_suite beta_optin_send pq_optin_send.py || status=$?
    run_suite beta_optin_balances pq_optin_balances.py || status=$?
    if [[ -z ${PQ_QT_TEST:-} ]]; then
        echo "SKIP beta_optin_gui Qt behaviour: set PQ_QT_TEST to a GUI build's src/qt/test/test_bitcoin-qt"
    fi
    run_suite beta_optin_gui pq_optin_gui.py || status=$?
    run_version_identity || status=$?
fi
if [[ $suite == readiness || $suite == all ]]; then
    run_suite readiness_e2e pq_e2e_test.py || status=$?
    run_suite readiness_spam pq_spam_test.py || status=$?
    run_suite readiness_staker_mix pq_staker_mix_test.py || status=$?
fi
if [[ $suite == mixed ]]; then
    run_suite mixed_release_smoke oldbinary/release_smoke_test.py || status=$?
fi
if [[ $suite == mixed-pre || $suite == mixed ]]; then
    run_mixed_group pre
fi
if [[ $suite == mixed-post || $suite == mixed ]]; then
    run_mixed_group post
fi
check_interfaces "at run.sh exit" || status=1
check_daemons "at run.sh exit" || status=1
check_wine "at run.sh exit" || status=1
echo "run.sh suite=$suite profile=$profile cap=$cap exit=$status"
exit "$status"
