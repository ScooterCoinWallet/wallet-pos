#!/usr/bin/env python3
# Static checks run anywhere; the Qt part needs a GUI build:
#   PQ_WORKDIR=WORK PQ_QT_TEST=BUILD/src/qt/test/test_bitcoin-qt python3 -B -u pq_optin_gui.py run-01
"""GUI texts and GUI behaviour of the PQ opt-in.

1. Forbidden-phrase sweep: the touched GUI and RPC sources, the create-wallet
   form, the wallet documentation and the Swedish translation never call the
   chain, the wallet or old holdings "quantum safe", "quantum secure" or
   "post-quantum secure" (Swedish: "kvantsäker"/"kvantsäkra"/...).
2. Every PQ opt-in GUI string has a finished Swedish translation.
3. With PQ_QT_TEST set, the Qt test binary runs headless
   (QT_QPA_PLATFORM=offscreen) and its PqOptInTests class must pass: the
   create-wallet checkbox (unchecked by default), the overview page's three
   figures with the ordinary total excluding unprotected PQ outputs, the send
   dialog refusing a PQ recipient before ACTIVE without creating a transaction,
   and the About dialog showing the beta version and beta warning in English
   and Swedish.
No node is started.
"""

import argparse
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

FORBIDDEN = re.compile(r"(?i)(post[- ]?)?quantum[- ]?(safe|secure|proof)|kvants[äa]k")
SWEPT = (
    "src/qt/createwalletdialog.cpp",
    "src/qt/forms/createwalletdialog.ui",
    "src/qt/overviewpage.cpp",
    "src/qt/sendcoinsdialog.cpp",
    "src/qt/walletmodel.cpp",
    "src/qt/utilitydialog.cpp",
    "src/qt/locale/bitcoin_sv.ts",
    "src/wallet/rpcwallet.cpp",
    "src/wallet/rpcdump.cpp",
    "src/wallet/wallet.cpp",
    "src/wallet/exposure.cpp",
    "doc/pq-wallet.md",
)
# English sources of the PQ opt-in GUI strings, by translation context.
GUI_STRINGS = {
    "CreateWalletDialog": ("Enable PQ (post-quantum) functions", "Leave this unchecked unless you need PQ.",
                           "Enable PQ (post-quantum witness) wallet functions",
                           "PQ wallet functions are only available on regtest in this beta."),
    "OverviewPage": ("PQ (post-quantum) balances", "Classical:", "PQ, protected by active consensus rules:",
                     "PQ, NOT protected (anyone-can-spend):", "Warning: PQ outputs that are not protected",
                     "The balances above contain classical and protected PQ funds only.",
                     "PQ deployment: ACTIVE.", "PQ deployment: NOT active."),
    "SendCoinsDialog": ("Refused: the recipient is a PQ (post-quantum) address",),
    "HelpMessageDialog": ("BETA TEST BUILD:",),
}
QT_CLASS = "PqOptInTests"
QT_SLOTS = ("pqOptInTests", "aboutDialogTests")

results = []


def check(label, ok, detail=""):
    results.append((label, bool(ok)))
    print(f"CHECK {'PASS' if ok else 'FAIL'} {label}{(' | ' + detail) if detail else ''}", flush=True)


def phrase_sweep(root):
    for relative in SWEPT:
        path = root / relative
        if not path.is_file():
            check(f"sweep: {relative} exists", False)
            continue
        hits = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            # The liboqs project name is not a claim.
            line = line.replace("open-quantum-safe", "")
            match = FORBIDDEN.search(line)
            if match:
                hits.append(f"{relative}:{number}: {match.group(0)!r}")
        check(f"sweep: {relative} has no forbidden phrase", not hits, "; ".join(hits[:5]))
    check("sweep self-test catches English and Swedish overclaims",
          all(FORBIDDEN.search(text) for text in ("quantum safe", "Post-Quantum Secure", "quantum-proof",
                                                    "kvantsäker", "kvantsäkra")) and
          not FORBIDDEN.search("PQ-protected by active consensus rules"))


def translations(root):
    tree = ET.parse(root / "src/qt/locale/bitcoin_sv.ts")
    contexts = {ctx.findtext("name"): ctx for ctx in tree.getroot().iter("context")}
    for context, prefixes in GUI_STRINGS.items():
        messages = list(contexts[context].iter("message")) if context in contexts else []
        for prefix in prefixes:
            found = [m for m in messages if (m.findtext("source") or "").startswith(prefix)]
            translation = found[0].find("translation") if found else None
            ok = (len(found) == 1 and translation is not None and (translation.text or "").strip() != "" and
                  translation.get("type") not in ("unfinished", "obsolete") and
                  translation.text.strip() != found[0].findtext("source").strip())
            check(f"sv translation: {context} {prefix[:48]!r}", ok)


def qt_tests(binary, run_dir):
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    log_path = run_dir / "qt-test.log"
    with log_path.open("w") as output:
        proc = subprocess.run([str(binary)], stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                              env=env, timeout=1500, check=False)
    text = log_path.read_text(errors="replace")
    print(f"qt test binary exit={proc.returncode} log={log_path}", flush=True)
    for slot in QT_SLOTS:
        check(f"Qt {QT_CLASS}::{slot} passed", f"PASS   : {QT_CLASS}::{slot}()" in text)
    failures = [line for line in text.splitlines() if line.startswith("FAIL!") and QT_CLASS in line]
    check(f"Qt {QT_CLASS} has no FAIL lines", not failures, "; ".join(failures[:3]))
    totals = re.findall(r"Totals: (\d+) passed, (\d+) failed", text)
    print(f"qt totals per class: {totals}", flush=True)
    other = [line for line in text.splitlines() if line.startswith("FAIL!") and QT_CLASS not in line]
    if other:
        print(f"NOTE other Qt test classes failed (not part of this check): {other[:3]}", flush=True)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("run_id")
    parser.add_argument("--profile", default=os.environ.get("PQ_PROFILE", "mldsa65"))
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args()
    if not re.fullmatch(r"run-[0-9]+", args.run_id):
        sys.exit("expected a fresh run-NN")
    root = Path(args.root).resolve()
    workdir = Path(os.environ.get("PQ_WORKDIR", HERE)).resolve()
    run_dir = workdir / "run" / args.run_id
    run_dir.mkdir(mode=0o700, parents=True)
    phrase_sweep(root)
    translations(root)
    binary = os.environ.get("PQ_QT_TEST")
    if binary:
        qt_tests(Path(binary).resolve(), run_dir)
    else:
        print("PQ_QT_TEST not set: Qt behaviour checks skipped", flush=True)
    passed = sum(ok for _, ok in results)
    status = int(not results or passed != len(results))
    print(f"SUMMARY {passed}/{len(results)} checks passed; exit={status}", flush=True)
    return status


if __name__ == "__main__":
    sys.exit(main())
