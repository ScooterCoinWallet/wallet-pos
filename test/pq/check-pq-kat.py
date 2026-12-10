#!/usr/bin/env python3
# Check pinned liboqs vectors; example: python3 check-pq-kat.py --source-dir LIBOQS_SOURCE --build-dir LIBOQS_BUILD
"""Run the pinned ML-DSA-44 KAT and the upstream ACVP sigVer selection."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--source-dir", type=Path, required=True, help="verified liboqs 0.14.0 source directory")
parser.add_argument("--build-dir", type=Path, required=True, help="liboqs build with kat_sig and vectors_sig")
args = parser.parse_args()
algorithm = "ML-DSA-44"
tests = args.source_dir / "tests"
vectors = tests / "KATs/sig/kats.json"
expected = json.loads(vectors.read_text())[algorithm]["single"]
process = subprocess.run([str(args.build_dir / "tests/kat_sig"), algorithm], capture_output=True, timeout=100)
print(f"liboqs kat_sig ML-DSA-44 exit={process.returncode}", flush=True)
process.check_returncode()
actual = hashlib.sha256(process.stdout.replace(b"\r\n", b"\n")).hexdigest()
print(f"KAT expected={expected}\nKAT actual  ={actual}", flush=True)
if actual != expected:
    raise SystemExit(1)

vectors = tests / "ACVP_Vectors/ML-DSA-sigVer-FIPS204/internalProjection.json"
count = 0
for group in json.loads(vectors.read_text())["testGroups"]:
    if group["parameterSet"] != algorithm:
        continue
    internal = group["signatureInterface"] == "internal"
    if (internal and group["externalMu"]) or (not internal and group["preHash"] != "pure"):
        continue
    command = [str(args.build_dir / "tests/vectors_sig"), algorithm, "sigVer_int" if internal else "sigVer_ext"]
    for case in group["tests"]:
        arguments = [case["pk"], case["message"], case["signature"]]
        if not internal:
            arguments.append(case["context"])
        arguments.append("1" if case["testPassed"] else "0")
        result = subprocess.run(command + arguments, capture_output=True, timeout=10)
        if result.returncode:
            raise SystemExit(f"ACVP public test case {case['tcId']} exit={result.returncode}")
        count += 1
print(f"ACVP ML-DSA-44 sigVer vectors={count} exit={int(count == 0)}", flush=True)
raise SystemExit(int(count == 0))
