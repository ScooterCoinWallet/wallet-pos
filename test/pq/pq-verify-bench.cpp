// Standalone probe using the same interpreter, liboqs and secp256k1 as P.
#include <hash.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <streams.h>
#include <util/strencodings.h>
#include <version.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iostream>
#include <string>
#include <vector>

int main(int argc, char** argv)
{
    if (argc == 3 && std::string(argv[1]) == "--p2sh") {
        const auto redeem_bytes = ParseHex(argv[2]);
        const CScript redeem(redeem_bytes.begin(), redeem_bytes.end());
        const CScript wrapped = CScript() << OP_HASH160 << ToByteVector(Hash160(redeem)) << OP_EQUAL;
        std::cout << HexStr(wrapped) << "\n";
        return 0;
    }
    if (argc != 5 && argc != 7) return 2;
    const ECCVerifyHandle ecc;
    const auto bytes = ParseHex(argv[1]);
    CDataStream stream(bytes, SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction decoded;
    stream >> decoded;
    const CTransaction tx(decoded);
    const auto script = ParseHex(argv[2]);
    const CScript spent(script.begin(), script.end());
    const CAmount amount = std::stoll(argv[3]);
    const auto flags = static_cast<unsigned int>(std::stoul(argv[4]));
    const size_t input_index = argc == 7 ? std::stoul(argv[5]) : 0;
    const size_t count = argc == 7 ? std::stoul(argv[6]) : 201;
    if (input_index >= tx.vin.size() || count == 0) return 2;
    const PrecomputedTransactionData data(tx);
    const TransactionSignatureChecker checker(&tx, input_index, amount, data);
    const auto& input = tx.vin[input_index];
    std::vector<long long> ns;
    ns.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const auto start = std::chrono::steady_clock::now();
        const bool ok = VerifyScript(input.scriptSig, spent, &input.scriptWitness, flags, checker);
        const auto end = std::chrono::steady_clock::now();
        if (!ok) return 1;
        ns.push_back(std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());
    }
    std::sort(ns.begin(), ns.end());
    const auto percentile = [&ns](size_t percentage) {
        return ns[std::min(ns.size() - 1, static_cast<size_t>(std::ceil(percentage * ns.size() / 100.0)) - 1)];
    };
    std::cout << "median_ns=" << ns[count / 2] << " verifications=" << count
              << " min_ns=" << ns.front() << " p95_ns=" << percentile(95)
              << " p99_ns=" << percentile(99) << " max_ns=" << ns.back()
              << " input=" << input_index << "\n";
}
