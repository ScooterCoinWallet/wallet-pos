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
#include <iostream>
#include <string>

int main(int argc, char** argv)
{
    if (argc == 3 && std::string(argv[1]) == "--p2sh") {
        const auto redeem_bytes = ParseHex(argv[2]);
        const CScript redeem(redeem_bytes.begin(), redeem_bytes.end());
        const CScript wrapped = CScript() << OP_HASH160 << ToByteVector(Hash160(redeem)) << OP_EQUAL;
        std::cout << HexStr(wrapped) << "\n";
        return 0;
    }
    if (argc != 5) return 2;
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
    const PrecomputedTransactionData data(tx);
    const TransactionSignatureChecker checker(&tx, 0, amount, data);
    const auto& input = tx.vin.at(0);
    constexpr size_t count = 201;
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
    std::cout << "median_ns=" << ns[count / 2] << " verifications=" << count << "\n";
}
