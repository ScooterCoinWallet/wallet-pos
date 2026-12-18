// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Pre-ACTIVE PQ policy: the shared predicate and the mempool rules that use it.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <univalue.h>
#include <util/rbf.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <string>
#include <vector>

namespace {

constexpr CAmount LARGE_AMOUNT = 1000000;
constexpr CAmount FEE = 100000;

CScript PqScript()
{
    return CScript() << OP_1 << std::vector<unsigned char>(32, 0x42);
}

CScript WrappedScript(const CScript& redeem)
{
    return CScript() << OP_HASH160 << ToByteVector(CScriptID(redeem)) << OP_EQUAL;
}

CMutableTransaction Spend(const COutPoint& outpoint, const CScript& output)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(outpoint, CScript(), MAX_BIP125_RBF_SEQUENCE);
    tx.vout.emplace_back(LARGE_AMOUNT - FEE, output);
    return tx;
}

void AddTestCoin(const COutPoint& outpoint, const CScript& script)
{
    LOCK(cs_main);
    ::ChainstateActive().CoinsTip().AddCoin(outpoint, Coin(CTxOut(LARGE_AMOUNT, script), 1, false, false), false);
}

CBlockIndex MakeIndex(CBlockIndex* previous, int32_t version)
{
    CBlockIndex index;
    index.pprev = previous;
    index.nHeight = previous ? previous->nHeight + 1 : 0;
    index.nTime = previous ? previous->nTime + 1 : 1;
    index.nVersion = version;
    index.prevoutStake.n = 0; // proof-of-stake, so the PQ signal condition can count it
    return index;
}

struct PqPreactiveTestingSetup : RegTestingSetup {
    GlobalForcedArgsGuard args_guard;
    CKey key;
    CScript p2pk;

    PqPreactiveTestingSetup()
    {
        key.MakeNewKey(true);
        p2pk = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
        ::mempool.clear();
    }

    ~PqPreactiveTestingSetup()
    {
        ::mempool.clear();
        args_guard.Restore();
        SelectParams(CBaseChainParams::REGTEST);
        versionbitscache.Clear();
    }

    void SelectDeployment(const std::string& vbparams)
    {
        gArgs.ForceSetArg("-vbparams", vbparams);
        SelectParams(CBaseChainParams::REGTEST);
        versionbitscache.Clear();
        ::mempool.clear();
    }

    void SignP2pk(CMutableTransaction& tx)
    {
        const uint256 sighash = SignatureHash(p2pk, tx, 0, SIGHASH_ALL, 0, SigVersion::BASE);
        std::vector<unsigned char> signature;
        BOOST_REQUIRE(key.Sign(sighash, signature));
        signature.push_back(SIGHASH_ALL);
        tx.vin[0].scriptSig = CScript() << signature;
    }

    std::string Reason(const CMutableTransaction& tx)
    {
        LOCK(cs_main);
        TxValidationState state;
        const bool ok = AcceptToMemoryPool(::mempool, state, MakeTransactionRef(tx), nullptr, false, 0, true);
        return ok ? "accepted" : state.GetRejectReason();
    }

    /** Classical P2PK input paying one native PQ output. */
    CMutableTransaction PqFunding(uint8_t id)
    {
        const COutPoint outpoint(uint256S(strprintf("%02x", id)), 0);
        AddTestCoin(outpoint, p2pk);
        CMutableTransaction tx = Spend(outpoint, PqScript());
        SignP2pk(tx);
        return tx;
    }

    CMutableTransaction NativePqSpend(uint8_t id)
    {
        const COutPoint outpoint(uint256S(strprintf("%02x", id)), 0);
        AddTestCoin(outpoint, PqScript());
        return Spend(outpoint, p2pk);
    }

    CMutableTransaction WrappedPqSpend(uint8_t id)
    {
        const COutPoint outpoint(uint256S(strprintf("%02x", id)), 0);
        const CScript redeem = PqScript();
        AddTestCoin(outpoint, WrappedScript(redeem));
        CMutableTransaction tx = Spend(outpoint, p2pk);
        tx.vin[0].scriptSig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
        return tx;
    }
};

PqProtection ProtectionAt(const CBlockIndex* prev, const Consensus::Params& params)
{
    LOCK(cs_main);
    versionbitscache.Clear();
    const PqProtection protection = GetPqProtectionAfter(prev, params);
    BOOST_CHECK_EQUAL(IsPqPolicyAllowedAfter(prev, params), protection == PqProtection::ACTIVE);
    // Policy and consensus agree on ACTIVE; policy never allows more.
    BOOST_CHECK_EQUAL(IsPqMldsaActiveAfter(prev, params), protection == PqProtection::ACTIVE);
    versionbitscache.Clear();
    return protection;
}

void CheckGenerateRefusal(const std::string& method, const std::string& destination)
{
    JSONRPCRequest request;
    request.strMethod = method;
    request.fHelp = false;
    request.params = UniValue(UniValue::VARR);
    request.params.push_back(1);
    request.params.push_back(destination);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    try {
        tableRPC.execute(request);
        BOOST_FAIL(method + " unexpectedly created a block");
    } catch (const UniValue& error) {
        BOOST_CHECK_EQUAL(find_value(error, "code").get_int(), RPC_INVALID_PARAMETER);
        BOOST_CHECK_EQUAL(find_value(error, "message").get_str(), PQ_PREACTIVE_OUTPUT_ERROR);
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_preactive_tests, PqPreactiveTestingSetup)

BOOST_AUTO_TEST_CASE(protection_names)
{
    BOOST_CHECK_EQUAL(std::string(PqProtectionName(PqProtection::ACTIVE)), "active");
    BOOST_CHECK_EQUAL(std::string(PqProtectionName(PqProtection::UNPROTECTED)), "unprotected");
    BOOST_CHECK_EQUAL(std::string(PqProtectionName(PqProtection::UNPROTECTED_PERMANENT)), "unprotected_permanent");
    BOOST_CHECK_EQUAL(std::string(PQ_PREACTIVE_OUTPUT_ERROR),
                      "Refusing to create a PQ output before the PQ deployment is ACTIVE: such an output is anyone-can-spend at consensus level");
}

BOOST_AUTO_TEST_CASE(protection_follows_deployment_state)
{
    const int32_t signal = VERSIONBITS_TOP_BITS | (1 << Params().GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].bit);
    CBlockIndex* genesis = WITH_LOCK(cs_main, return ::ChainActive().Tip());
    std::vector<CBlockIndex> history(12);
    for (size_t i = 0; i < history.size(); ++i) {
        // history[i] has height i + 1. Heights 1-3 close the DEFINED period,
        // 4-6 signal in STARTED, 8-11 are LOCKED_IN, ACTIVE from height 12.
        history[i] = MakeIndex(i == 0 ? genesis : &history[i - 1], i >= 3 && i < 6 ? signal : VERSIONBITS_TOP_BITS);
    }

    // Defined, signalling, then ACTIVE: unprotected until the ACTIVE boundary.
    Consensus::Params params = Params().GetConsensus();
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime = 0;
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
    BOOST_CHECK(ProtectionAt(&history[0], params) == PqProtection::UNPROTECTED);
    BOOST_CHECK(ProtectionAt(&history[9], params) == PqProtection::UNPROTECTED);
    BOOST_CHECK(ProtectionAt(&history[10], params) == PqProtection::ACTIVE);
    BOOST_CHECK(ProtectionAt(&history[11], params) == PqProtection::ACTIVE);

    // Always active.
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    BOOST_CHECK(ProtectionAt(&history[0], params) == PqProtection::ACTIVE);

    // Undefined on this chain (nTimeout == 0, as on mainnet and testnet params
    // today): permanently unprotected at every height, even with signals.
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime = 0;
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout = 0;
    BOOST_CHECK(ProtectionAt(&history[0], params) == PqProtection::UNPROTECTED_PERMANENT);
    BOOST_CHECK(ProtectionAt(&history[11], params) == PqProtection::UNPROTECTED_PERMANENT);
    const Consensus::Params main_params = CreateChainParams(CBaseChainParams::MAIN)->GetConsensus();
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    // The synthetic history predates the main-genesis start time, so the
    // scheduled deployment is defined but not yet active or permanently failed.
    BOOST_CHECK(ProtectionAt(&history[11], main_params) == PqProtection::UNPROTECTED);
#else
    BOOST_CHECK(ProtectionAt(&history[11], main_params) == PqProtection::UNPROTECTED_PERMANENT);
#endif

    // FAILED: the timeout passes before lock-in. Still unprotected while
    // DEFINED, permanently unprotected once the first period has FAILED.
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime = 100;
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout = 2;
    BOOST_CHECK(ProtectionAt(&history[0], params) == PqProtection::UNPROTECTED);
    {
        LOCK(cs_main);
        versionbitscache.Clear();
        BOOST_CHECK(VersionBitsState(&history[11], params, Consensus::DEPLOYMENT_PQ_MLDSA, versionbitscache) == ThresholdState::FAILED);
        versionbitscache.Clear();
    }
    BOOST_CHECK(ProtectionAt(&history[11], params) == PqProtection::UNPROTECTED_PERMANENT);

    // Witness disabled: PQ can never activate.
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
    params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
    params.SegwitHeight = std::numeric_limits<int>::max();
    BOOST_CHECK(ProtectionAt(&history[0], params) == PqProtection::UNPROTECTED_PERMANENT);
}

BOOST_AUTO_TEST_CASE(builder_gate_uses_native_recognition)
{
    const std::vector<CTxOut> classical{CTxOut(LARGE_AMOUNT, p2pk)};
    const std::vector<CTxOut> pq{CTxOut(LARGE_AMOUNT, p2pk), CTxOut(LARGE_AMOUNT, PqScript())};
    const std::vector<CTxOut> wrapped{CTxOut(LARGE_AMOUNT, WrappedScript(PqScript()))};
    BOOST_CHECK(!HasPqWitnessOutput(classical));
    BOOST_CHECK(HasPqWitnessOutput(pq));
    // Known limit: only the P2SH hash is visible at creation time.
    BOOST_CHECK(!HasPqWitnessOutput(wrapped));

    SelectDeployment("pqmldsa:0:9223372036854775807"); // defined, not ACTIVE at genesis
    BOOST_CHECK(GetPqProtection() == PqProtection::UNPROTECTED);
    BOOST_CHECK(!IsPqPolicyAllowed());
    BOOST_CHECK(ArePqOutputsAllowed(classical));
    BOOST_CHECK(!ArePqOutputsAllowed(pq));
    BOOST_CHECK(ArePqOutputsAllowed(wrapped));

    SelectDeployment("pqmldsa:0:0"); // undefined
    BOOST_CHECK(GetPqProtection() == PqProtection::UNPROTECTED_PERMANENT);
    BOOST_CHECK(!ArePqOutputsAllowed(pq));

    SelectDeployment("pqmldsa:-1:-1"); // always active
    BOOST_CHECK(GetPqProtection() == PqProtection::ACTIVE);
    BOOST_CHECK(IsPqPolicyAllowed());
    BOOST_CHECK(ArePqOutputsAllowed(pq));
}

BOOST_AUTO_TEST_CASE(generate_rpcs_refuse_native_pq_coinbase_before_active)
{
    SelectDeployment("pqmldsa:0:9223372036854775807");
    const CScript pq_script = PqScript();
    CTxDestination destination;
    BOOST_REQUIRE(ExtractDestination(pq_script, destination));
    const int initial_height = WITH_LOCK(cs_main, return ::ChainActive().Height());

    CheckGenerateRefusal("generatetoaddress", EncodeDestination(destination));
    CheckGenerateRefusal("generatetodescriptor", "raw(" + HexStr(pq_script) + ")");

    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return ::ChainActive().Height()), initial_height);
}

BOOST_AUTO_TEST_CASE(mempool_refuses_before_active_for_every_reason)
{
    // Defined but not ACTIVE, and undefined (nTimeout == 0): the latter used to
    // skip the mempool rules entirely.
    uint8_t id = 0x10;
    for (const std::string vbparams : {"pqmldsa:0:9223372036854775807", "pqmldsa:0:0"}) {
        BOOST_TEST_MESSAGE("vbparams=" << vbparams);
        SelectDeployment(vbparams);
        BOOST_CHECK_EQUAL(Reason(PqFunding(id + 1)), "pqmldsa-not-active");
        BOOST_CHECK_EQUAL(Reason(NativePqSpend(id + 2)), "pqmldsa-not-active");
        BOOST_CHECK_EQUAL(Reason(WrappedPqSpend(id + 3)), "pqmldsa-not-active");
        // A classical transaction is unaffected.
        CMutableTransaction classical = Spend(COutPoint(uint256S(strprintf("%02x", id + 4)), 0), p2pk);
        AddTestCoin(classical.vin[0].prevout, p2pk);
        SignP2pk(classical);
        BOOST_CHECK_EQUAL(Reason(classical), "accepted");
        id += 0x10;
    }

    // ACTIVE: the same funding transaction is standard (should-accept direction).
    SelectDeployment("pqmldsa:-1:-1");
    BOOST_CHECK_EQUAL(Reason(PqFunding(0x41)), "accepted");
    // A spend now reaches script verification instead of the pre-ACTIVE rule.
    const std::string native = Reason(NativePqSpend(0x42));
    BOOST_CHECK(native != "pqmldsa-not-active" && native != "accepted");
    const std::string wrapped = Reason(WrappedPqSpend(0x43));
    BOOST_CHECK(wrapped != "pqmldsa-not-active" && wrapped != "accepted");
}

BOOST_AUTO_TEST_SUITE_END()
