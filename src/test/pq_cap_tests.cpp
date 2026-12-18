// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <init.h>
#include <miner.h>
#include <pow.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <undo.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>
#include <versionbits.h>

extern "C" {
#include <oqs/sig.h>
}

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace {

constexpr CAmount TEST_AMOUNT = 100000;

CScript PqScript()
{
    return CScript() << OP_1 << std::vector<unsigned char>(32, 0x42);
}

CScript WrappedScript(const CScript& redeem)
{
    return CScript() << OP_HASH160 << ToByteVector(CScriptID(redeem)) << OP_EQUAL;
}

CScript WrappedScriptSig(const CScript& redeem)
{
    return CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
}

CMutableTransaction Coinbase(const CScript& output = CScript() << OP_TRUE)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vout.emplace_back(TEST_AMOUNT, output);
    return tx;
}

CMutableTransaction Spend(const COutPoint& outpoint, const CScript& script_sig = CScript())
{
    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint, script_sig);
    tx.vout.emplace_back(TEST_AMOUNT - 10000, CScript() << OP_TRUE);
    return tx;
}

CMutableTransaction CoinstakeShapedSpend(const COutPoint& outpoint)
{
    CMutableTransaction tx = Spend(outpoint);
    tx.vout.clear();
    tx.vout.emplace_back();
    tx.vout[0].SetEmpty();
    tx.vout.emplace_back(TEST_AMOUNT - 10000, CScript() << OP_TRUE);
    return tx;
}

CBlock MakeBlock(const std::vector<CMutableTransaction>& transactions, const CScript& coinbase_output = CScript() << OP_TRUE)
{
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(Coinbase(coinbase_output)));
    for (const auto& tx : transactions) block.vtx.push_back(MakeTransactionRef(tx));
    return block;
}

CBlockIndex MakeIndex(CBlockIndex* previous)
{
    CBlockIndex index;
    index.pprev = previous;
    index.nHeight = previous ? previous->nHeight + 1 : 0;
    index.nTime = previous ? previous->nTime + 1 : 1;
    return index;
}

void AddTestCoin(CCoinsViewCache& view, const COutPoint& outpoint, const CScript& script, CAmount amount = TEST_AMOUNT)
{
    view.AddCoin(outpoint, Coin(CTxOut(amount, script), 1, false, false), false);
}

struct PqCapTestingSetup : RegTestingSetup {
    Consensus::Params ActiveParams() const
    {
        Consensus::Params params = Params().GetConsensus();
        params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        return params;
    }

    bool CheckCap(const CBlock& block, CBlockIndex& index, CCoinsViewCache& view,
                  const Consensus::Params& params, const std::string& expected_reason = "")
    {
        BlockValidationState state;
        const bool valid = CheckPqCapBlock(block, &index, view, params, state);
        BOOST_CHECK_EQUAL(valid, expected_reason.empty());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), expected_reason);
        return valid;
    }
};

struct OqsSigDeleter {
    void operator()(OQS_SIG* sig) const { OQS_SIG_free(sig); }
};

struct TestKey {
    const PqProfile* profile;
    std::vector<unsigned char> pubkey;
    std::vector<unsigned char> secret;
    CScript script;
};

TestKey MakeTestKey()
{
    const PqProfile* profile = GetPqProfile(PQ_PROFILE_ID_MLDSA65);
    BOOST_REQUIRE(profile != nullptr);
    std::unique_ptr<OQS_SIG, OqsSigDeleter> sig(OQS_SIG_new(profile->algorithm));
    BOOST_REQUIRE(sig != nullptr);
    TestKey key{profile, std::vector<unsigned char>(sig->length_public_key),
                std::vector<unsigned char>(sig->length_secret_key), CScript()};
    BOOST_REQUIRE_EQUAL(OQS_SIG_keypair(sig.get(), key.pubkey.data(), key.secret.data()), OQS_SUCCESS);
    key.script = CScript() << OP_1 << PqProgram(profile->id, key.pubkey);
    return key;
}

CMutableTransaction SignedPqSpend(const COutPoint& outpoint, CAmount amount, const TestKey& key)
{
    CMutableTransaction tx = Spend(outpoint);
    const uint256 bip143 = SignatureHash(key.script, tx, 0, SIGHASH_ALL, amount, SigVersion::WITNESS_V0);
    const uint256 sighash = PqSignatureHash(key.profile->id, bip143);
    std::unique_ptr<OQS_SIG, OqsSigDeleter> sig(OQS_SIG_new(key.profile->algorithm));
    BOOST_REQUIRE(sig != nullptr);
    std::vector<unsigned char> signature(sig->length_signature);
    size_t signature_size = 0;
    BOOST_REQUIRE_EQUAL(OQS_SIG_sign(sig.get(), signature.data(), &signature_size,
                                     sighash.begin(), sighash.size(), key.secret.data()), OQS_SUCCESS);
    BOOST_REQUIRE_EQUAL(signature_size, signature.size());
    tx.vin[0].scriptWitness.stack = {{key.profile->id}, key.pubkey, signature};
    return tx;
}

std::unique_ptr<const CChainParams> ActiveChainParams(uint64_t weight, const std::string& mode = "weight",
                                                       uint32_t window = 1, uint64_t window_max = 2)
{
    GlobalForcedArgsGuard args_guard;
    gArgs.ForceSetArg("-vbparams", "pqmldsa:-1:-1");
    gArgs.ForceSetArg("-pqcap", mode);
    gArgs.ForceSetArg("-pqcapweight", strprintf("%d", weight));
    gArgs.ForceSetArg("-pqcapcount", "2");
    gArgs.ForceSetArg("-pqcapwindow", strprintf("%d", window));
    gArgs.ForceSetArg("-pqcapwindowmax", strprintf("%d", window_max));
    return CreateChainParams(CBaseChainParams::REGTEST);
}

CBlockIndex* ProcessEmptyBlock(const CChainParams& chainparams, int tag)
{
    std::unique_ptr<CBlockTemplate> block_template =
        BlockAssembler(::mempool, chainparams).CreateNewBlock(CScript() << tag << OP_TRUE);
    BOOST_REQUIRE(block_template != nullptr);
    CBlock block = block_template->block;
    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, chainparams.GetConsensus())) ++block.nNonce;
    bool new_block = false;
    BOOST_REQUIRE(ProcessNewBlock(chainparams, std::make_shared<const CBlock>(block), true, &new_block));
    BOOST_REQUIRE(new_block);
    CBlockIndex* index = LookupBlockIndex(block.GetHash());
    BOOST_REQUIRE(index != nullptr);
    BOOST_REQUIRE(::ChainActive().Tip() == index);
    return index;
}

void AddAssemblerTransaction(CTxMemPool& pool, const CMutableTransaction& tx, CAmount fee_rate,
                             bool is_pq = false)
{
    const int64_t virtual_size = (GetTransactionWeight(CTransaction(tx)) + WITNESS_SCALE_FACTOR - 1) /
                                 WITNESS_SCALE_FACTOR;
    const CAmount fee = CFeeRate(fee_rate).GetFee(virtual_size);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(entry.Fee(fee).Time(GetTime()).Pq(is_pq).FromTx(tx));
}

bool BlockHasTransaction(const CBlockTemplate& block_template, const CMutableTransaction& tx)
{
    const uint256 hash = tx.GetHash();
    return std::any_of(block_template.block.vtx.begin(), block_template.block.vtx.end(),
                       [&](const CTransactionRef& entry) { return entry->GetHash() == hash; });
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_cap_tests, PqCapTestingSetup)

BOOST_AUTO_TEST_CASE(test_mempool_entry_helper_pq_flag)
{
    const CMutableTransaction tx = Spend(COutPoint(uint256S("02"), 0));
    TestMemPoolEntryHelper entry;
    BOOST_CHECK(!entry.FromTx(tx).IsPq());
    BOOST_CHECK(entry.Pq(true).FromTx(tx).IsPq());
    BOOST_CHECK(!entry.Pq(false).FromTx(tx).IsPq());
}

BOOST_AUTO_TEST_CASE(forced_argument_guard_restores_previous_state)
{
    GlobalForcedArgsGuard outer_guard;
    gArgs.ForceSetArg("-pqcapweight", "123");
    {
        GlobalForcedArgsGuard inner_guard;
        gArgs.ForceSetArg("-pqcapweight", "456");
        gArgs.ForceSetArg("-pqcap", "count");
        BOOST_CHECK_EQUAL(gArgs.GetArg("-pqcapweight", ""), "456");
        BOOST_CHECK_EQUAL(gArgs.GetArg("-pqcap", ""), "count");
    }
    BOOST_CHECK_EQUAL(gArgs.GetArg("-pqcapweight", ""), "123");
    BOOST_CHECK(!gArgs.IsArgSet("-pqcap"));
}

BOOST_AUTO_TEST_CASE(option_parsing)
{
    Consensus::Params params{};
    ArgsManager args;
    ParsePqCapArgs(args, CBaseChainParams::REGTEST, params);
    BOOST_CHECK(params.pqCapMode == Consensus::PqCapMode::WEIGHT);
    BOOST_CHECK_EQUAL(params.pqCapWeight, 400000);
    BOOST_CHECK_EQUAL(params.pqCapCount, 4);
    BOOST_CHECK_EQUAL(params.pqCapWindow, 24);
    BOOST_CHECK_EQUAL(params.pqCapWindowMax, 48);

    args.ForceSetArg("-pqcap", "count");
    args.ForceSetArg("-pqcapweight", "1");
    args.ForceSetArg("-pqcapcount", "2");
    args.ForceSetArg("-pqcapwindow", "3");
    args.ForceSetArg("-pqcapwindowmax", "4");
    ParsePqCapArgs(args, CBaseChainParams::REGTEST, params);
    BOOST_CHECK(params.pqCapMode == Consensus::PqCapMode::COUNT);
    BOOST_CHECK_EQUAL(params.pqCapWeight, 1);
    BOOST_CHECK_EQUAL(params.pqCapCount, 2);
    BOOST_CHECK_EQUAL(params.pqCapWindow, 3);
    BOOST_CHECK_EQUAL(params.pqCapWindowMax, 4);
    BOOST_CHECK_THROW(ParsePqCapArgs(args, CBaseChainParams::MAIN, params), std::runtime_error);

    const std::vector<std::pair<std::string, std::string>> invalid = {
        {"-pqcap", "bogus"}, {"-pqcapweight", "0"}, {"-pqcapweight", "4000001"},
        {"-pqcapweight", "abc"}, {"-pqcapcount", "1"}, {"-pqcapcount", "5"},
        {"-pqcapwindow", "0"}, {"-pqcapwindow", "257"},
        {"-pqcapwindowmax", "0"}, {"-pqcapwindowmax", "1000001"},
    };
    for (const auto& option : invalid) {
        Consensus::Params candidate{};
        ArgsManager bad;
        bad.ForceSetArg(option.first, option.second);
        BOOST_CHECK_THROW(ParsePqCapArgs(bad, CBaseChainParams::REGTEST, candidate), std::runtime_error);
    }
    {
        Consensus::Params candidate{};
        ArgsManager bad;
        bad.ForceSetArg("-pqcapwindowmax", "3");
        BOOST_CHECK_THROW(ParsePqCapArgs(bad, CBaseChainParams::REGTEST, candidate), std::runtime_error);
    }
    {
        Consensus::Params candidate{};
        ArgsManager repeated;
        repeated.AddArg("-pqcap=", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
        const char* argv[] = {"test", "-pqcap=weight", "-pqcap=count"};
        std::string error;
        BOOST_REQUIRE(repeated.ParseParameters(3, argv, error));
        BOOST_CHECK_THROW(ParsePqCapArgs(repeated, CBaseChainParams::REGTEST, candidate), std::runtime_error);
    }
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().pqCapWeight, 400000);
}

BOOST_AUTO_TEST_CASE(pq_deployment_window_is_per_network)
{
    for (const std::string& chain : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::REGTEST}) {
        const auto chainparams = CreateChainParams(chain);
        const Consensus::Params& params = chainparams->GetConsensus();
        const BIP9Stats stats = VersionBitsStatistics(nullptr, params, Consensus::DEPLOYMENT_PQ_MLDSA);
        if (chain == CBaseChainParams::REGTEST) {
            BOOST_CHECK_EQUAL(params.nPqMldsaConfirmationWindow, 4);
            BOOST_CHECK_EQUAL(params.nPqMldsaActivationThreshold, 3);
            BOOST_CHECK_EQUAL(stats.period, 4);
            BOOST_CHECK_EQUAL(stats.threshold, 3);
        } else {
            if (chain == CBaseChainParams::TESTNET) {
#ifdef ENABLE_PQ_TESTNET_SCHEDULE
                BOOST_CHECK(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout == Consensus::BIP9Deployment::NO_TIMEOUT);
                BOOST_CHECK_EQUAL(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime, 1596107187);
#else
                BOOST_CHECK_EQUAL(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout, 0);
#endif
            } else {
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
                BOOST_CHECK_EQUAL(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].bit, 3);
                BOOST_CHECK_EQUAL(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime, 1477265354);
                BOOST_CHECK(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout == Consensus::BIP9Deployment::NO_TIMEOUT);
#else
                BOOST_CHECK_EQUAL(params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout, 0);
#endif
            }
            BOOST_CHECK_EQUAL(params.nPqMldsaConfirmationWindow, params.nMinerConfirmationWindow);
            BOOST_CHECK_EQUAL(params.nPqMldsaActivationThreshold, params.nRuleChangeActivationThreshold);
            BOOST_CHECK_EQUAL(stats.period, params.nMinerConfirmationWindow);
            BOOST_CHECK_EQUAL(stats.threshold, params.nRuleChangeActivationThreshold);
            BOOST_CHECK(stats.period != 4);
            BOOST_CHECK(stats.threshold != 3);
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_deployment_marker_locks_window_and_threshold)
{
    const fs::path datadir = GetDataDir() / "pq-deployment-marker";
    BOOST_REQUIRE(fs::create_directories(datadir));
    const fs::path marker = datadir / PQ_PROFILE_DATADIR_FILENAME;
    const uint32_t bit65 = PqProfileMaskBit(PQ_PROFILE_ID_MLDSA65);
    std::string error;
    BOOST_REQUIRE(CheckPqProfileDatadir(datadir, bit65, false, error));

    const auto read_marker = [&marker]() {
        fsbridge::ifstream file(marker);
        BOOST_REQUIRE(file.is_open());
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(file, line)) lines.push_back(line);
        return lines;
    };
    const auto write_marker = [&marker](const std::vector<std::string>& lines) {
        fsbridge::ofstream file(marker, std::ios::out | std::ios::trunc);
        for (const std::string& line : lines) file << line << "\n";
        file.close();
        BOOST_REQUIRE(static_cast<bool>(file));
    };

    const std::vector<std::string> original = read_marker();
    BOOST_REQUIRE_EQUAL(original.size(), 8U);
    BOOST_CHECK_EQUAL(original[6], "pq_mldsa_confirmation_window=4");
    BOOST_CHECK_EQUAL(original[7], "pq_mldsa_activation_threshold=3");

    auto changed = original;
    changed[6] = "pq_mldsa_confirmation_window=5";
    write_marker(changed);
    BOOST_CHECK(!CheckPqProfileDatadir(datadir, bit65, false, error));
    BOOST_CHECK(error.find("Regtest PQ deployment mismatch:") != std::string::npos);
    BOOST_CHECK(error.find("window=5,threshold=3") != std::string::npos);
    BOOST_CHECK(error.find("window=4,threshold=3") != std::string::npos);
    BOOST_CHECK(error.find("-reindex") != std::string::npos);

    changed = original;
    changed[7] = "pq_mldsa_activation_threshold=2";
    write_marker(changed);
    BOOST_CHECK(!CheckPqProfileDatadir(datadir, bit65, false, error));
    BOOST_CHECK(error.find("window=4,threshold=2") != std::string::npos);
    BOOST_CHECK(error.find("window=4,threshold=3") != std::string::npos);

    // The six-line marker from an older build has unknown deployment history
    // and fails closed.
    write_marker(std::vector<std::string>(original.begin(), original.begin() + 6));
    BOOST_CHECK(!CheckPqProfileDatadir(datadir, bit65, false, error));
    BOOST_CHECK(error.find("Invalid PQ profile marker") != std::string::npos);
    BOOST_CHECK(error.find("-reindex") != std::string::npos);
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, true, error));
    BOOST_CHECK_EQUAL(read_marker().size(), 8U);
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, false, error));
}

BOOST_AUTO_TEST_CASE(weight_exact_boundary)
{
    Consensus::Params params = ActiveParams();
    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint outpoint(uint256S("01"), 0);
    AddTestCoin(view, outpoint, PqScript());
    const CBlock block = MakeBlock({Spend(outpoint)});
    params.pqCapWeight = GetTransactionWeight(*block.vtx[1]);
    CBlockIndex index = MakeIndex(::ChainActive().Tip());
    BOOST_CHECK(CheckCap(block, index, view, params));
    BOOST_CHECK_EQUAL(index.nPqTxCount, 1);
    --params.pqCapWeight;
    BOOST_CHECK(!CheckCap(block, index, view, params, "bad-pqcap-weight"));
}

BOOST_AUTO_TEST_CASE(count_and_window_boundaries)
{
    Consensus::Params params = ActiveParams();
    params.pqCapMode = Consensus::PqCapMode::COUNT;
    params.pqCapCount = 2;
    params.pqCapWindow = 3;
    params.pqCapWindowMax = 4;
    CCoinsView base;
    CCoinsViewCache view(&base);
    std::vector<CMutableTransaction> spends;
    for (int i = 1; i <= 3; ++i) {
        const COutPoint outpoint(uint256S(strprintf("%02d", i)), 0);
        AddTestCoin(view, outpoint, PqScript());
        spends.push_back(Spend(outpoint));
    }
    CBlockIndex history[2];
    history[0] = MakeIndex(::ChainActive().Tip());
    history[1] = MakeIndex(&history[0]);
    history[0].nPqTxCount = 1;
    history[1].nPqTxCount = 1;
    CBlockIndex index = MakeIndex(&history[1]);
    BOOST_CHECK(CheckCap(MakeBlock({spends[0], spends[1]}), index, view, params));
    params.pqCapWindowMax = 3;
    BOOST_CHECK(!CheckCap(MakeBlock({spends[0], spends[1]}), index, view, params, "bad-pqcap-window"));
    params.pqCapWindowMax = 4;
    BOOST_CHECK(!CheckCap(MakeBlock(spends), index, view, params, "bad-pqcap-count"));

    history[0].nPqTxCount = 2;
    uint64_t window = 0;
    BOOST_CHECK(GetPqWindowCount(&history[1], 2, params, window));
    BOOST_CHECK_EQUAL(window, 3);
    BOOST_CHECK(GetPqWindowCount(&history[1], 1, params, window));
    BOOST_CHECK_EQUAL(window, 1);
}

BOOST_AUTO_TEST_CASE(window_restart_always_active_genesis_terminator)
{
    LOCK(cs_main);
    Consensus::Params params = ActiveParams();
    params.pqCapMode = Consensus::PqCapMode::COUNT;
    params.pqCapWindow = 24;

    // Simulate the in-memory state after a restart on a chain shorter than the
    // window. Genesis has an unknown cached count and no undo data to read.
    CBlockIndex genesis = MakeIndex(nullptr);
    CBlockIndex tip = MakeIndex(&genesis);
    genesis.nPqTxCount = -1;
    genesis.nUndoPos = 0;
    tip.nPqTxCount = 0;

    uint64_t window = 1;
    BOOST_CHECK(GetPqWindowCount(&tip, params.pqCapWindow - 1, params, window));
    BOOST_CHECK_EQUAL(window, 0);
    BOOST_CHECK_EQUAL(genesis.nPqTxCount, 0);
}

BOOST_AUTO_TEST_CASE(classification_and_same_block_inputs)
{
    Consensus::Params params = ActiveParams();
    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint classical(uint256S("11"), 0);
    const COutPoint native(uint256S("12"), 0);
    const COutPoint wrapped(uint256S("13"), 0);
    AddTestCoin(view, classical, CScript() << OP_TRUE);
    AddTestCoin(view, native, PqScript());
    AddTestCoin(view, wrapped, WrappedScript(PqScript()));

    CMutableTransaction mixed = Spend(native);
    mixed.vin.emplace_back(classical);
    CBlock block = MakeBlock({mixed});
    params.pqCapWeight = GetTransactionWeight(*block.vtx[1]);
    CBlockIndex index = MakeIndex(::ChainActive().Tip());
    BOOST_CHECK(CheckCap(block, index, view, params));
    --params.pqCapWeight;
    BOOST_CHECK(!CheckCap(block, index, view, params, "bad-pqcap-weight"));

    CMutableTransaction funding = Spend(classical);
    funding.vout[0].scriptPubKey = PqScript();
    params.pqCapWeight = 1;
    BOOST_CHECK(CheckCap(MakeBlock({funding}), index, view, params));

    CMutableTransaction wrapped_spend = Spend(wrapped, WrappedScriptSig(PqScript()));
    block = MakeBlock({wrapped_spend});
    params.pqCapWeight = GetTransactionWeight(*block.vtx[1]);
    BOOST_CHECK(CheckCap(block, index, view, params));
    --params.pqCapWeight;
    BOOST_CHECK(!CheckCap(block, index, view, params, "bad-pqcap-weight"));

    CMutableTransaction same_block_spend = Spend(COutPoint(funding.GetHash(), 0));
    block = MakeBlock({funding, same_block_spend});
    params.pqCapWeight = GetTransactionWeight(*block.vtx[2]);
    BOOST_CHECK(CheckCap(block, index, view, params));
    --params.pqCapWeight;
    BOOST_CHECK(!CheckCap(block, index, view, params, "bad-pqcap-weight"));

    CBlockUndo undo;
    undo.vtxundo.resize(2);
    undo.vtxundo[0].vprevout.emplace_back(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false);
    undo.vtxundo[1].vprevout.emplace_back(funding.vout[0], 1, false, false);
    uint32_t reconstructed = 0;
    BOOST_CHECK(RecomputePqTxCount(block, undo, reconstructed));
    BOOST_CHECK_EQUAL(reconstructed, 1);
}

BOOST_AUTO_TEST_CASE(two_pq_inputs_count_once)
{
    Consensus::Params params = ActiveParams();
    params.pqCapMode = Consensus::PqCapMode::COUNT;
    params.pqCapCount = 2;
    params.pqCapWindow = 1;
    params.pqCapWindowMax = 1;
    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint first(uint256S("45"), 0);
    const COutPoint second(uint256S("46"), 0);
    AddTestCoin(view, first, PqScript());
    AddTestCoin(view, second, PqScript());
    CMutableTransaction spend = Spend(first);
    spend.vin.emplace_back(second);
    const CBlock block = MakeBlock({spend});
    CBlockIndex index = MakeIndex(::ChainActive().Tip());
    BOOST_CHECK(CheckCap(block, index, view, params));
    BOOST_CHECK_EQUAL(index.nPqTxCount, 1);

    CBlockUndo undo;
    undo.vtxundo.resize(1);
    undo.vtxundo[0].vprevout.emplace_back(CTxOut(TEST_AMOUNT, PqScript()), 1, false, false);
    undo.vtxundo[0].vprevout.emplace_back(CTxOut(TEST_AMOUNT, PqScript()), 1, false, false);
    uint32_t reconstructed = 0;
    BOOST_CHECK(RecomputePqTxCount(block, undo, reconstructed));
    BOOST_CHECK_EQUAL(reconstructed, 1);
}

BOOST_AUTO_TEST_CASE(malformed_first_transaction_fails_closed)
{
    CBlock malformed;
    malformed.vtx.push_back(MakeTransactionRef(Spend(COutPoint(uint256S("47"), 0))));
    CBlockUndo undo;
    BOOST_REQUIRE(undo.vtxundo.size() == malformed.vtx.size() - 1);
    uint32_t count = 123;
    BOOST_CHECK(!RecomputePqTxCount(malformed, undo, count));
    BOOST_CHECK_EQUAL(count, 0);
}

BOOST_AUTO_TEST_CASE(coinbase_and_coinstake_output_bans)
{
    Consensus::Params params = ActiveParams();
    CCoinsView base;
    CCoinsViewCache view(&base);
    CBlockIndex index = MakeIndex(::ChainActive().Tip());
    BOOST_CHECK(!CheckCap(MakeBlock({}, PqScript()), index, view, params, "bad-pqmldsa-coinbase-output"));

    const COutPoint classical(uint256S("21"), 0);
    AddTestCoin(view, classical, CScript() << OP_TRUE);
    CMutableTransaction coinstake = Spend(classical);
    coinstake.vout.clear();
    coinstake.vout.emplace_back();
    coinstake.vout[0].SetEmpty();
    coinstake.vout.emplace_back(TEST_AMOUNT, PqScript());
    CBlock block = MakeBlock({coinstake});
    block.prevoutStake = classical;
    BOOST_CHECK(!CheckCap(block, index, view, params, "bad-pqmldsa-coinstake-output"));
}

BOOST_AUTO_TEST_CASE(pow_coinstake_shape_is_an_ordinary_pq_spend)
{
    Consensus::Params params = ActiveParams();
    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint pq_outpoint(uint256S("23"), 0);
    AddTestCoin(view, pq_outpoint, PqScript());
    const CMutableTransaction pow_spend = CoinstakeShapedSpend(pq_outpoint);

    CBlock pow_block = MakeBlock({pow_spend});
    BOOST_REQUIRE(pow_block.vtx[1]->IsCoinStake());
    BOOST_REQUIRE(pow_block.IsProofOfWork());
    CBlockIndex pow_index = MakeIndex(::ChainActive().Tip());
    params.pqCapWeight = GetTransactionWeight(*pow_block.vtx[1]) - 1;
    BOOST_CHECK(!CheckCap(pow_block, pow_index, view, params, "bad-pqcap-weight"));
    ++params.pqCapWeight;
    BOOST_CHECK(CheckCap(pow_block, pow_index, view, params));
    BOOST_CHECK_EQUAL(pow_index.nPqTxCount, 1);

    CBlockUndo pow_undo;
    pow_undo.vtxundo.resize(1);
    pow_undo.vtxundo[0].vprevout.emplace_back(CTxOut(TEST_AMOUNT, PqScript()), 1, false, false);
    uint32_t reconstructed = 0;
    BOOST_CHECK(RecomputePqTxCount(pow_block, pow_undo, reconstructed));
    BOOST_CHECK_EQUAL(reconstructed, 1);

    // The actual PoS coinstake remains excluded, including on disk rebuild.
    const COutPoint classical_outpoint(uint256S("24"), 0);
    AddTestCoin(view, classical_outpoint, CScript() << OP_TRUE);
    CBlock pos_block = MakeBlock({CoinstakeShapedSpend(classical_outpoint)});
    pos_block.prevoutStake = classical_outpoint;
    BOOST_REQUIRE(pos_block.IsProofOfStake());
    CBlockIndex pos_index = MakeIndex(::ChainActive().Tip());
    params.pqCapWeight = 1;
    BOOST_CHECK(CheckCap(pos_block, pos_index, view, params));
    BOOST_CHECK_EQUAL(pos_index.nPqTxCount, 0);

    CBlockUndo pos_undo;
    pos_undo.vtxundo.resize(1);
    pos_undo.vtxundo[0].vprevout.emplace_back(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false);
    reconstructed = 100;
    BOOST_CHECK(RecomputePqTxCount(pos_block, pos_undo, reconstructed));
    BOOST_CHECK_EQUAL(reconstructed, 0);
}

BOOST_AUTO_TEST_CASE(post_signing_coinstake_output_guard)
{
    const COutPoint classical(uint256S("22"), 0);
    CMutableTransaction coinstake = Spend(classical);
    coinstake.vout.clear();
    coinstake.vout.emplace_back();
    coinstake.vout[0].SetEmpty();
    coinstake.vout.emplace_back(TEST_AMOUNT, PqScript());
    CBlock block = MakeBlock({coinstake});
    block.prevoutStake = classical;

    BlockValidationState state;
    BOOST_CHECK(!CheckPqCoinstakeOutput(block, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-pqmldsa-coinstake-output");

    coinstake.vout[1].scriptPubKey = CScript() << OP_TRUE;
    block.vtx[1] = MakeTransactionRef(coinstake);
    state = BlockValidationState();
    BOOST_CHECK(CheckPqCoinstakeOutput(block, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "");
}

BOOST_AUTO_TEST_CASE(inactive_before_activation)
{
    Consensus::Params params = Params().GetConsensus();
    params.pqCapWeight = 1;
    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint outpoint(uint256S("31"), 0);
    AddTestCoin(view, outpoint, PqScript());
    CBlockIndex index = MakeIndex(::ChainActive().Tip());
    BOOST_CHECK(CheckCap(MakeBlock({Spend(outpoint)}), index, view, params));
    BOOST_CHECK_EQUAL(index.nPqTxCount, 0);
}

BOOST_AUTO_TEST_CASE(window_reorg_branch)
{
    Consensus::Params params = ActiveParams();
    params.pqCapMode = Consensus::PqCapMode::COUNT;
    params.pqCapCount = 2;
    params.pqCapWindow = 3;
    params.pqCapWindowMax = 2;
    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint outpoint(uint256S("41"), 0);
    AddTestCoin(view, outpoint, PqScript());

    CBlockIndex disconnected[2];
    disconnected[0] = MakeIndex(::ChainActive().Tip());
    disconnected[1] = MakeIndex(&disconnected[0]);
    disconnected[0].nPqTxCount = 2;
    disconnected[1].nPqTxCount = 0;
    CBlockIndex old_candidate = MakeIndex(&disconnected[1]);
    BOOST_CHECK(!CheckCap(MakeBlock({Spend(outpoint)}), old_candidate, view, params, "bad-pqcap-window"));

    CBlockIndex replacement[2];
    replacement[0] = MakeIndex(::ChainActive().Tip());
    replacement[1] = MakeIndex(&replacement[0]);
    replacement[0].nPqTxCount = 0;
    replacement[1].nPqTxCount = 0;
    CBlockIndex new_candidate = MakeIndex(&replacement[1]);
    BOOST_CHECK(CheckCap(MakeBlock({Spend(outpoint)}), new_candidate, view, params));
    uint64_t window = 0;
    BOOST_CHECK(GetPqWindowCount(&replacement[1], 2, params, window));
    BOOST_CHECK_EQUAL(window, 0);
}

BOOST_AUTO_TEST_CASE(window_activation_straddle)
{
    // Stack-allocated indexes must not reuse threshold-cache entries from an
    // earlier fixture whose stack happened to occupy the same addresses.
    versionbitscache.Clear();
    Consensus::Params params = Params().GetConsensus();
    params.pqCapMode = Consensus::PqCapMode::COUNT;
    params.pqCapCount = 2;
    params.pqCapWindow = 3;
    params.pqCapWindowMax = 2;
    std::vector<CBlockIndex> history(12);
    for (size_t i = 0; i < history.size(); ++i) {
        history[i] = MakeIndex(i == 0 ? ::ChainActive().Tip() : &history[i - 1]);
        history[i].prevoutStake.n = 0;
        history[i].nVersion = VERSIONBITS_TOP_BITS;
        // Blocks 1-3 are the initial DEFINED period. Signal in the first
        // STARTED period (blocks 4-7), then pass the LOCKED_IN period.
        if (i >= 3 && i < 6) history[i].nVersion |= 1U << params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].bit;
    }
    BOOST_REQUIRE(!IsPqMldsaActiveAfter(&history[9], params));
    BOOST_REQUIRE(IsPqMldsaActiveAfter(&history[10], params));
    history[10].nPqTxCount = 100; // Pre-cap block: must not enter the window.
    history[11].nPqTxCount = 1;   // First block whose parent is ACTIVE.
    uint64_t window = 0;
    BOOST_CHECK(GetPqWindowCount(&history[11], 3, params, window));
    BOOST_CHECK_EQUAL(window, 1);

    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint outpoint(uint256S("48"), 0);
    AddTestCoin(view, outpoint, PqScript());
    CBlockIndex candidate = MakeIndex(&history[11]);
    BOOST_CHECK(CheckCap(MakeBlock({Spend(outpoint)}), candidate, view, params));
    versionbitscache.Clear();
}

BOOST_AUTO_TEST_CASE(window_disk_rebuild_and_fail_closed)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint outpoint(uint256S("49"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), outpoint, key.script);
    const CMutableTransaction spend = SignedPqSpend(outpoint, TEST_AMOUNT, key);
    TestMemPoolEntryHelper entry;
    m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).Pq(true).FromTx(spend));
    const auto chainparams = ActiveChainParams(400000, "count", 3, 4);
    CBlockIndex* connected = ProcessEmptyBlock(*chainparams, 1);
    BOOST_REQUIRE_EQUAL(connected->nPqTxCount, 1);

    connected->nPqTxCount = -1;
    uint64_t window = 0;
    BOOST_CHECK(GetPqWindowCount(connected, 1, chainparams->GetConsensus(), window));
    BOOST_CHECK_EQUAL(window, 1);
    BOOST_CHECK_EQUAL(connected->nPqTxCount, 1);

    // Missing undo data makes the bounded rebuild fail closed. Consensus still
    // requires the history for a classical-only candidate in count mode.
    connected->nPqTxCount = -1;
    connected->nUndoPos = 0;
    BOOST_CHECK(!GetPqWindowCount(connected, 1, chainparams->GetConsensus(), window));
    CBlockIndex candidate = MakeIndex(connected);
    CheckCap(MakeBlock({}), candidate, ::ChainstateActive().CoinsTip(),
             chainparams->GetConsensus(), "bad-pqcap-window-history");
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(window_real_disconnect_invalidate_reconsider)
{
    LOCK(cs_main);
    const auto chainparams = ActiveChainParams(400000, "count", 3, 4);
    CBlockIndex* old_first = ProcessEmptyBlock(*chainparams, 1);
    CBlockIndex* old_tip = ProcessEmptyBlock(*chainparams, 2);
    old_first->nPqTxCount = 2;
    old_tip->nPqTxCount = 2;

    BlockValidationState state;
    BOOST_REQUIRE(InvalidateBlock(state, *chainparams, old_tip));
    BOOST_REQUIRE(::ChainActive().Tip() == old_first);
    BOOST_CHECK_EQUAL(old_tip->nPqTxCount, 2); // Branch-intrinsic across DisconnectBlock.
    ResetBlockFailureFlags(old_tip); // Same path as the reconsiderblock RPC.
    BOOST_REQUIRE(ActivateBestChain(state, *chainparams));
    BOOST_REQUIRE(::ChainActive().Tip() == old_tip);

    BOOST_REQUIRE(InvalidateBlock(state, *chainparams, old_first));
    BOOST_REQUIRE(::ChainActive().Tip() == ::ChainActive().Genesis());
    CBlockIndex* replacement = nullptr;
    for (int tag = 10; tag <= 12; ++tag) replacement = ProcessEmptyBlock(*chainparams, tag);
    replacement->nPqTxCount = 1;
    replacement->pprev->nPqTxCount = 1;
    uint64_t window = 0;
    BOOST_CHECK(GetPqWindowCount(replacement, 2, chainparams->GetConsensus(), window));
    BOOST_CHECK_EQUAL(window, 2); // Sum this branch, never the disconnected heavier counts.
    ResetBlockFailureFlags(old_first);
    BOOST_REQUIRE(ActivateBestChain(state, *chainparams));
    BOOST_CHECK(::ChainActive().Tip() == replacement);
}

BOOST_AUTO_TEST_CASE(staker_priority_guard_restores_on_every_scope_exit)
{
    std::vector<int> requested_priorities;
    auto set_priority = [&](int priority) { requested_priorities.push_back(priority); };
    auto signing_scope = [&](bool return_early) {
        StakerThreadPriorityGuard priority_guard(set_priority);
        BOOST_CHECK_EQUAL(requested_priorities.back(), THREAD_PRIORITY_ABOVE_NORMAL);
        if (return_early) return;
    };

    signing_scope(false);
    signing_scope(true); // A break or return in the staker has the same RAII semantics.
    BOOST_REQUIRE_EQUAL(requested_priorities.size(), 4);
    BOOST_CHECK_EQUAL(requested_priorities[1], THREAD_PRIORITY_LOWEST);
    BOOST_CHECK_EQUAL(requested_priorities[3], THREAD_PRIORITY_LOWEST);
}

BOOST_AUTO_TEST_CASE(staker_retries_after_window_history_recovers)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const auto chainparams = ActiveChainParams(400000, "count", 3, 4);
    CBlockIndex* connected = ProcessEmptyBlock(*chainparams, 1);
    const unsigned int undo_pos = connected->nUndoPos;
    connected->nPqTxCount = -1;
    connected->nUndoPos = 0;

    BlockTemplateError error = BlockTemplateError::NONE;
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(
            CScript() << OP_TRUE, true, nullptr, 0, false, &error);
    BOOST_CHECK(block == nullptr);
    BOOST_CHECK(error == BlockTemplateError::PQ_WINDOW_HISTORY_UNAVAILABLE);
    BOOST_CHECK(IsRetryableBlockTemplateError(error));
    BOOST_CHECK(!IsRetryableBlockTemplateError(BlockTemplateError::NONE));

    // A transient read failure must not permanently disable later templates.
    connected->nUndoPos = undo_pos;
    block = BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(
        CScript() << OP_TRUE, true, nullptr, 0, false, &error);
    BOOST_CHECK(block != nullptr);
    BOOST_CHECK(error == BlockTemplateError::NONE);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_skips_over_cap_packages)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    std::vector<CMutableTransaction> spends;
    for (int i = 0; i < 2; ++i) {
        const COutPoint outpoint(uint256S(strprintf("5%d", i)), 0);
        AddTestCoin(::ChainstateActive().CoinsTip(), outpoint, key.script);
        spends.push_back(SignedPqSpend(outpoint, TEST_AMOUNT, key));
    }
    TestMemPoolEntryHelper entry;
    for (const auto& tx : spends) {
        m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).Pq(true).FromTx(tx));
    }
    const auto chainparams = ActiveChainParams(GetTransactionWeight(CTransaction(spends[0])));
    std::unique_ptr<CBlockTemplate> block = BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 2);

    m_node.mempool->clear();
    const COutPoint classical(uint256S("60"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), classical, CScript() << OP_TRUE);
    CMutableTransaction parent = Spend(classical);
    parent.vout[0].nValue = TEST_AMOUNT;
    parent.vout[0].scriptPubKey = key.script;
    CMutableTransaction child = SignedPqSpend(COutPoint(parent.GetHash(), 0), TEST_AMOUNT, key);
    m_node.mempool->addUnchecked(entry.Fee(0).Time(GetTime()).Pq(false).FromTx(parent));
    m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).Pq(true).FromTx(child));
    const auto package_params = ActiveChainParams(GetTransactionWeight(CTransaction(child)) - 1);
    block = BlockAssembler(*m_node.mempool, *package_params).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 1);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_count_and_window_skip)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const auto chainparams = ActiveChainParams(400000, "count", 3, 3);
    CBlockIndex* first = ProcessEmptyBlock(*chainparams, 1);
    CBlockIndex* second = ProcessEmptyBlock(*chainparams, 2);
    first->nPqTxCount = 1;
    second->nPqTxCount = 1;
    const TestKey key = MakeTestKey();
    TestMemPoolEntryHelper entry;
    for (int i = 0; i < 3; ++i) {
        const COutPoint outpoint(uint256S(strprintf("7%d", i)), 0);
        AddTestCoin(::ChainstateActive().CoinsTip(), outpoint, key.script);
        CMutableTransaction tx = SignedPqSpend(outpoint, TEST_AMOUNT, key);
        m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).Pq(true).FromTx(tx));
    }
    // Two ancestors contribute one each. The candidate therefore has room for
    // only one of the three spends, despite the per-block count limit being 2.
    std::unique_ptr<CBlockTemplate> block = BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 2);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_low_classical_fee_does_not_stop_pq)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint classical_out(uint256S("81"), 0);
    const COutPoint pq_out(uint256S("82"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), classical_out, CScript() << OP_TRUE);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, key.script);
    const CMutableTransaction classical = Spend(classical_out);
    const CMutableTransaction pq = SignedPqSpend(pq_out, TEST_AMOUNT, key);

    // The classical package sorts first, but is below its explicitly raised
    // classical minimum. The PQ package is above its own 2000 sat/kvB minimum.
    AddAssemblerTransaction(*m_node.mempool, classical, 2250);
    AddAssemblerTransaction(*m_node.mempool, pq, 2000, true);
    BlockAssembler::Options options;
    options.blockMinFeeRate = CFeeRate(2500);
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    const auto chainparams = ActiveChainParams(400000);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK(BlockHasTransaction(*block, pq));
    BOOST_CHECK(!BlockHasTransaction(*block, classical));
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_low_pq_fee_does_not_stop_classical)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint pq_out(uint256S("83"), 0);
    const COutPoint classical_out(uint256S("84"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, key.script);
    AddTestCoin(::ChainstateActive().CoinsTip(), classical_out, CScript() << OP_TRUE);
    const CMutableTransaction pq = SignedPqSpend(pq_out, TEST_AMOUNT, key);
    const CMutableTransaction classical = Spend(classical_out);

    // The 1500 sat/kvB PQ package sorts first and is below the PQ minimum,
    // while the classical package is above the classical 1000 sat/kvB minimum.
    AddAssemblerTransaction(*m_node.mempool, pq, 1500, true);
    AddAssemblerTransaction(*m_node.mempool, classical, 1200);
    const auto chainparams = ActiveChainParams(400000);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK(BlockHasTransaction(*block, classical));
    BOOST_CHECK(!BlockHasTransaction(*block, pq));
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_cap_skip_survives_failure_cutoff)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    uint64_t one_pq_weight = 0;
    for (int i = 0; i < 1002; ++i) {
        const COutPoint outpoint(uint256S(strprintf("9%04d", i)), 0);
        AddTestCoin(::ChainstateActive().CoinsTip(), outpoint, key.script);
        const CMutableTransaction tx = SignedPqSpend(outpoint, TEST_AMOUNT, key);
        if (i == 0) one_pq_weight = GetTransactionWeight(CTransaction(tx));
        AddAssemblerTransaction(*m_node.mempool, tx, 3000, true);
    }
    const COutPoint classical_out(uint256S("a000"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), classical_out, CScript() << OP_TRUE);
    const CMutableTransaction classical = Spend(classical_out);
    AddAssemblerTransaction(*m_node.mempool, classical, 2500);

    // One PQ transaction fits. The remaining 1001 candidates are skipped at the
    // cap while the block is near the small test limit; classical must survive.
    BlockAssembler::Options options;
    options.nBlockMaxWeight = 12000;
    const auto chainparams = ActiveChainParams(one_pq_weight);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK(BlockHasTransaction(*block, classical));
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 3);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_cpfp_cannot_pull_pq_parent_past_cap)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint pq_out(uint256S("b001"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, key.script);
    const CMutableTransaction parent = SignedPqSpend(pq_out, TEST_AMOUNT, key);
    const CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0));
    TestMemPoolEntryHelper entry;
    m_node.mempool->addUnchecked(entry.Fee(1000).Time(GetTime()).Pq(true).FromTx(parent));
    m_node.mempool->addUnchecked(entry.Fee(9000).Time(GetTime()).Pq(false).FromTx(child));
    const auto chainparams = ActiveChainParams(GetTransactionWeight(CTransaction(parent)) - 1);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 1);
    BOOST_CHECK(!BlockHasTransaction(*block, parent));
    BOOST_CHECK(!BlockHasTransaction(*block, child));
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_cpfp_package_included_atomically)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint pq_out(uint256S("b002"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, key.script);
    const CMutableTransaction parent = SignedPqSpend(pq_out, TEST_AMOUNT, key);
    const CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0));
    TestMemPoolEntryHelper entry;
    m_node.mempool->addUnchecked(entry.Fee(1000).Time(GetTime()).Pq(true).FromTx(parent));
    m_node.mempool->addUnchecked(entry.Fee(9000).Time(GetTime()).Pq(false).FromTx(child));
    const auto chainparams = ActiveChainParams(GetTransactionWeight(CTransaction(parent)));
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_REQUIRE_EQUAL(block->block.vtx.size(), 3);
    BOOST_CHECK(block->block.vtx[1]->GetHash() == parent.GetHash());
    BOOST_CHECK(block->block.vtx[2]->GetHash() == child.GetHash());
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_final_pq_recount_guard)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint pq_out(uint256S("c001"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, key.script);
    const CMutableTransaction pq = SignedPqSpend(pq_out, TEST_AMOUNT, key);
    AddAssemblerTransaction(*m_node.mempool, pq, 3000, true);

    BlockAssembler::Options options;
    options.fSkipPqCapForTesting = true;
    const auto rejecting_params = ActiveChainParams(GetTransactionWeight(CTransaction(pq)) - 1);
    BlockTemplateError error = BlockTemplateError::NONE;
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *rejecting_params, options).CreateNewBlock(
            CScript() << OP_TRUE, true, nullptr, 0, true, &error);
    BOOST_CHECK(block == nullptr);
    BOOST_CHECK(error == BlockTemplateError::PQ_CAP_INVALID);
    BOOST_CHECK(IsRetryableBlockTemplateError(error));

    m_node.mempool->clear();
    const COutPoint valid_out(uint256S("c002"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), valid_out, key.script);
    const CMutableTransaction valid_pq = SignedPqSpend(valid_out, TEST_AMOUNT, key);
    AddAssemblerTransaction(*m_node.mempool, valid_pq, 3000, true);
    const auto valid_params = ActiveChainParams(GetTransactionWeight(CTransaction(valid_pq)));
    error = BlockTemplateError::PQ_CAP_INVALID;
    block = BlockAssembler(*m_node.mempool, *valid_params).CreateNewBlock(
        CScript() << OP_TRUE, true, nullptr, 0, true, &error);
    BOOST_CHECK(block != nullptr);
    BOOST_CHECK(error == BlockTemplateError::NONE);
    block = BlockAssembler(*m_node.mempool, *valid_params).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_CHECK(block != nullptr);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_classical_only_failure_cutoff_is_bounded)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    for (int i = 0; i < 1002; ++i) {
        const CMutableTransaction tx = Spend(COutPoint(uint256S(strprintf("d%04d", i)), 0));
        AddAssemblerTransaction(*m_node.mempool, tx, 3000);
    }

    BlockAssembler::Options options;
    options.nBlockMaxWeight = 4000;
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    const auto chainparams = ActiveChainParams(400000);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 1);
    // The common streak stops after 1001 expensive failures; the old AND
    // condition instead evaluated all 1002 entries because the PQ streak was 0.
    BOOST_CHECK_EQUAL(stats.packages_tested, 1001);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_classical_failure_streak_does_not_stop_pq)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const CMutableTransaction filler = Spend(COutPoint(uint256S("e000"), 0));
    CMutableTransaction large = Spend(COutPoint(uint256S("e001"), 0));
    large.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>(1000, 0x24);
    const COutPoint pq_out(uint256S("e002"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, PqScript());
    const CMutableTransaction pq = Spend(pq_out);

    const uint64_t filler_weight = GetTransactionWeight(CTransaction(filler));
    const uint64_t large_weight = GetTransactionWeight(CTransaction(large));
    const uint64_t pq_weight = GetTransactionWeight(CTransaction(pq));
    BOOST_REQUIRE(large_weight > pq_weight + 1);
    BOOST_REQUIRE(pq_weight + 1 < 4000);

    AddAssemblerTransaction(*m_node.mempool, filler, 10000);
    for (int i = 0; i < 1001; ++i) {
        CMutableTransaction candidate = large;
        candidate.vin[0].prevout = COutPoint(uint256S(strprintf("e1%04d", i)), 0);
        AddAssemblerTransaction(*m_node.mempool, candidate, 5000);
    }
    AddAssemblerTransaction(*m_node.mempool, pq, 3000, true);

    BlockAssembler::Options options;
    // After the filler, less than 4000 WU remains. Every large classical
    // package fails, while the small PQ package still fits exactly within the
    // remaining space. PoS avoids script validation of this synthetic shape.
    options.nBlockMaxWeight = 4000 + filler_weight + pq_weight + 1;
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    const auto chainparams = ActiveChainParams(400000);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(
            CScript() << OP_TRUE, true);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK(BlockHasTransaction(*block, filler));
    BOOST_CHECK(BlockHasTransaction(*block, pq));
    BOOST_CHECK_EQUAL(stats.packages_tested, 1003);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_below_min_fee_cutoff_is_bounded)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    for (int i = 0; i < 8; ++i) {
        const CMutableTransaction tx = Spend(COutPoint(uint256S(strprintf("f0%02d", i)), 0));
        AddAssemblerTransaction(*m_node.mempool, tx, 1000);
    }
    BlockAssembler::Options options;
    options.blockMinFeeRate = CFeeRate(2000);
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    const auto chainparams = ActiveChainParams(400000);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK_EQUAL(block->block.vtx.size(), 1);
    BOOST_CHECK_EQUAL(stats.packages_tested, 1);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_inactive_cap_uses_no_view_classification)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const COutPoint pq_out(uint256S("f100"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, PqScript());
    const CMutableTransaction pq = Spend(pq_out);
    AddAssemblerTransaction(*m_node.mempool, pq, 3000, true);
    BlockAssembler::Options options;
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, Params(), options).CreateNewBlock(CScript() << OP_TRUE);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK(BlockHasTransaction(*block, pq));
    BOOST_CHECK_EQUAL(stats.packages_tested, 1);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_cap_uses_cached_class_without_view_coins)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();

    // Selection must trust the class stored by ATMP. Deliberately omit the
    // prevout so any reintroduced per-input view classification sees a
    // classical spend and wrongly includes this over-cap cached PQ entry.
    const CMutableTransaction pq = Spend(COutPoint(uint256S("f102"), 0));
    const uint64_t pq_weight = GetTransactionWeight(CTransaction(pq));
    AddAssemblerTransaction(*m_node.mempool, pq, 3000, true);
    BlockAssembler::Options options;
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    const auto chainparams = ActiveChainParams(pq_weight - 1);
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(
            CScript() << OP_TRUE, true);
    BOOST_REQUIRE(block != nullptr);
    BOOST_CHECK(!BlockHasTransaction(*block, pq));
    BOOST_CHECK_EQUAL(stats.packages_tested, 1);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_CASE(assembler_entry_flag_mismatch_cannot_publish_invalid_block)
{
    LOCK2(cs_main, m_node.mempool->cs);
    m_node.mempool->clear();
    const TestKey key = MakeTestKey();
    const COutPoint pq_out(uint256S("f101"), 0);
    AddTestCoin(::ChainstateActive().CoinsTip(), pq_out, key.script);
    const CMutableTransaction pq = SignedPqSpend(pq_out, TEST_AMOUNT, key);

    // Deliberately corrupt only the test entry's cached class. Selection treats
    // it as classical and includes it, but the real prevout-based final recount
    // must still reject the over-cap template before it can be published.
    TestMemPoolEntryHelper entry;
    m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).Pq(false).FromTx(pq));
    BlockAssembler::Options options;
    BlockAssemblerTestStats stats;
    options.testStats = &stats;
    const auto chainparams = ActiveChainParams(GetTransactionWeight(CTransaction(pq)) - 1);
    BlockTemplateError error = BlockTemplateError::NONE;
    std::unique_ptr<CBlockTemplate> block =
        BlockAssembler(*m_node.mempool, *chainparams, options).CreateNewBlock(
            CScript() << OP_TRUE, true, nullptr, 0, true, &error);
    BOOST_CHECK(block == nullptr);
    BOOST_CHECK(error == BlockTemplateError::PQ_CAP_INVALID);
    BOOST_CHECK_EQUAL(stats.packages_tested, 1);
    m_node.mempool->clear();
}

BOOST_AUTO_TEST_SUITE_END()
