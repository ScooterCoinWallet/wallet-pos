// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <key.h>
#include <policy/policy.h>
#include <util/rbf.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>
#include <versionbits.h>

extern "C" {
#include <oqs/sig.h>
}

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <memory>
#include <string>
#include <vector>

namespace {

constexpr CAmount TEST_AMOUNT = 100000;
constexpr CAmount LARGE_AMOUNT = 1000000;

struct OqsSigDeleter {
    void operator()(OQS_SIG* sig) const { OQS_SIG_free(sig); }
};

struct TestPqKey {
    const PqProfile* profile{nullptr};
    std::vector<unsigned char> pubkey;
    std::vector<unsigned char> secret;
    CScript script;
};

TestPqKey MakePqKey()
{
    const PqProfile* profile = GetPqProfile(PQ_PROFILE_ID_MLDSA65);
    BOOST_REQUIRE(profile != nullptr);
    std::unique_ptr<OQS_SIG, OqsSigDeleter> sig(OQS_SIG_new(profile->algorithm));
    BOOST_REQUIRE(sig != nullptr);
    TestPqKey key;
    key.profile = profile;
    key.pubkey.resize(sig->length_public_key);
    key.secret.resize(sig->length_secret_key);
    BOOST_REQUIRE_EQUAL(OQS_SIG_keypair(sig.get(), key.pubkey.data(), key.secret.data()), OQS_SUCCESS);
    key.script = CScript() << OP_1 << PqProgram(profile->id, key.pubkey);
    return key;
}

void SignPqInput(CMutableTransaction& tx, int index, const CScript& spent_script, CAmount amount, const TestPqKey& key)
{
    const uint256 bip143 = SignatureHash(spent_script, tx, index, SIGHASH_ALL, amount, SigVersion::WITNESS_V0);
    const uint256 sighash = PqSignatureHash(key.profile->id, bip143);
    std::unique_ptr<OQS_SIG, OqsSigDeleter> sig(OQS_SIG_new(key.profile->algorithm));
    BOOST_REQUIRE(sig != nullptr);
    std::vector<unsigned char> signature(sig->length_signature);
    size_t signature_size = 0;
    BOOST_REQUIRE_EQUAL(OQS_SIG_sign(sig.get(), signature.data(), &signature_size,
                                     sighash.begin(), sighash.size(), key.secret.data()), OQS_SUCCESS);
    BOOST_REQUIRE_EQUAL(signature_size, signature.size());
    tx.vin[index].scriptWitness.stack = {{key.profile->id}, key.pubkey, signature};
    tx.vin[index].scriptWitness.stack.back().resize(signature_size);
}

void SignClassicalInput(CMutableTransaction& tx, int index, const CScript& spent_script, const CKey& key)
{
    const uint256 sighash = SignatureHash(spent_script, tx, index, SIGHASH_ALL, 0, SigVersion::BASE);
    std::vector<unsigned char> signature;
    BOOST_REQUIRE(key.Sign(sighash, signature));
    signature.push_back(SIGHASH_ALL);
    tx.vin[index].scriptSig = CScript() << signature;
}

CMutableTransaction Spend(const COutPoint& outpoint, const CScript& output, CAmount input_amount, CAmount fee)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(outpoint, CScript(), MAX_BIP125_RBF_SEQUENCE);
    tx.vout.emplace_back(input_amount - fee, output);
    return tx;
}

void AddTestCoin(const COutPoint& outpoint, const CScript& script, CAmount amount = TEST_AMOUNT)
{
    ::ChainstateActive().CoinsTip().AddCoin(outpoint, Coin(CTxOut(amount, script), 1, false, false), false);
}

CTxMemPoolEntry MakeEntry(const CMutableTransaction& tx, CAmount fee, bool is_pq, int64_t time = 0)
{
    return CTxMemPoolEntry(MakeTransactionRef(tx), fee, time, 1, false, 4, LockPoints(), is_pq);
}

struct PqMempoolTestingSetup : RegTestingSetup {
    PqMempoolTestingSetup()
    {
        SelectActiveParams(400000);
        ::mempool.clear();
        ::mempool.setSanityCheck(1.0);
    }

    ~PqMempoolTestingSetup()
    {
        ::mempool.clear();
        gArgs.ForceSetArg("-vbparams", "pqmldsa:0:9223372036854775807");
        gArgs.ForceSetArg("-pqcapweight", "400000");
        gArgs.ForceSetArg("-maxpqmempool", "8");
        SelectParams(CBaseChainParams::REGTEST);
        versionbitscache.Clear();
        SetMockTime(0);
    }

    void SelectActiveParams(uint64_t cap_weight)
    {
        gArgs.ForceSetArg("-vbparams", "pqmldsa:-1:-1");
        gArgs.ForceSetArg("-pqcap", "weight");
        gArgs.ForceSetArg("-pqcapweight", strprintf("%d", cap_weight));
        gArgs.ForceSetArg("-maxpqmempool", "8");
        SelectParams(CBaseChainParams::REGTEST);
        versionbitscache.Clear();
    }

    bool Accept(const CMutableTransaction& tx, TxValidationState& state, bool test_accept = false)
    {
        LOCK(cs_main);
        return AcceptToMemoryPool(::mempool, state, MakeTransactionRef(tx), nullptr, false, 0, test_accept);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_mempool_tests, PqMempoolTestingSetup)

BOOST_AUTO_TEST_CASE(classification_native_wrapped_and_mixed)
{
    const TestPqKey key = MakePqKey();
    const CScript wrapped = CScript() << OP_HASH160 << ToByteVector(CScriptID(key.script)) << OP_EQUAL;
    CTxIn wrapped_input;
    wrapped_input.scriptSig = CScript() << std::vector<unsigned char>(key.script.begin(), key.script.end());

    BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, key.script), CTxIn()));
    BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, wrapped), wrapped_input));
    BOOST_CHECK(!IsPqMldsaSpend(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), CTxIn()));

    CMutableTransaction mixed;
    mixed.vin.emplace_back(COutPoint(uint256S("01"), 0));
    mixed.vin.push_back(wrapped_input);
    const CTxOut classical_prevout(TEST_AMOUNT, CScript() << OP_TRUE);
    const CTxOut pq_prevout(TEST_AMOUNT, wrapped);
    const bool is_mixed = IsPqMldsaSpend(classical_prevout, mixed.vin[0]) ||
                          IsPqMldsaSpend(pq_prevout, mixed.vin[1]);
    BOOST_CHECK(is_mixed);

    // Creating a PQ output does not tag an otherwise classical transaction.
    CMutableTransaction funding = Spend(COutPoint(uint256S("02"), 0), key.script, TEST_AMOUNT, 1000);
    BOOST_CHECK(!MakeEntry(funding, 1000, false).IsPq());
    BOOST_CHECK(MakeEntry(mixed, 1000, is_mixed).IsPq());
}

BOOST_AUTO_TEST_CASE(precheck_precedes_mldsa_and_tags_entry)
{
    const TestPqKey key = MakePqKey();
    const COutPoint outpoint(uint256S("10"), 0);
    AddTestCoin(outpoint, key.script, LARGE_AMOUNT);
    CKey output_key;
    output_key.MakeNewKey(true);
    const CScript output = CScript() << ToByteVector(output_key.GetPubKey()) << OP_CHECKSIG;

    CMutableTransaction low_fee = Spend(outpoint, output, LARGE_AMOUNT, 0);
    low_fee.vin[0].scriptWitness.stack = {{key.profile->id}, key.pubkey,
                                          std::vector<unsigned char>(key.profile->signature_size, 0x42)};
    ResetPqMldsaVerificationCount();
    TxValidationState state;
    BOOST_CHECK(!Accept(low_fee, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-mempool-min-fee-not-met");
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 0U);
    BOOST_CHECK(!::mempool.exists(low_fee.GetHash()));

    CMutableTransaction high_fee = Spend(outpoint, output, LARGE_AMOUNT, 900000);
    high_fee.vin[0].scriptWitness.stack = low_fee.vin[0].scriptWitness.stack;
    state = TxValidationState();
    BOOST_CHECK(!Accept(high_fee, state));
    BOOST_CHECK(state.GetRejectReason().find("mandatory-script-verify-flag-failed") == 0);
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 1U);
}

BOOST_AUTO_TEST_CASE(package_weight_limit_includes_pq_ancestors)
{
    const TestPqKey key = MakePqKey();
    const COutPoint root(uint256S("20"), 0);
    AddTestCoin(root, key.script, LARGE_AMOUNT);

    CMutableTransaction parent = Spend(root, key.script, LARGE_AMOUNT, 10000);
    SignPqInput(parent, 0, key.script, LARGE_AMOUNT, key);
    TxValidationState state;
    BOOST_REQUIRE(Accept(parent, state));
    const uint64_t parent_weight = GetTransactionWeight(CTransaction(parent));
    BOOST_REQUIRE(parent_weight < 12000);

    CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0), key.script, LARGE_AMOUNT - 10000, 10000);
    SignPqInput(child, 0, key.script, LARGE_AMOUNT - 10000, key);
    const uint64_t package_weight = parent_weight + GetTransactionWeight(CTransaction(child));
    SelectActiveParams(package_weight - 1);
    ResetPqMldsaVerificationCount();
    state = TxValidationState();
    BOOST_CHECK(!Accept(child, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-lane-package-too-large");
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 0U);

    SelectActiveParams(package_weight);
    state = TxValidationState();
    BOOST_CHECK(Accept(child, state));
    BOOST_REQUIRE(::mempool.exists(child.GetHash()));
    BOOST_CHECK(::mempool.mapTx.find(parent.GetHash())->IsPq());
    BOOST_CHECK(::mempool.mapTx.find(child.GetHash())->IsPq());
}

BOOST_AUTO_TEST_CASE(rbf_changes_class_and_accounting_both_ways)
{
    const TestPqKey pq_key = MakePqKey();
    CKey classical_key;
    classical_key.MakeNewKey(true);
    const CScript classical_script = CScript() << ToByteVector(classical_key.GetPubKey()) << OP_CHECKSIG;
    const COutPoint pq_root(uint256S("30"), 0);
    const COutPoint classical_root(uint256S("31"), 0);
    AddTestCoin(pq_root, pq_key.script, LARGE_AMOUNT);
    AddTestCoin(classical_root, classical_script, LARGE_AMOUNT);

    CMutableTransaction mixed;
    mixed.nVersion = 2;
    mixed.vin.emplace_back(pq_root, CScript(), MAX_BIP125_RBF_SEQUENCE);
    mixed.vin.emplace_back(classical_root, CScript(), MAX_BIP125_RBF_SEQUENCE);
    mixed.vout.emplace_back(2 * LARGE_AMOUNT - 10000, classical_script);
    SignPqInput(mixed, 0, pq_key.script, LARGE_AMOUNT, pq_key);
    SignClassicalInput(mixed, 1, classical_script, classical_key);
    TxValidationState state;
    BOOST_REQUIRE(Accept(mixed, state));
    BOOST_CHECK_EQUAL(::mempool.GetPqTransactionCount(), 1U);
    const uint64_t mixed_usage = ::mempool.PqDynamicMemoryUsage();
    BOOST_CHECK(mixed_usage > 0);

    CMutableTransaction classical_replacement = Spend(classical_root, classical_script, LARGE_AMOUNT, 20000);
    SignClassicalInput(classical_replacement, 0, classical_script, classical_key);
    state = TxValidationState();
    BOOST_CHECK(Accept(classical_replacement, state));
    BOOST_CHECK(!::mempool.exists(mixed.GetHash()));
    BOOST_CHECK_EQUAL(::mempool.GetPqTransactionCount(), 0U);
    BOOST_CHECK_EQUAL(::mempool.PqDynamicMemoryUsage(), 0U);
    BOOST_CHECK(!::mempool.mapTx.find(classical_replacement.GetHash())->IsPq());

    const COutPoint second_classical(uint256S("32"), 0);
    const COutPoint second_pq(uint256S("33"), 0);
    AddTestCoin(second_classical, classical_script, LARGE_AMOUNT);
    AddTestCoin(second_pq, pq_key.script, LARGE_AMOUNT);
    CMutableTransaction classical = Spend(second_classical, classical_script, LARGE_AMOUNT, 10000);
    SignClassicalInput(classical, 0, classical_script, classical_key);
    state = TxValidationState();
    BOOST_REQUIRE(Accept(classical, state));
    BOOST_CHECK(!::mempool.mapTx.find(classical.GetHash())->IsPq());

    CMutableTransaction pq_replacement;
    pq_replacement.nVersion = 2;
    pq_replacement.vin.emplace_back(second_classical, CScript(), MAX_BIP125_RBF_SEQUENCE);
    pq_replacement.vin.emplace_back(second_pq, CScript(), MAX_BIP125_RBF_SEQUENCE);
    pq_replacement.vout.emplace_back(2 * LARGE_AMOUNT - 200000, classical_script);
    SignClassicalInput(pq_replacement, 0, classical_script, classical_key);
    SignPqInput(pq_replacement, 1, pq_key.script, LARGE_AMOUNT, pq_key);
    state = TxValidationState();
    BOOST_CHECK(Accept(pq_replacement, state));
    BOOST_CHECK(!::mempool.exists(classical.GetHash()));
    BOOST_CHECK_EQUAL(::mempool.GetPqTransactionCount(), 1U);
    BOOST_CHECK(::mempool.PqDynamicMemoryUsage() > 0);
    BOOST_CHECK(::mempool.mapTx.find(pq_replacement.GetHash())->IsPq());
}

BOOST_AUTO_TEST_CASE(accounting_remove_block_reorg_and_check)
{
    CTxMemPool pool;
    CCoinsView base;
    CCoinsViewCache view(&base);
    view.SetBestBlock(::ChainActive().Tip()->GetBlockHash());
    LOCK2(cs_main, pool.cs);
    pool.setSanityCheck(1.0);

    CMutableTransaction pq = Spend(COutPoint(uint256S("40"), 0), CScript() << OP_TRUE, TEST_AMOUNT, 1000);
    pq.vin[0].scriptWitness.stack = {std::vector<unsigned char>(1952, 1), std::vector<unsigned char>(3309, 2)};
    CMutableTransaction classical = Spend(COutPoint(uint256S("41"), 0), CScript() << OP_TRUE, TEST_AMOUNT, 1000);
    view.AddCoin(pq.vin[0].prevout, Coin(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false), false);
    view.AddCoin(classical.vin[0].prevout, Coin(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false), false);

    const CTxMemPoolEntry pq_entry = MakeEntry(pq, 1000, true);
    pool.addUnchecked(pq_entry);
    pool.addUnchecked(MakeEntry(classical, 1000, false));
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 1U);
    BOOST_CHECK_EQUAL(pool.GetPqTotalTxSize(), pq_entry.GetTxSize());
    BOOST_CHECK_EQUAL(pool.PqDynamicMemoryUsage(), pq_entry.DynamicMemoryUsage());
    pool.check(&view);

    pool.removeForReorg(&view, 2, STANDARD_LOCKTIME_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 1U);
    pool.check(&view);
    pool.removeForBlock({MakeTransactionRef(pq)}, 2);
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 0U);
    BOOST_CHECK_EQUAL(pool.GetPqTotalTxSize(), 0U);
    BOOST_CHECK_EQUAL(pool.PqDynamicMemoryUsage(), 0U);
    pool.check(&view);
    pool.removeRecursive(CTransaction(classical), MemPoolRemovalReason::REORG);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    pool.check(&view);
}

BOOST_AUTO_TEST_CASE(pq_eviction_preserves_classical_and_decays_separately)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    std::vector<CMutableTransaction> classical;
    for (int i = 0; i < 2; ++i) {
        classical.push_back(Spend(COutPoint(uint256S(strprintf("%02x", 0x50 + i)), 0), CScript() << OP_TRUE, TEST_AMOUNT, 500));
        pool.addUnchecked(MakeEntry(classical.back(), 500, false));
    }

    size_t entry_usage = 0;
    for (int i = 0; i < 8; ++i) {
        CMutableTransaction tx = Spend(COutPoint(uint256S(strprintf("%02x", 0x60 + i)), 0), CScript() << OP_TRUE, TEST_AMOUNT, 1000 + i * 1000);
        tx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(1952, i + 1), std::vector<unsigned char>(3309, i + 2)};
        const CTxMemPoolEntry entry = MakeEntry(tx, 1000 + i * 1000, true);
        entry_usage = entry.DynamicMemoryUsage();
        pool.addUnchecked(entry);
    }
    const CFeeRate global_before = pool.GetMinFee(1000000);
    pool.TrimPqToSize(3 * entry_usage);
    BOOST_CHECK(pool.PqDynamicMemoryUsage() <= 3 * entry_usage);
    BOOST_CHECK(pool.GetPqTransactionCount() <= 3U);
    for (const auto& tx : classical) BOOST_CHECK(pool.exists(tx.GetHash()));
    BOOST_CHECK(pool.GetPqMinFee(3 * entry_usage).GetFeePerK() > PQ_MIN_RELAY_TX_FEE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1000000).GetFeePerK(), global_before.GetFeePerK());

    pool.removeForBlock({}, 3);
    const int64_t now = GetTime();
    SetMockTime(now + 4 * CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetPqMinFee(3 * entry_usage).GetFeePerK(), 0);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1000000).GetFeePerK(), global_before.GetFeePerK());
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(maxpqmempool_option_bounds)
{
    ArgsManager args;
    std::string error;
    BOOST_CHECK(CheckPqMempoolSizeLimit(args, 300000000, error));
    BOOST_CHECK_EQUAL(GetPqMempoolSizeLimit(args), 8000000U);

    for (const std::string& value : {"0", "-1", "abc", "301"}) {
        args.ForceSetArg("-maxpqmempool", value);
        error.clear();
        BOOST_CHECK(!CheckPqMempoolSizeLimit(args, 300000000, error));
        BOOST_CHECK(!error.empty());
    }
    args.ForceSetArg("-maxpqmempool", "1");
    BOOST_CHECK(CheckPqMempoolSizeLimit(args, 1000000, error));
    BOOST_CHECK_EQUAL(GetPqMempoolSizeLimit(args), 1000000U);
    args.ForceSetArg("-maxpqmempool", "8");
    BOOST_CHECK(CheckPqMempoolSizeLimit(args, 8000000, error));
    args.ForceSetArg("-maxpqmempool", "9");
    BOOST_CHECK(!CheckPqMempoolSizeLimit(args, 8000000, error));
}

BOOST_AUTO_TEST_SUITE_END()
