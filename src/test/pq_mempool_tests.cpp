// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <key.h>
#include <net_processing.h>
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

#include <limits>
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

int64_t BruteForceOldestPqTime(const CTxMemPool& pool)
{
    int64_t oldest = 0;
    bool have_pq = false;
    for (const CTxMemPoolEntry& entry : pool.mapTx) {
        if (!entry.IsPq()) continue;
        if (!have_pq || entry.GetTime().count() < oldest) {
            oldest = entry.GetTime().count();
            have_pq = true;
        }
    }
    return oldest;
}

struct PqMempoolTestingSetup : RegTestingSetup {
    GlobalForcedArgsGuard args_guard;

    PqMempoolTestingSetup()
    {
        SelectActiveParams(400000);
        ::mempool.clear();
        ::mempool.setSanityCheck(1.0);
    }

    ~PqMempoolTestingSetup()
    {
        ::mempool.clear();
        args_guard.Restore();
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

    bool Accept(const CMutableTransaction& tx, TxValidationState& state, bool test_accept = false,
                const PqRelayCheck* pq_relay_check = nullptr, bool bypass_limits = false)
    {
        LOCK(cs_main);
        return AcceptToMemoryPool(::mempool, state, MakeTransactionRef(tx), nullptr, bypass_limits, 0, test_accept, pq_relay_check);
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

BOOST_AUTO_TEST_CASE(atmp_tags_pq_funding_as_classical_and_spend_as_pq)
{
    const TestPqKey pq_key = MakePqKey();
    CKey classical_key;
    classical_key.MakeNewKey(true);
    const CScript classical_script = CScript() << ToByteVector(classical_key.GetPubKey()) << OP_CHECKSIG;
    const COutPoint root(uint256S("11"), 0);
    AddTestCoin(root, classical_script, LARGE_AMOUNT);

    CMutableTransaction funding = Spend(root, pq_key.script, LARGE_AMOUNT, 1000);
    SignClassicalInput(funding, 0, classical_script, classical_key);
    TxValidationState state;
    BOOST_REQUIRE(Accept(funding, state));
    BOOST_REQUIRE(::mempool.exists(funding.GetHash()));
    BOOST_CHECK(!::mempool.mapTx.find(funding.GetHash())->IsPq());
    BOOST_CHECK_EQUAL(::mempool.GetPqTransactionCount(), 0U);

    CMutableTransaction spend = Spend(COutPoint(funding.GetHash(), 0), classical_script,
                                      LARGE_AMOUNT - 1000, 10000);
    SignPqInput(spend, 0, pq_key.script, LARGE_AMOUNT - 1000, pq_key);
    state = TxValidationState();
    BOOST_REQUIRE(Accept(spend, state));
    BOOST_REQUIRE(::mempool.exists(spend.GetHash()));
    BOOST_CHECK(::mempool.mapTx.find(spend.GetHash())->IsPq());
    BOOST_CHECK_EQUAL(::mempool.GetPqTransactionCount(), 1U);
}

BOOST_AUTO_TEST_CASE(package_cap_excludes_classical_members)
{
    const TestPqKey pq_key = MakePqKey();
    CKey classical_key;
    classical_key.MakeNewKey(true);
    const CScript classical_script = CScript() << ToByteVector(classical_key.GetPubKey()) << OP_CHECKSIG;
    const COutPoint root(uint256S("12"), 0);
    AddTestCoin(root, pq_key.script, LARGE_AMOUNT);

    CMutableTransaction parent = Spend(root, classical_script, LARGE_AMOUNT, 10000);
    SignPqInput(parent, 0, pq_key.script, LARGE_AMOUNT, pq_key);
    TxValidationState state;
    BOOST_REQUIRE(Accept(parent, state));
    const uint64_t parent_weight = GetTransactionWeight(CTransaction(parent));

    CMutableTransaction child = Spend(COutPoint(parent.GetHash(), 0), classical_script,
                                      LARGE_AMOUNT - 10000, 10000);
    SignClassicalInput(child, 0, classical_script, classical_key);
    const uint64_t child_weight = GetTransactionWeight(CTransaction(child));
    SelectActiveParams(parent_weight);
    BOOST_REQUIRE(parent_weight + child_weight > parent_weight);
    state = TxValidationState();
    BOOST_CHECK(Accept(child, state));
    BOOST_REQUIRE(::mempool.exists(child.GetHash()));
    BOOST_CHECK(!::mempool.mapTx.find(child.GetHash())->IsPq());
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

BOOST_AUTO_TEST_CASE(reorg_bypasses_pq_rolling_fee_but_not_capacity)
{
    const TestPqKey key = MakePqKey();
    const COutPoint pressure_root(uint256S("21"), 0);
    AddTestCoin(pressure_root, key.script, LARGE_AMOUNT);
    CMutableTransaction pressure = Spend(pressure_root, key.script, LARGE_AMOUNT, 900000);
    SignPqInput(pressure, 0, key.script, LARGE_AMOUNT, key);
    TxValidationState state;
    BOOST_REQUIRE(Accept(pressure, state));
    {
        LOCK2(cs_main, ::mempool.cs);
        ::mempool.TrimPqToSize(0);
    }
    BOOST_CHECK(::mempool.GetPqMinFee(1000000).GetFeePerK() > PQ_MIN_RELAY_TX_FEE);

    const COutPoint restored_root(uint256S("22"), 0);
    AddTestCoin(restored_root, key.script, LARGE_AMOUNT);
    CMutableTransaction restored = Spend(restored_root, key.script, LARGE_AMOUNT, 10000);
    SignPqInput(restored, 0, key.script, LARGE_AMOUNT, key);
    ResetPqMldsaVerificationCount();
    state = TxValidationState();
    BOOST_CHECK(!Accept(restored, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-mempool-min-fee-not-met");
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 0U);

    state = TxValidationState();
    BOOST_CHECK(Accept(restored, state, false, nullptr, true));
    BOOST_CHECK(::mempool.exists(restored.GetHash()));

    const COutPoint overcap_root(uint256S("23"), 0);
    AddTestCoin(overcap_root, key.script, LARGE_AMOUNT);
    CMutableTransaction overcap = Spend(overcap_root, key.script, LARGE_AMOUNT, 10000);
    SignPqInput(overcap, 0, key.script, LARGE_AMOUNT, key);
    SelectActiveParams(GetTransactionWeight(CTransaction(overcap)) - 1);
    state = TxValidationState();
    BOOST_CHECK(!Accept(overcap, state, false, nullptr, true));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-lane-package-too-large");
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
    CMutableTransaction pq_later = Spend(COutPoint(uint256S("42"), 0), CScript() << OP_TRUE, TEST_AMOUNT, 1000);
    pq_later.vin[0].scriptWitness.stack = {std::vector<unsigned char>(1952, 3), std::vector<unsigned char>(3309, 4)};
    view.AddCoin(pq.vin[0].prevout, Coin(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false), false);
    view.AddCoin(classical.vin[0].prevout, Coin(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false), false);
    view.AddCoin(pq_later.vin[0].prevout, Coin(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false), false);

    const CTxMemPoolEntry pq_entry = MakeEntry(pq, 1000, true, 100);
    const CTxMemPoolEntry pq_later_entry = MakeEntry(pq_later, 1000, true, 200);
    pool.addUnchecked(pq_entry);
    pool.addUnchecked(pq_later_entry);
    pool.addUnchecked(MakeEntry(classical, 1000, false));
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 2U);
    BOOST_CHECK_EQUAL(pool.GetPqTotalTxSize(), pq_entry.GetTxSize() + pq_later_entry.GetTxSize());
    BOOST_CHECK_EQUAL(pool.PqDynamicMemoryUsage(), pq_entry.DynamicMemoryUsage() + pq_later_entry.DynamicMemoryUsage());
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().first, pq_entry.GetTxWeight() + pq_later_entry.GetTxWeight());
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 100);
    BOOST_CHECK(pool.info(pq.GetHash()).isPq);
    BOOST_CHECK(!pool.info(classical.GetHash()).isPq);
    pool.check(&view);

    pool.removeForReorg(&view, 2, STANDARD_LOCKTIME_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 2U);
    pool.check(&view);
    pool.removeForBlock({MakeTransactionRef(pq)}, 2);
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 1U);
    BOOST_CHECK_EQUAL(pool.GetPqTotalTxSize(), pq_later_entry.GetTxSize());
    BOOST_CHECK_EQUAL(pool.PqDynamicMemoryUsage(), pq_later_entry.DynamicMemoryUsage());
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().first, pq_later_entry.GetTxWeight());
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 200);
    pool.check(&view);
    pool.removeRecursive(CTransaction(pq_later), MemPoolRemovalReason::REORG);
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 0U);
    BOOST_CHECK_EQUAL(pool.GetPqTotalTxSize(), 0U);
    BOOST_CHECK_EQUAL(pool.PqDynamicMemoryUsage(), 0U);
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().first, 0U);
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 0);
    pool.check(&view);
    pool.removeRecursive(CTransaction(classical), MemPoolRemovalReason::REORG);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    pool.check(&view);
}

BOOST_AUTO_TEST_CASE(oldest_pq_lookup_is_bounded_and_correct)
{
    constexpr size_t CLASSICAL_COUNT = 300;
    constexpr size_t PQ_BURST_COUNT = 240;
    CTxMemPool pool;
    CCoinsView base;
    CCoinsViewCache view(&base);
    view.SetBestBlock(::ChainActive().Tip()->GetBlockHash());
    LOCK2(cs_main, pool.cs);
    pool.setSanityCheck(1.0);

    auto add_entry = [&](const CMutableTransaction& tx, CAmount fee, bool is_pq, int64_t time) {
        view.AddCoin(tx.vin[0].prevout, Coin(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), 1, false, false), false);
        pool.addUnchecked(MakeEntry(tx, fee, is_pq, time));
    };
    auto check_oldest = [&]() {
        BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, BruteForceOldestPqTime(pool));
    };

    std::vector<CMutableTransaction> classical;
    classical.reserve(CLASSICAL_COUNT);
    for (size_t i = 0; i < CLASSICAL_COUNT; ++i) {
        classical.push_back(Spend(COutPoint(uint256S(strprintf("%x", i + 1)), 0),
                                  CScript() << OP_TRUE, TEST_AMOUNT, 100 + i));
        add_entry(classical.back(), 100 + i, false, i + 1);
    }

    CMutableTransaction pq_oldest = Spend(COutPoint(uint256S("1000"), 0),
                                          CScript() << OP_TRUE, TEST_AMOUNT, 900);
    CMutableTransaction pq_later = Spend(COutPoint(uint256S("1001"), 0),
                                         CScript() << OP_TRUE, TEST_AMOUNT, 50000);
    CMutableTransaction pq_newest = Spend(COutPoint(uint256S("3000"), 0),
                                          CScript() << OP_TRUE, TEST_AMOUNT, 60000);
    add_entry(pq_oldest, 900, true, 900);
    add_entry(pq_later, 50000, true, 1001);
    add_entry(pq_newest, 60000, true, 1002);

    std::vector<CMutableTransaction> pq_burst;
    pq_burst.reserve(PQ_BURST_COUNT);
    for (size_t i = 0; i < PQ_BURST_COUNT; ++i) {
        pq_burst.push_back(Spend(COutPoint(uint256S(strprintf("%x", 2000 + i)), 0),
                                 CScript() << OP_TRUE, TEST_AMOUNT, 1000 + i));
        add_entry(pq_burst.back(), 1000 + i, true, 1000);
    }
    BOOST_REQUIRE_EQUAL(pool.size(), CLASSICAL_COUNT + PQ_BURST_COUNT + 3);
    BOOST_CHECK_EQUAL(pool.GetPqOldestLookupVisitsForTesting(), 0U);
    check_oldest();
    pool.check(&view);

    uint64_t removals = 0;
    pool.removeRecursive(CTransaction(pq_later), MemPoolRemovalReason::REORG);
    ++removals;
    check_oldest();
    BOOST_CHECK_EQUAL(pool.GetPqOldestLookupVisitsForTesting(), 0U);
    pool.check(&view);

    pool.removeRecursive(CTransaction(pq_oldest), MemPoolRemovalReason::REORG);
    ++removals;
    check_oldest();
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 1000);
    BOOST_CHECK_EQUAL(pool.GetPqOldestLookupVisitsForTesting(), 2U);

    // Drain the last half of the same-second burst in reverse insertion order.
    // Removing the final equal-time index entry first exercises the case where
    // the next iterator is not the oldest remaining entry.
    for (size_t i = PQ_BURST_COUNT; i-- > PQ_BURST_COUNT / 2;) {
        pool.removeForBlock({MakeTransactionRef(pq_burst[i])}, 2);
        ++removals;
        check_oldest();
        BOOST_CHECK_LE(pool.GetPqOldestLookupVisitsForTesting(), 2 * removals);
    }

    // Drain the other half through the real PQ eviction path. Increasing fees
    // ensure that each one-entry trim selects the next burst transaction.
    for (size_t i = 0; i < PQ_BURST_COUNT / 2; ++i) {
        const uint64_t count_before = pool.GetPqTransactionCount();
        pool.TrimPqToSize(pool.PqDynamicMemoryUsage() - 1);
        ++removals;
        BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), count_before - 1);
        BOOST_CHECK(!pool.exists(pq_burst[i].GetHash()));
        check_oldest();
        BOOST_CHECK_LE(pool.GetPqOldestLookupVisitsForTesting(), 2 * removals);
    }
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 1002);

    pool.removeForBlock({MakeTransactionRef(pq_newest)}, 2);
    ++removals;
    check_oldest();
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 0);
    BOOST_CHECK_EQUAL(pool.GetPqTransactionCount(), 0U);
    BOOST_CHECK_GT(pool.GetPqOldestLookupVisitsForTesting(), 0U);
    BOOST_CHECK_LE(pool.GetPqOldestLookupVisitsForTesting(), 2 * removals);
    for (const auto& tx : classical) BOOST_CHECK(pool.exists(tx.GetHash()));

    CMutableTransaction pq_after_drain = Spend(COutPoint(uint256S("4000"), 0),
                                               CScript() << OP_TRUE, TEST_AMOUNT, 1000);
    add_entry(pq_after_drain, 1000, true, 50);
    check_oldest();
    pool._clear();
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    BOOST_CHECK_EQUAL(pool.GetPqQueueStats().second, 0);
    BOOST_CHECK_EQUAL(BruteForceOldestPqTime(pool), 0);
    BOOST_CHECK_EQUAL(pool.GetPqOldestLookupVisitsForTesting(), 0U);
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

BOOST_AUTO_TEST_CASE(global_trim_preserves_classical_and_uses_pq_index)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    std::vector<CMutableTransaction> classical;
    for (int i = 0; i < 2; ++i) {
        classical.push_back(Spend(COutPoint(uint256S(strprintf("%02x", 0x70 + i)), 0),
                                  CScript() << OP_TRUE, TEST_AMOUNT, 100 + i));
        pool.addUnchecked(MakeEntry(classical.back(), 100 + i, false));
    }

    std::vector<CMutableTransaction> pq;
    size_t pq_usage = 0;
    for (int i = 0; i < 3; ++i) {
        pq.push_back(Spend(COutPoint(uint256S(strprintf("%02x", 0x80 + i)), 0),
                           CScript() << OP_TRUE, TEST_AMOUNT, 10000 + i * 1000));
        pq.back().vin[0].scriptWitness.stack = {std::vector<unsigned char>(1952, i + 1),
                                                std::vector<unsigned char>(3309, i + 2)};
        const CTxMemPoolEntry entry = MakeEntry(pq.back(), 10000 + i * 1000, true);
        pq_usage += entry.DynamicMemoryUsage();
        pool.addUnchecked(entry);
    }

    // The class-keyed index selects the lowest PQ descendant score directly,
    // even though both classical entries sort before every PQ entry.
    const auto& pq_index = pool.mapTx.get<pq_descendant_score>();
    const auto range = pq_index.equal_range(true);
    BOOST_REQUIRE(range.first != range.second);
    BOOST_CHECK(range.first->IsPq());
    BOOST_CHECK_EQUAL(range.first->GetTx().GetHash(), pq.front().GetHash());

    const CFeeRate global_before = pool.GetMinFee(1000000);
    const CFeeRate pq_before = pool.GetPqMinFee(1000000);
    const size_t trim_target = pool.DynamicMemoryUsage() - pq_usage;
    pool.TrimToSize(trim_target);
    BOOST_CHECK(pool.DynamicMemoryUsage() <= trim_target);
    for (const auto& tx : classical) BOOST_CHECK(pool.exists(tx.GetHash()));
    for (const auto& tx : pq) BOOST_CHECK(!pool.exists(tx.GetHash()));
    BOOST_CHECK_EQUAL(pool.GetMinFee(1000000).GetFeePerK(), global_before.GetFeePerK());
    BOOST_CHECK_EQUAL(pool.GetPqMinFee(1000000).GetFeePerK(), pq_before.GetFeePerK());
}

BOOST_AUTO_TEST_CASE(global_trim_ignores_high_pq_package_fee)
{
    CTxMemPool pool;
    LOCK2(cs_main, pool.cs);
    std::vector<CMutableTransaction> classical;
    for (int i = 0; i < 2; ++i) {
        classical.push_back(Spend(COutPoint(uint256S(strprintf("%02x", 0x90 + i)), 0),
                                  CScript() << OP_TRUE, TEST_AMOUNT, 100 + i));
        pool.addUnchecked(MakeEntry(classical.back(), 100 + i, false));
    }

    // A high-fee PQ root and its classical descendant are evicted together under
    // shared-pool pressure. Neither fee was paid, so neither may set the PQ floor.
    CMutableTransaction pq = Spend(COutPoint(uint256S("93"), 0),
                                   CScript() << OP_TRUE, TEST_AMOUNT, 90000);
    pool.addUnchecked(MakeEntry(pq, 90000, true));
    CMutableTransaction child = Spend(COutPoint(pq.GetHash(), 0),
                                      CScript() << OP_TRUE, TEST_AMOUNT - 90000, 5000);
    pool.addUnchecked(MakeEntry(child, 5000, false));
    BOOST_REQUIRE(!pool.mapTx.find(child.GetHash())->IsPq());

    const CFeeRate global_before = pool.GetMinFee(1000000);
    const CFeeRate pq_before = pool.GetPqMinFee(1000000);
    pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(!pool.exists(pq.GetHash()));
    BOOST_CHECK(!pool.exists(child.GetHash()));
    for (const auto& tx : classical) BOOST_CHECK(pool.exists(tx.GetHash()));
    BOOST_CHECK_EQUAL(pool.GetMinFee(1000000).GetFeePerK(), global_before.GetFeePerK());
    BOOST_CHECK_EQUAL(pool.GetPqMinFee(1000000).GetFeePerK(), pq_before.GetFeePerK());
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

BOOST_AUTO_TEST_CASE(pq_relay_token_bucket_refill_burst_and_overflow)
{
    PqTokenBucket bucket(1000, 2000);
    BOOST_CHECK(bucket.TrySpend(2000, std::chrono::microseconds(0)));
    BOOST_CHECK_EQUAL(bucket.GetTokens(), 0U);
    BOOST_CHECK(!bucket.TrySpend(1, std::chrono::microseconds(1)));
    BOOST_CHECK_EQUAL(bucket.GetTokens(), 0U);

    // Fractional refill survives calls which individually produce no whole byte.
    BOOST_CHECK(!bucket.TrySpend(1, std::chrono::microseconds(500)));
    BOOST_CHECK(bucket.TrySpend(1, std::chrono::microseconds(1000)));
    BOOST_CHECK_EQUAL(bucket.GetTokens(), 0U);
    BOOST_CHECK(bucket.TrySpend(2000, std::chrono::microseconds(3000000)));
    BOOST_CHECK_EQUAL(bucket.GetTokens(), 0U);

    // Burst is a hard ceiling and backwards clocks never mint tokens, including
    // when the clock subsequently returns to the already-credited timestamp.
    BOOST_CHECK(bucket.TrySpend(2000, std::chrono::microseconds(5000000)));
    BOOST_CHECK(!bucket.TrySpend(1, std::chrono::microseconds(4000000)));
    BOOST_CHECK(!bucket.TrySpend(1, std::chrono::microseconds(5000000)));
    BOOST_CHECK_EQUAL(bucket.GetTokens(), 0U);

    const uint64_t maximum = std::numeric_limits<uint64_t>::max();
    PqTokenBucket saturated(maximum, maximum);
    BOOST_CHECK(saturated.TrySpend(maximum, std::chrono::microseconds(0)));
    BOOST_CHECK_EQUAL(saturated.GetTokens(), 0U);
    BOOST_CHECK(saturated.TrySpend(maximum, std::chrono::microseconds::max()));
    BOOST_CHECK_EQUAL(saturated.GetTokens(), 0U);

    PqTokenBucket forced_empty(0, 0);
    BOOST_CHECK(!forced_empty.TrySpend(1, std::chrono::microseconds::max()));
    BOOST_CHECK(forced_empty.TrySpend(0, std::chrono::microseconds::max()));
}

BOOST_AUTO_TEST_CASE(pq_in_flight_limit_is_separate_from_classical_capacity)
{
    PqInFlightCount pq_slots;
    for (size_t i = 0; i < MAX_PEER_PQ_TX_IN_FLIGHT; ++i) {
        BOOST_REQUIRE(pq_slots.TryAcquire());
    }
    BOOST_CHECK_EQUAL(pq_slots.Size(), MAX_PEER_PQ_TX_IN_FLIGHT);
    // Ninety classical request slots can remain: PQ still has its own ceiling.
    BOOST_CHECK(MAX_PEER_PQ_TX_IN_FLIGHT < 100);
    BOOST_CHECK(!pq_slots.TryAcquire());
    pq_slots.Release();
    BOOST_CHECK(pq_slots.TryAcquire());
    while (pq_slots.Size() != 0) pq_slots.Release();
}

BOOST_AUTO_TEST_CASE(pq_announcement_uses_lane_and_peer_fee_floors)
{
    const CFeeRate zero(0);
    const CFeeRate peer(5000);
    const CFeeRate rolling(9000);
    BOOST_CHECK_EQUAL(PqAnnouncementMinFee(zero, zero).GetFeePerK(), PQ_MIN_RELAY_TX_FEE);
    BOOST_CHECK_EQUAL(PqAnnouncementMinFee(peer, zero).GetFeePerK(), peer.GetFeePerK());
    BOOST_CHECK_EQUAL(PqAnnouncementMinFee(peer, rolling).GetFeePerK(), rolling.GetFeePerK());
    const size_t vsize = 1500;
    BOOST_CHECK(rolling.GetFee(vsize) > peer.GetFee(vsize));
}

BOOST_AUTO_TEST_CASE(pq_relay_budget_precedes_mldsa_and_charges_once)
{
    const TestPqKey key = MakePqKey();
    const COutPoint outpoint(uint256S("90"), 0);
    AddTestCoin(outpoint, key.script, LARGE_AMOUNT);
    CKey output_key;
    output_key.MakeNewKey(true);
    const CScript output = CScript() << ToByteVector(output_key.GetPubKey()) << OP_CHECKSIG;
    CMutableTransaction tx = Spend(outpoint, output, LARGE_AMOUNT, 10000);
    tx.vin[0].scriptWitness.stack = {{key.profile->id}, key.pubkey,
                                      std::vector<unsigned char>(key.profile->signature_size, 0x42)};
    ResetPqMldsaVerificationCount();
    int calls = 0;
    PqRelayCheck deny = [&calls, &key](size_t bytes) {
        ++calls;
        BOOST_CHECK(bytes > key.profile->signature_size);
        return PqRelayCheckResult::BYTE_BUDGET_EXCEEDED;
    };
    TxValidationState state;
    BOOST_CHECK(!Accept(tx, state, false, &deny));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-relay-byte-budget");
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 0U);
    BOOST_CHECK_EQUAL(calls, 1);

    int slot_calls = 0;
    PqRelayCheck no_slot = [&slot_calls](size_t) {
        ++slot_calls;
        return PqRelayCheckResult::IN_FLIGHT_LIMIT;
    };
    state = TxValidationState();
    BOOST_CHECK(!Accept(tx, state, false, &no_slot));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-relay-in-flight-limit");
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 0U);
    BOOST_CHECK_EQUAL(slot_calls, 1);

    PqRelayCheck allow = [&calls](size_t) {
        ++calls;
        return PqRelayCheckResult::OK;
    };
    state = TxValidationState();
    BOOST_CHECK(!Accept(tx, state, false, &allow));
    BOOST_CHECK(state.GetRejectReason().find("mandatory-script-verify-flag-failed") == 0);
    BOOST_CHECK_EQUAL(GetPqMldsaVerificationCount(), 1U);
    // The second package/RBF lane check does not charge the same bytes again.
    BOOST_CHECK_EQUAL(calls, 2);
}

BOOST_AUTO_TEST_CASE(pq_relay_option_defaults_and_bounds)
{
    ArgsManager args;
    std::string error;
    BOOST_CHECK(CheckPqRelayOptions(args, error));
    BOOST_CHECK_EQUAL(GetPqRelayBytesPerSecond(args), DEFAULT_PQ_RELAY_BYTES_PER_SECOND);
    BOOST_CHECK_EQUAL(GetPqRelayBurst(args), DEFAULT_PQ_RELAY_BURST);
    for (const std::string option : {"-pqrelaybytespersec", "-pqrelayburst"}) {
        for (const std::string value : {"0", "-1", "abc", "100000001"}) {
            ArgsManager invalid;
            invalid.ForceSetArg(option, value);
            error.clear();
            BOOST_CHECK(!CheckPqRelayOptions(invalid, error));
            BOOST_CHECK(!error.empty());
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
