// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <clientversion.h>
#include <policy/fees.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <txmempool.h>

#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <memory>
#include <vector>

namespace {

CTxMemPoolEntry MakeFeeEntry(CAmount fee, bool isPq, unsigned int height, unsigned int nonce)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint(uint256S(isPq ? "02" : "01"), nonce));
    tx.vout.emplace_back(0, CScript() << OP_TRUE);
    return CTxMemPoolEntry(MakeTransactionRef(tx), fee, height * 16, height,
                           false, 4, LockPoints(), isPq);
}

void ProcessFacadeBlock(CBlockPolicyEstimator& estimator, unsigned int height,
                        CAmount classicalFee, CAmount pqFee, bool confirmPq = true)
{
    std::vector<CTxMemPoolEntry> owned;
    owned.reserve(8);
    std::vector<const CTxMemPoolEntry*> entries;
    for (unsigned int i = 0; i < 4; ++i) {
        owned.push_back(MakeFeeEntry(classicalFee, false, height, height * 100 + i));
        owned.push_back(MakeFeeEntry(pqFee, true, height, height * 100 + 50 + i));
    }
    for (const CTxMemPoolEntry& entry : owned) {
        estimator.processTransaction(entry, true);
        if (!entry.IsPq() || confirmPq) entries.push_back(&entry);
    }
    estimator.processBlock(height + 1, entries);
}

void ProcessLaneBlocks(CBlockPolicyEstimatorLane& estimator, CAmount fee, bool isPq)
{
    for (unsigned int height = 0; height < 30; ++height) {
        std::vector<CTxMemPoolEntry> owned;
        owned.reserve(4);
        std::vector<const CTxMemPoolEntry*> entries;
        for (unsigned int i = 0; i < 4; ++i) {
            owned.push_back(MakeFeeEntry(fee, isPq, height, height * 100 + i));
            estimator.processTransaction(owned.back(), true);
            entries.push_back(&owned.back());
        }
        estimator.processBlock(height + 1, entries);
    }
}

void Rewind(CAutoFile& file)
{
    BOOST_REQUIRE(file.Get() != nullptr);
    BOOST_REQUIRE_EQUAL(std::fseek(file.Get(), 0, SEEK_SET), 0);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_fees_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(routes_mempool_lifecycle_and_keeps_buckets_independent)
{
    CBlockPolicyEstimator estimator;
    CTxMemPool pool(&estimator);
    LOCK2(cs_main, pool.cs);

    for (unsigned int height = 0; height < 30; ++height) {
        std::vector<CTransactionRef> block;
        for (unsigned int i = 0; i < 4; ++i) {
            const CTxMemPoolEntry classical = MakeFeeEntry(500, false, height, height * 100 + i);
            const CTxMemPoolEntry pq = MakeFeeEntry(50000, true, height, height * 100 + 50 + i);
            block.push_back(classical.GetSharedTx());
            block.push_back(pq.GetSharedTx());
            pool.addUnchecked(classical);
            pool.addUnchecked(pq);
        }
        pool.removeForBlock(block, height + 1);
    }

    const CAmount classical = estimator.estimateFee(2, FeeEstimateLane::CLASSICAL).GetFeePerK();
    const CAmount pq = estimator.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK();
    BOOST_CHECK(classical > 0);
    BOOST_CHECK(pq > 2 * classical);
    BOOST_CHECK_EQUAL(estimator.estimateFee(2).GetFeePerK(), classical);

    EstimationResult classicalRaw;
    EstimationResult pqRaw;
    const CFeeRate classicalRawFee = estimator.estimateRawFee(2, 0.85, FeeEstimateHorizon::SHORT_HALFLIFE,
                                                               &classicalRaw, FeeEstimateLane::CLASSICAL);
    const CFeeRate pqRawFee = estimator.estimateRawFee(2, 0.85, FeeEstimateHorizon::SHORT_HALFLIFE,
                                                        &pqRaw, FeeEstimateLane::PQ);
    BOOST_CHECK(classicalRawFee != CFeeRate(0));
    BOOST_CHECK(pqRawFee.GetFeePerK() > 2 * classicalRawFee.GetFeePerK());

    // Classical congestion cannot pull the PQ forecast toward its fee.
    const CAmount pqBefore = estimator.estimateSmartFee(2, nullptr, true,
                                                         FeeEstimateLane::PQ).GetFeePerK();
    BOOST_REQUIRE(pqBefore > 0);
    for (unsigned int height = 30; height < 42; ++height) {
        for (unsigned int i = 0; i < 4; ++i) {
            pool.addUnchecked(MakeFeeEntry(500 + i, false, height, height * 100 + i));
        }
        pool.removeForBlock({}, height + 1);
    }
    BOOST_CHECK_EQUAL(estimator.estimateSmartFee(2, nullptr, true,
                                                  FeeEstimateLane::PQ).GetFeePerK(), pqBefore);

    // A PQ queue which cannot clear does not alter classical history.
    const CAmount classicalBefore = estimator.estimateSmartFee(2, nullptr, true,
                                                                FeeEstimateLane::CLASSICAL).GetFeePerK();
    for (unsigned int height = 42; height < 54; ++height) {
        for (unsigned int i = 0; i < 4; ++i) {
            pool.addUnchecked(MakeFeeEntry(50000 + i, true, height, height * 100 + 50 + i));
        }
        pool.removeForBlock({}, height + 1);
    }
    const CAmount classicalAfter = estimator.estimateSmartFee(2, nullptr, true,
                                                               FeeEstimateLane::CLASSICAL).GetFeePerK();
    BOOST_CHECK_EQUAL(classicalAfter, classicalBefore);

    // Non-block removal is routed to the owning lane without disturbing the other.
    BOOST_REQUIRE_GT(pool.GetPqTransactionCount(), 0U);
    CTransactionRef expired;
    for (const CTxMemPoolEntry& entry : pool.mapTx) {
        if (entry.IsPq()) {
            expired = entry.GetSharedTx();
            break;
        }
    }
    BOOST_REQUIRE(expired != nullptr);
    pool.removeRecursive(*expired, MemPoolRemovalReason::EXPIRY);
    const CAmount classicalAfterExpiry = estimator.estimateSmartFee(2, nullptr, true,
                                                                     FeeEstimateLane::CLASSICAL).GetFeePerK();
    BOOST_CHECK_EQUAL(classicalAfterExpiry, classicalAfter);
}

BOOST_AUTO_TEST_CASE(legacy_file_loads_only_classical)
{
    CBlockPolicyEstimatorLane legacy;
    ProcessLaneBlocks(legacy, 500, false);
    CAutoFile file(std::tmpfile(), SER_DISK, CLIENT_VERSION);
    BOOST_REQUIRE(!file.IsNull());
    BOOST_REQUIRE(legacy.Write(file));
    Rewind(file);

    CBlockPolicyEstimator restored;
    BOOST_REQUIRE(restored.Read(file));
    BOOST_CHECK_EQUAL(restored.estimateFee(2, FeeEstimateLane::CLASSICAL).GetFeePerK(),
                      legacy.estimateFee(2).GetFeePerK());
    BOOST_CHECK_EQUAL(restored.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK(), 0);
}

BOOST_AUTO_TEST_CASE(new_file_round_trips_both_and_legacy_reader_ignores_it)
{
    CBlockPolicyEstimator original;
    for (unsigned int height = 0; height < 30; ++height) {
        ProcessFacadeBlock(original, height, 500, 50000);
    }
    CAutoFile file(std::tmpfile(), SER_DISK, CLIENT_VERSION);
    BOOST_REQUIRE(!file.IsNull());
    BOOST_REQUIRE(original.Write(file));
    Rewind(file);
    int outer_version = 0;
    file >> outer_version;
    BOOST_CHECK_EQUAL(outer_version, 0x50514631); // "PQF1"
    Rewind(file);

    // This is the legacy CBlockPolicyEstimator::Read implementation: the new
    // outer version is newer than the client, so it ignores the file safely.
    CBlockPolicyEstimatorLane unpatched;
    BOOST_CHECK(!unpatched.Read(file));
    Rewind(file);

    CBlockPolicyEstimator restored;
    BOOST_REQUIRE(restored.Read(file));
    BOOST_CHECK_EQUAL(restored.estimateFee(2, FeeEstimateLane::CLASSICAL).GetFeePerK(),
                      original.estimateFee(2, FeeEstimateLane::CLASSICAL).GetFeePerK());
    BOOST_CHECK_EQUAL(restored.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK(),
                      original.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK());
}

BOOST_AUTO_TEST_CASE(truncated_lane_file_is_rejected_without_changing_live_estimates)
{
    CBlockPolicyEstimator original;
    for (unsigned int height = 0; height < 30; ++height) {
        ProcessFacadeBlock(original, height, 500, 50000);
    }
    CAutoFile file(std::tmpfile(), SER_DISK, CLIENT_VERSION);
    BOOST_REQUIRE(!file.IsNull());
    BOOST_REQUIRE(original.Write(file));
    const long file_size = std::ftell(file.Get());
    BOOST_REQUIRE_GT(file_size, 2);
    Rewind(file);
    std::vector<unsigned char> bytes(static_cast<size_t>(file_size));
    BOOST_REQUIRE_EQUAL(std::fread(bytes.data(), 1, bytes.size(), file.Get()), bytes.size());

    CAutoFile truncated(std::tmpfile(), SER_DISK, CLIENT_VERSION);
    BOOST_REQUIRE(!truncated.IsNull());
    const size_t truncated_size = bytes.size() / 2;
    BOOST_REQUIRE_EQUAL(std::fwrite(bytes.data(), 1, truncated_size, truncated.Get()), truncated_size);
    Rewind(truncated);

    const CAmount classical_before = original.estimateFee(2, FeeEstimateLane::CLASSICAL).GetFeePerK();
    const CAmount pq_before = original.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK();
    BOOST_REQUIRE(classical_before > 0 && pq_before > 0);
    BOOST_CHECK(!original.Read(truncated));
    BOOST_CHECK_EQUAL(original.estimateFee(2, FeeEstimateLane::CLASSICAL).GetFeePerK(), classical_before);
    BOOST_CHECK_EQUAL(original.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK(), pq_before);
}

BOOST_AUTO_TEST_CASE(empty_pq_lane_reports_insufficient_history)
{
    CBlockPolicyEstimator estimator;
    FeeCalculation calc;
    BOOST_CHECK_EQUAL(estimator.estimateSmartFee(2, &calc, true, FeeEstimateLane::PQ).GetFeePerK(), 0);
    BOOST_CHECK_EQUAL(estimator.estimateFee(2, FeeEstimateLane::PQ).GetFeePerK(), 0);
    EstimationResult raw;
    BOOST_CHECK_EQUAL(estimator.estimateRawFee(2, 0.95, FeeEstimateHorizon::SHORT_HALFLIFE,
                                                &raw, FeeEstimateLane::PQ).GetFeePerK(), 0);
}

BOOST_AUTO_TEST_SUITE_END()
