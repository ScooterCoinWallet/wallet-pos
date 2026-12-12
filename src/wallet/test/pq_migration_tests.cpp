// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/standard.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/migration.h>

#include <boost/test/unit_test.hpp>

namespace {

ExposureOutput FakeOutput(unsigned int index, CAmount value)
{
    ExposureOutput output;
    output.outpoint = COutPoint(uint256S(strprintf("%064x", index + 1)), index);
    output.txout = CTxOut(value, CScript() << OP_TRUE);
    return output;
}

/** Each input weighs 400; a part above the limit reports the split error. */
PqMigrationBatchBuilder WeightBuilder(int max_weight, int& calls)
{
    return [max_weight, &calls](const std::vector<ExposureOutput>& part, PqMigrationBatch& batch, std::string& error) {
        ++calls;
        const int weight = static_cast<int>(part.size()) * 400 + 200;
        if (weight > max_weight) {
            error = PQ_MIGRATION_TOO_HEAVY_ERROR;
            return false;
        }
        for (const ExposureOutput& output : part) batch.input_amount += output.txout.nValue;
        batch.fee = static_cast<CAmount>(part.size()) * 100;
        batch.estimated_weight = weight;
        batch.estimated_vsize = weight / 4;
        return true;
    };
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_migration_tests)

BOOST_AUTO_TEST_CASE(priority_matches_planning_study_and_stake_is_explicit)
{
    BOOST_CHECK_EQUAL(PqMigrationPriority({ExposureClass::P2PK}), 1);
    BOOST_CHECK_EQUAL(PqMigrationPriority({ExposureClass::BARE_MULTISIG}), 1);
    BOOST_CHECK_EQUAL(PqMigrationPriority({ExposureClass::REVEALED_KEY}), 2);
    BOOST_CHECK_EQUAL(PqMigrationPriority({ExposureClass::MESSAGE_SIGNED}), 2);
    BOOST_CHECK_EQUAL(PqMigrationPriority({ExposureClass::STAKE_KEY}), 3);
    BOOST_CHECK_EQUAL(PqMigrationPriority({ExposureClass::HIDDEN}), 4);

    // Coinstake outputs are P2PK and revealed too, but remain stake-gated.
    const std::set<ExposureClass> coinstake{
        ExposureClass::P2PK, ExposureClass::REVEALED_KEY, ExposureClass::STAKE_KEY};
    BOOST_CHECK_EQUAL(PqMigrationPriority(coinstake), 3);
    BOOST_CHECK(PqMigrationPrimaryClass(coinstake) == ExposureClass::STAKE_KEY);
    BOOST_CHECK(PqMigrationPrimaryClass({ExposureClass::REVEALED_KEY, ExposureClass::MESSAGE_SIGNED}) ==
                ExposureClass::MESSAGE_SIGNED);
}

BOOST_AUTO_TEST_CASE(planning_dummy_has_pq_size_without_pq_semantics)
{
    const CScript planning = GetScriptForDestination(PqMigrationDummyDestination(false));
    const CScript execution = GetScriptForDestination(PqMigrationDummyDestination(true));
    BOOST_CHECK_EQUAL(planning.size(), execution.size());
    BOOST_CHECK_EQUAL(planning.size(), 34U);
    BOOST_CHECK_EQUAL(planning[0], OP_0);
    BOOST_CHECK_EQUAL(execution[0], OP_1);
    BOOST_CHECK(IsPqWitnessScript(execution));
    BOOST_CHECK(!IsPqWitnessScript(planning));
}

BOOST_AUTO_TEST_CASE(weight_split_keeps_batches_standard_disjoint_and_key_complete)
{
    std::vector<ExposureOutput> outputs;
    CAmount total = 0;
    for (unsigned int index = 0; index < 10; ++index) {
        outputs.push_back(FakeOutput(index, 1000 + index));
        total += 1000 + index;
    }
    constexpr int MAX_WEIGHT = 3 * 400 + 200;
    int calls = 0;
    std::vector<PqMigrationBatch> batches;
    std::string error;
    BOOST_REQUIRE_MESSAGE(SplitPqMigrationBatches(outputs, WeightBuilder(MAX_WEIGHT, calls), batches, error), error);
    BOOST_CHECK(batches.size() > 1);
    std::vector<COutPoint> joined;
    CAmount batched = 0;
    for (const PqMigrationBatch& batch : batches) {
        BOOST_CHECK(!batch.outputs.empty());
        BOOST_CHECK(batch.estimated_weight <= MAX_WEIGHT);
        BOOST_CHECK_EQUAL(batch.estimated_weight, static_cast<int>(batch.outputs.size()) * 400 + 200);
        CAmount batch_amount = 0;
        for (const ExposureOutput& output : batch.outputs) {
            joined.push_back(output.outpoint);
            batch_amount += output.txout.nValue;
        }
        BOOST_CHECK_EQUAL(batch.input_amount, batch_amount);
        batched += batch.input_amount;
    }
    // Disjoint, in order, and the union empties the key.
    BOOST_REQUIRE_EQUAL(joined.size(), outputs.size());
    for (size_t index = 0; index < outputs.size(); ++index) BOOST_CHECK(joined[index] == outputs[index].outpoint);
    BOOST_CHECK_EQUAL(batched, total);

    // No split when one transaction fits.
    calls = 0;
    BOOST_REQUIRE(SplitPqMigrationBatches(outputs, WeightBuilder(100000, calls), batches, error));
    BOOST_CHECK_EQUAL(batches.size(), 1U);
    BOOST_CHECK_EQUAL(calls, 1);
}

BOOST_AUTO_TEST_CASE(non_weight_failures_are_never_split_into_a_partial_migration)
{
    std::vector<ExposureOutput> outputs{FakeOutput(0, 500), FakeOutput(1, 500), FakeOutput(2, 500)};
    int calls = 0;
    std::vector<PqMigrationBatch> batches;
    std::string error;
    const auto dust = [&calls](const std::vector<ExposureOutput>&, PqMigrationBatch&, std::string& build_error) {
        ++calls;
        build_error = "The transaction amount is too small to pay the fee";
        return false;
    };
    BOOST_CHECK(!SplitPqMigrationBatches(outputs, dust, batches, error));
    BOOST_CHECK_EQUAL(calls, 1);
    BOOST_CHECK(batches.empty());
    BOOST_CHECK_EQUAL(error, "The transaction amount is too small to pay the fee");

    // A single output that is still too heavy fails instead of looping.
    calls = 0;
    BOOST_CHECK(!SplitPqMigrationBatches({FakeOutput(0, 500)}, WeightBuilder(100, calls), batches, error));
    BOOST_CHECK_EQUAL(error, PQ_MIGRATION_TOO_HEAVY_ERROR);
    BOOST_CHECK(batches.empty());
}

BOOST_AUTO_TEST_CASE(shared_output_moves_only_when_every_participant_group_is_viable)
{
    const CKeyID stake_key(uint160(std::vector<unsigned char>(20, 0x11)));
    const CKeyID other_key(uint160(std::vector<unsigned char>(20, 0x22)));
    std::vector<PqMigrationSharedOutput> shared(1);
    shared[0].output = FakeOutput(0, 1000);
    shared[0].keys = {stake_key, other_key};

    ApplyPqMigrationSharedOutputRule(shared, {other_key});
    BOOST_CHECK(!shared[0].migratable);
    BOOST_CHECK(shared[0].reason.find("deferred") != std::string::npos);
    ApplyPqMigrationSharedOutputRule(shared, {});
    BOOST_CHECK(!shared[0].migratable);
    ApplyPqMigrationSharedOutputRule(shared, {stake_key, other_key});
    BOOST_CHECK(shared[0].migratable);
}

BOOST_AUTO_TEST_CASE(commit_stops_at_first_failure_and_reports_progress)
{
    std::vector<CTransactionRef> txs;
    for (int index = 0; index < 3; ++index) {
        CMutableTransaction tx;
        tx.nLockTime = index;
        txs.push_back(MakeTransactionRef(tx));
    }
    std::vector<uint256> attempted;
    std::string error;
    const size_t committed = CommitPqMigrationTransactions(txs, [&](const CTransactionRef& tx, std::string& commit_error) {
        attempted.push_back(tx->GetHash());
        if (attempted.size() == 2) {
            commit_error = "synthetic broadcast rejection";
            return false;
        }
        return true;
    }, error);
    BOOST_CHECK_EQUAL(committed, 1U);
    BOOST_CHECK_EQUAL(attempted.size(), 2U);
    BOOST_CHECK_EQUAL(error, "synthetic broadcast rejection");

    attempted.clear();
    BOOST_CHECK_EQUAL(CommitPqMigrationTransactions(txs, [&](const CTransactionRef& tx, std::string&) {
        attempted.push_back(tx->GetHash());
        return true;
    }, error), 3U);
    BOOST_CHECK(error.empty());
    BOOST_CHECK_EQUAL(attempted.size(), 3U);
}

BOOST_AUTO_TEST_SUITE_END()
