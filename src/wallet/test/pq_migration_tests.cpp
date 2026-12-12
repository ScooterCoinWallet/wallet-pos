// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/standard.h>
#include <wallet/migration.h>

#include <boost/test/unit_test.hpp>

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

BOOST_AUTO_TEST_SUITE_END()
