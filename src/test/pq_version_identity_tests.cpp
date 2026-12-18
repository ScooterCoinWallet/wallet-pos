// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <consensus/params.h>
#include <net.h>
#include <protocol.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <version.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace {

constexpr const char* BETA_WARNING =
    "BETA TEST BUILD: This is beta 1 of the post-quantum wallet, not a stable release. "
    "Post-quantum (PQ) features are OFF by default.";

void CheckMessageStart(const CChainParams& params, const std::array<unsigned char, 4>& expected)
{
    const auto& actual = params.MessageStart();
    for (size_t i = 0; i < expected.size(); ++i) {
        BOOST_CHECK_EQUAL(actual[i], expected[i]);
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_version_identity_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(beta_version_and_user_agent)
{
    BOOST_CHECK(!CLIENT_VERSION_IS_RELEASE);
    BOOST_CHECK_EQUAL(CLIENT_VERSION_MAJOR, 0);
    BOOST_CHECK_EQUAL(CLIENT_VERSION_MINOR, 21);
    BOOST_CHECK_EQUAL(CLIENT_VERSION_REVISION, 0);
    BOOST_CHECK_EQUAL(CLIENT_VERSION_BUILD, 0);
    BOOST_CHECK_EQUAL(CLIENT_VERSION, 210000);
    BOOST_CHECK_EQUAL(CLIENT_NAME, "Scootercoin");
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1-pqmainsched");
    BOOST_CHECK_EQUAL(BetaWarning(), BETA_WARNING);
    BOOST_CHECK_EQUAL(FormatFullVersion(), CLIENT_BUILD + "\n\n" + BETA_WARNING);
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {}),
                      "/Scootercoin:0.21.0(beta1; pqmainsched)/");
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {"synthetic"}),
                      "/Scootercoin:0.21.0(beta1; pqmainsched; synthetic)/");
#elif defined(ENABLE_PQ_TESTNET_SCHEDULE)
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1-pqtestnetsched");
    BOOST_CHECK_EQUAL(BetaWarning(), BETA_WARNING);
    BOOST_CHECK_EQUAL(FormatFullVersion(), CLIENT_BUILD + "\n\n" + BETA_WARNING);
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {}),
                      "/Scootercoin:0.21.0(beta1; pqtestnetsched)/");
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {"synthetic"}),
                      "/Scootercoin:0.21.0(beta1; pqtestnetsched; synthetic)/");
#else
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1");
    BOOST_CHECK_EQUAL(BetaWarning(), BETA_WARNING);
    BOOST_CHECK_EQUAL(FormatFullVersion(), CLIENT_BUILD + "\n\n" + BETA_WARNING);
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {}),
                      "/Scootercoin:0.21.0(beta1)/");
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {"synthetic"}),
                      "/Scootercoin:0.21.0(beta1; synthetic)/");
#endif
    BOOST_CHECK_LE(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {}).size(), MAX_SUBVERSION_LENGTH);
}

BOOST_AUTO_TEST_CASE(network_protocol_and_service_bits_are_unchanged)
{
    BOOST_CHECK_EQUAL(PROTOCOL_VERSION, 70015);
    BOOST_CHECK_EQUAL(INIT_PROTO_VERSION, 209);
    BOOST_CHECK_EQUAL(GETHEADERS_VERSION, 70002);
    BOOST_CHECK_EQUAL(MIN_PEER_PROTO_VERSION, 70002);
    BOOST_CHECK_EQUAL(MAX_SUBVERSION_LENGTH, 256U);

    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_NONE), 0U);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_NETWORK), 1U);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_GETUTXO), 2U);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_BLOOM), 4U);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_WITNESS), 8U);
    BOOST_CHECK_EQUAL(static_cast<uint64_t>(NODE_NETWORK_LIMITED), 1024U);
}

BOOST_AUTO_TEST_CASE(chain_identity_and_pq_deployments_are_unchanged)
{
    const auto main_params = CreateChainParams(CBaseChainParams::MAIN);
    const auto test_params = CreateChainParams(CBaseChainParams::TESTNET);
    const auto regtest_params = CreateChainParams(CBaseChainParams::REGTEST);

    CheckMessageStart(*main_params, {0xfb, 0xc0, 0xb6, 0xdb});
    CheckMessageStart(*test_params, {0xc8, 0xe6, 0xc5, 0x8c});
    CheckMessageStart(*regtest_params, {0xf1, 0xed, 0x86, 0xc2});

    const uint256 expected_main_genesis =
        uint256S("d9bf94a4fa2d53855b3eb082446cda22c6f69f85895491b95dff7140ad3e621f");
    BOOST_CHECK_EQUAL(main_params->GetConsensus().hashGenesisBlock, expected_main_genesis);
    BOOST_CHECK_EQUAL(main_params->GenesisBlock().GetHash(), expected_main_genesis);

    const auto& pq = main_params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA];
    BOOST_CHECK_EQUAL(pq.bit, 3);
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK_EQUAL(pq.nStartTime, 1477265354);
    BOOST_CHECK(pq.nTimeout == Consensus::BIP9Deployment::NO_TIMEOUT);
#else
    BOOST_CHECK_EQUAL(pq.nStartTime, 0);
    BOOST_CHECK_EQUAL(pq.nTimeout, 0);
#endif
    BOOST_CHECK_EQUAL(main_params->GetConsensus().pqEnabledProfiles, 4U);

    const uint256 expected_test_genesis =
        uint256S("dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad");
    BOOST_CHECK_EQUAL(test_params->GetConsensus().hashGenesisBlock, expected_test_genesis);
    BOOST_CHECK_EQUAL(test_params->GenesisBlock().GetHash(), expected_test_genesis);

    // Testnet stays unscheduled unless the opt-in isolated-chain schedule build is configured.
    const auto& test_pq = test_params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA];
    BOOST_CHECK_EQUAL(test_pq.bit, 3);
#ifdef ENABLE_PQ_TESTNET_SCHEDULE
    BOOST_CHECK_EQUAL(test_pq.nStartTime, 1596107187);
    BOOST_CHECK(test_pq.nTimeout == Consensus::BIP9Deployment::NO_TIMEOUT);
#else
    BOOST_CHECK_EQUAL(test_pq.nStartTime, 0);
    BOOST_CHECK_EQUAL(test_pq.nTimeout, 0);
#endif

    const uint256 expected_regtest_genesis =
        uint256S("43de7df3255ee0490d1c779ff74f69000259eb5eb75ea59fa6693376896c76e0");
    BOOST_CHECK_EQUAL(regtest_params->GetConsensus().hashGenesisBlock, expected_regtest_genesis);
    BOOST_CHECK_EQUAL(regtest_params->GenesisBlock().GetHash(), expected_regtest_genesis);
}

BOOST_AUTO_TEST_SUITE_END()
