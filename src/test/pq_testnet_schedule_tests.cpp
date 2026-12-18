// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <consensus/consensus.h>
#include <consensus/params.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <versionbits.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace {

constexpr int64_t MAIN_GENESIS_TIME = 1477265354;
constexpr int64_t TESTNET_GENESIS_TIME = 1596107187;
constexpr const char* SCHEDULE_MARKER = "pqtestnetsched";
constexpr const char* MAINPARAMS_SCHEDULE_MARKER = "pqmainsched";

void CheckDeployment(const Consensus::BIP9Deployment& actual,
                     const Consensus::BIP9Deployment& expected)
{
    BOOST_CHECK_EQUAL(actual.bit, expected.bit);
    BOOST_CHECK_EQUAL(actual.nStartTime, expected.nStartTime);
    BOOST_CHECK_EQUAL(actual.nTimeout, expected.nTimeout);
}

void CheckConsensus(const Consensus::Params& actual, const Consensus::Params& expected)
{
    BOOST_CHECK_EQUAL(actual.hashGenesisBlock, expected.hashGenesisBlock);
    BOOST_CHECK_EQUAL(actual.nSubsidyHalvingInterval, expected.nSubsidyHalvingInterval);
    BOOST_CHECK_EQUAL(actual.BIP16Exception, expected.BIP16Exception);
    BOOST_CHECK_EQUAL(actual.BIP34Height, expected.BIP34Height);
    BOOST_CHECK_EQUAL(actual.BIP34Hash, expected.BIP34Hash);
    BOOST_CHECK_EQUAL(actual.BIP65Height, expected.BIP65Height);
    BOOST_CHECK_EQUAL(actual.BIP66Height, expected.BIP66Height);
    BOOST_CHECK_EQUAL(actual.CSVHeight, expected.CSVHeight);
    BOOST_CHECK_EQUAL(actual.SegwitHeight, expected.SegwitHeight);
    BOOST_CHECK_EQUAL(actual.MinBIP9WarningHeight, expected.MinBIP9WarningHeight);
    BOOST_CHECK_EQUAL(actual.SCOOTRewardMatchStep, expected.SCOOTRewardMatchStep);
    BOOST_CHECK_EQUAL(actual.SCOOTRewardMatchHeight, expected.SCOOTRewardMatchHeight);
    BOOST_CHECK_EQUAL(actual.SCOOTDiffAdjHeight, expected.SCOOTDiffAdjHeight);
    BOOST_CHECK_EQUAL(actual.nRuleChangeActivationThreshold, expected.nRuleChangeActivationThreshold);
    BOOST_CHECK_EQUAL(actual.nMinerConfirmationWindow, expected.nMinerConfirmationWindow);
    BOOST_CHECK_EQUAL(actual.nPqMldsaConfirmationWindow, expected.nPqMldsaConfirmationWindow);
    BOOST_CHECK_EQUAL(actual.nPqMldsaActivationThreshold, expected.nPqMldsaActivationThreshold);
    for (int deployment = 0; deployment < Consensus::MAX_VERSION_BITS_DEPLOYMENTS; ++deployment) {
        CheckDeployment(actual.vDeployments[deployment], expected.vDeployments[deployment]);
    }
    BOOST_CHECK_EQUAL(actual.pqEnabledProfiles, expected.pqEnabledProfiles);
    BOOST_CHECK(actual.pqCapMode == expected.pqCapMode);
    BOOST_CHECK_EQUAL(actual.pqCapWeight, expected.pqCapWeight);
    BOOST_CHECK_EQUAL(actual.pqCapCount, expected.pqCapCount);
    BOOST_CHECK_EQUAL(actual.pqCapWindow, expected.pqCapWindow);
    BOOST_CHECK_EQUAL(actual.pqCapWindowMax, expected.pqCapWindowMax);
    BOOST_CHECK_EQUAL(actual.powLimit, expected.powLimit);
    BOOST_CHECK_EQUAL(actual.fPowAllowMinDifficultyBlocks, expected.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK_EQUAL(actual.fPowNoRetargeting, expected.fPowNoRetargeting);
    BOOST_CHECK_EQUAL(actual.nPowTargetSpacing, expected.nPowTargetSpacing);
    BOOST_CHECK_EQUAL(actual.nPowTargetTimespan, expected.nPowTargetTimespan);
    BOOST_CHECK_EQUAL(actual.nMinimumChainWork, expected.nMinimumChainWork);
    BOOST_CHECK_EQUAL(actual.defaultAssumeValid, expected.defaultAssumeValid);
    BOOST_CHECK_EQUAL(actual.posLimit, expected.posLimit);
    BOOST_CHECK_EQUAL(actual.fPoSNoRetargeting, expected.fPoSNoRetargeting);
    BOOST_CHECK_EQUAL(actual.nLastPOWBlock, expected.nLastPOWBlock);
    BOOST_CHECK_EQUAL(actual.nFirstMPoSBlock, expected.nFirstMPoSBlock);
    BOOST_CHECK_EQUAL(actual.nMPoSRewardRecipients, expected.nMPoSRewardRecipients);
    BOOST_CHECK_EQUAL(actual.nEnableHeaderSignatureHeight, expected.nEnableHeaderSignatureHeight);
    BOOST_CHECK_EQUAL(actual.nCheckpointSpan, expected.nCheckpointSpan);
}

Consensus::Params ExpectedMainConsensus()
{
    Consensus::Params expected{};
    expected.hashGenesisBlock = uint256S("d9bf94a4fa2d53855b3eb082446cda22c6f69f85895491b95dff7140ad3e621f");
    expected.nSubsidyHalvingInterval = 840000;
    expected.BIP16Exception = uint256S("000002a62d284b34a40e18f27fc770bf26f7a61560ae6a072a2c95aabc60a129");
    expected.BIP34Height = 100000;
    expected.BIP34Hash = uint256S("50b182ccfd32f5797bfb4189dd478deddad7c5c2a90e85905749253bdd489212");
    expected.BIP65Height = 100000;
    expected.BIP66Height = 100000;
    expected.CSVHeight = 1;
    expected.SegwitHeight = 1;
    expected.MinBIP9WarningHeight = 577;
    expected.SCOOTRewardMatchStep = 40000;
    expected.SCOOTRewardMatchHeight = 120000;
    expected.SCOOTDiffAdjHeight = 130000;
    expected.nRuleChangeActivationThreshold = 432;
    expected.nMinerConfirmationWindow = 576;
    expected.nPqMldsaConfirmationWindow = 576;
    expected.nPqMldsaActivationThreshold = 432;
    expected.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY] = {28, 1199145601, 1230767999};
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {
        3, MAIN_GENESIS_TIME, Consensus::BIP9Deployment::NO_TIMEOUT};
#else
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {3, 0, 0};
#endif
    expected.pqEnabledProfiles = 4;
    expected.pqCapMode = Consensus::PqCapMode::WEIGHT;
    expected.pqCapWeight = 400000;
    expected.pqCapCount = 4;
    expected.pqCapWindow = 24;
    expected.pqCapWindowMax = 48;
    expected.powLimit = uint256S("000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    expected.fPowAllowMinDifficultyBlocks = false;
    expected.fPowNoRetargeting = false;
    expected.nPowTargetSpacing = 150;
    expected.nPowTargetTimespan = 302400;
    expected.nMinimumChainWork = uint256S("0000000000000000000000000000000000000000000000000696b212c0ae1f46");
    expected.defaultAssumeValid = uint256S("50b182ccfd32f5797bfb4189dd478deddad7c5c2a90e85905749253bdd489212");
    expected.posLimit = uint256S("000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    expected.fPoSNoRetargeting = false;
    expected.nLastPOWBlock = 385021;
    expected.nFirstMPoSBlock = 385131;
    expected.nMPoSRewardRecipients = 10;
    expected.nEnableHeaderSignatureHeight = 0;
    expected.nCheckpointSpan = COINBASE_MATURITY;
    return expected;
}

Consensus::Params ExpectedTestnetConsensus()
{
    Consensus::Params expected{};
    expected.hashGenesisBlock = uint256S("dd84df0225a2055d5ea844f8e050e4b7ca140852eca40a27f99f859be09037ad");
    expected.nSubsidyHalvingInterval = 831600;
    expected.BIP16Exception = uint256S("000002a62d284b34a40e18f27fc770bf26f7a61560ae6a072a2c95aabc60a129");
    expected.BIP34Height = 1;
    expected.BIP34Hash = uint256S("000002a62d284b34a40e18f27fc770bf26f7a61560ae6a072a2c95aabc60a129");
    expected.BIP65Height = 1;
    expected.BIP66Height = 1;
    expected.CSVHeight = 1;
    expected.SegwitHeight = 1;
    expected.MinBIP9WarningHeight = 2017;
    expected.SCOOTRewardMatchStep = 400;
    expected.SCOOTRewardMatchHeight = 1200;
    expected.SCOOTDiffAdjHeight = 1500;
    expected.nRuleChangeActivationThreshold = 1512;
    expected.nMinerConfirmationWindow = 2016;
    expected.nPqMldsaConfirmationWindow = 2016;
    expected.nPqMldsaActivationThreshold = 1512;
    expected.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY] = {28, 1199145601, 1230767999};
#ifdef ENABLE_PQ_TESTNET_SCHEDULE
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {
        3, TESTNET_GENESIS_TIME, Consensus::BIP9Deployment::NO_TIMEOUT};
#else
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {3, 0, 0};
#endif
    expected.pqEnabledProfiles = 4;
    expected.pqCapMode = Consensus::PqCapMode::WEIGHT;
    expected.pqCapWeight = 400000;
    expected.pqCapCount = 4;
    expected.pqCapWindow = 24;
    expected.pqCapWindowMax = 48;
    expected.powLimit = uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    expected.fPowAllowMinDifficultyBlocks = true;
    expected.fPowNoRetargeting = false;
    expected.nPowTargetSpacing = 180;
    expected.nPowTargetTimespan = 1800;
    expected.nMinimumChainWork = uint256S("00");
    expected.defaultAssumeValid = uint256S("000002a62d284b34a40e18f27fc770bf26f7a61560ae6a072a2c95aabc60a129");
    expected.posLimit = uint256S("0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    expected.fPoSNoRetargeting = false;
    expected.nLastPOWBlock = 501;
    expected.nFirstMPoSBlock = 611;
    expected.nMPoSRewardRecipients = 10;
    expected.nEnableHeaderSignatureHeight = 0;
    expected.nCheckpointSpan = COINBASE_MATURITY;
    return expected;
}

Consensus::Params ExpectedRegtestConsensus()
{
    Consensus::Params expected{};
    expected.hashGenesisBlock = uint256S("43de7df3255ee0490d1c779ff74f69000259eb5eb75ea59fa6693376896c76e0");
    expected.nSubsidyHalvingInterval = 150;
    expected.BIP16Exception = uint256();
    expected.BIP34Height = 500;
    expected.BIP34Hash = uint256();
    expected.BIP65Height = 1351;
    expected.BIP66Height = 1251;
    expected.CSVHeight = 432;
    expected.SegwitHeight = 0;
    expected.MinBIP9WarningHeight = 0;
    expected.SCOOTRewardMatchStep = 400;
    expected.SCOOTRewardMatchHeight = 1200;
    expected.SCOOTDiffAdjHeight = 1500;
    expected.nRuleChangeActivationThreshold = 108;
    expected.nMinerConfirmationWindow = 144;
    expected.nPqMldsaConfirmationWindow = 4;
    expected.nPqMldsaActivationThreshold = 3;
    expected.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY] = {
        28, 0, Consensus::BIP9Deployment::NO_TIMEOUT};
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {
        3, 0, Consensus::BIP9Deployment::NO_TIMEOUT};
    expected.pqEnabledProfiles = 4;
    expected.pqCapMode = Consensus::PqCapMode::WEIGHT;
    expected.pqCapWeight = 400000;
    expected.pqCapCount = 4;
    expected.pqCapWindow = 24;
    expected.pqCapWindowMax = 48;
    expected.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    expected.fPowAllowMinDifficultyBlocks = true;
    expected.fPowNoRetargeting = true;
    expected.nPowTargetSpacing = 180;
    expected.nPowTargetTimespan = 1800;
    expected.nMinimumChainWork = uint256S("00");
    expected.defaultAssumeValid = uint256S("00");
    expected.posLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    expected.fPoSNoRetargeting = true;
    expected.nLastPOWBlock = 110;
    expected.nFirstMPoSBlock = 5000;
    expected.nMPoSRewardRecipients = 10;
    expected.nEnableHeaderSignatureHeight = 0;
    expected.nCheckpointSpan = COINBASE_MATURITY;
    return expected;
}

class MockChain
{
public:
    MockChain(int height, uint32_t block_time)
    {
        while (static_cast<int>(m_blocks.size()) <= height) {
            std::unique_ptr<CBlockIndex> block(new CBlockIndex());
            block->nHeight = m_blocks.size();
            block->pprev = m_blocks.empty() ? nullptr : m_blocks.back().get();
            block->nTime = block_time;
            block->nVersion = VERSIONBITS_TOP_BITS | (1U << 3);
            block->BuildSkip();
            m_blocks.push_back(std::move(block));
        }
    }

    const CBlockIndex* Tip() const { return m_blocks.back().get(); }

private:
    std::vector<std::unique_ptr<CBlockIndex>> m_blocks;
};

ThresholdState PqState(const CBlockIndex* tip, const Consensus::Params& params)
{
    VersionBitsCache cache;
    return VersionBitsState(tip, params, Consensus::DEPLOYMENT_PQ_MLDSA, cache);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_testnet_schedule_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(consensus_parameters_match_the_default_build)
{
    const auto main_params = CreateChainParams(CBaseChainParams::MAIN);
    const auto test_params = CreateChainParams(CBaseChainParams::TESTNET);
    const auto regtest_params = CreateChainParams(CBaseChainParams::REGTEST);

    CheckConsensus(main_params->GetConsensus(), ExpectedMainConsensus());
    CheckConsensus(test_params->GetConsensus(), ExpectedTestnetConsensus());
    CheckConsensus(regtest_params->GetConsensus(), ExpectedRegtestConsensus());

    BOOST_CHECK_EQUAL(main_params->GenesisBlock().GetHash(), main_params->GetConsensus().hashGenesisBlock);
    BOOST_CHECK_EQUAL(test_params->GenesisBlock().GetHash(), test_params->GetConsensus().hashGenesisBlock);
    BOOST_CHECK_EQUAL(regtest_params->GenesisBlock().GetHash(), regtest_params->GetConsensus().hashGenesisBlock);
    BOOST_CHECK_EQUAL(test_params->NetworkIDString(), CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(test_params->GetDefaultPort(), 58932);
    BOOST_CHECK_EQUAL(test_params->GenesisBlock().nTime, TESTNET_GENESIS_TIME);
    BOOST_CHECK_EQUAL(test_params->GenesisBlock().nNonce, 398386U);
    BOOST_CHECK_EQUAL(test_params->GenesisBlock().nBits, 0x1e0fffffU);
}

BOOST_AUTO_TEST_CASE(versionbits_states_match_the_build_variant)
{
    const auto main_params = CreateChainParams(CBaseChainParams::MAIN);
    const auto test_params = CreateChainParams(CBaseChainParams::TESTNET);
    const auto regtest_params = CreateChainParams(CBaseChainParams::REGTEST);

    BOOST_CHECK(PqState(nullptr, main_params->GetConsensus()) == ThresholdState::DEFINED);
    BOOST_CHECK(PqState(nullptr, test_params->GetConsensus()) == ThresholdState::DEFINED);
    BOOST_CHECK(PqState(nullptr, regtest_params->GetConsensus()) == ThresholdState::DEFINED);

    const MockChain main_before_boundary(574, TESTNET_GENESIS_TIME);
    const MockChain main_at_boundary(575, TESTNET_GENESIS_TIME);
    BOOST_CHECK(PqState(main_before_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::DEFINED);
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK(PqState(main_at_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::STARTED);
#else
    BOOST_CHECK(PqState(main_at_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::FAILED);
#endif

    const MockChain test_before_boundary(2014, TESTNET_GENESIS_TIME);
    const MockChain test_at_boundary(2015, TESTNET_GENESIS_TIME);
    const MockChain test_second_boundary(4031, TESTNET_GENESIS_TIME);
    BOOST_CHECK(PqState(test_before_boundary.Tip(), test_params->GetConsensus()) == ThresholdState::DEFINED);
#ifdef ENABLE_PQ_TESTNET_SCHEDULE
    BOOST_CHECK(PqState(test_at_boundary.Tip(), test_params->GetConsensus()) == ThresholdState::STARTED);
    // Signalling bits on PoW headers do not advance this PoS-only deployment.
    BOOST_CHECK(PqState(test_second_boundary.Tip(), test_params->GetConsensus()) == ThresholdState::STARTED);
#else
    // The zero-length default schedule expires directly from DEFINED. It can
    // never enter STARTED, LOCKED_IN or ACTIVE.
    BOOST_CHECK(PqState(test_at_boundary.Tip(), test_params->GetConsensus()) == ThresholdState::FAILED);
    BOOST_CHECK(PqState(test_second_boundary.Tip(), test_params->GetConsensus()) == ThresholdState::FAILED);
#endif
}

BOOST_AUTO_TEST_CASE(version_identity_marks_only_the_scheduled_build)
{
    const std::string full_version = FormatFullVersion();
    const std::string subversion = FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {});
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK(full_version.find(MAINPARAMS_SCHEDULE_MARKER) != std::string::npos);
    BOOST_CHECK(full_version.find(SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1-pqmainsched");
    BOOST_CHECK_EQUAL(subversion, "/Scootercoin:0.21.0(beta1; pqmainsched)/");
#elif defined(ENABLE_PQ_TESTNET_SCHEDULE)
    BOOST_CHECK(full_version.find(SCHEDULE_MARKER) != std::string::npos);
    BOOST_CHECK(full_version.find(MAINPARAMS_SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1-pqtestnetsched");
    BOOST_CHECK_EQUAL(subversion, "/Scootercoin:0.21.0(beta1; pqtestnetsched)/");
#else
    BOOST_CHECK(full_version.find(SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK(subversion.find(SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK(full_version.find(MAINPARAMS_SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK(subversion.find(MAINPARAMS_SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1");
    BOOST_CHECK_EQUAL(subversion, "/Scootercoin:0.21.0(beta1)/");
#endif
    // A different numeric client version must not acquire either build marker.
    BOOST_CHECK(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION - 1, {}).find(SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION - 1, {}).find(MAINPARAMS_SCHEDULE_MARKER) == std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
