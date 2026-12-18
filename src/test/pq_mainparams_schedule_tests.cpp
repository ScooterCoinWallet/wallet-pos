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
#include <init.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/system.h>
#include <versionbits.h>

#include <univalue.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
// Defined in init.cpp only in the test-only private main-chain schedule build.
bool CheckPqPrivateMainParamsArgs(const ArgsManager& args, const std::string& chain, std::string& error);
#endif

namespace {

constexpr int64_t MAIN_GENESIS_TIME = 1477265354;
constexpr const char* SCHEDULE_MARKER = "pqmainsched";
constexpr const char* TESTNET_MARKER = "pqtestnetsched";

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
    // The only permitted difference: start time and timeout.
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {
        3, MAIN_GENESIS_TIME, Consensus::BIP9Deployment::NO_TIMEOUT};
#else
    expected.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA] = {3, 0, 0};
#endif
    expected.pqEnabledProfiles = 4; // ML-DSA-65 only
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
        3, 1596107187, Consensus::BIP9Deployment::NO_TIMEOUT};
#else
    // Unscheduled in the default build and in the main-chain schedule build.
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

const std::vector<std::pair<int, const char*>> MAIN_CHECKPOINTS{
    {2, "8f51144692817d211813fe68844cde62cc1b1b4507d271549afd50db5c8f3347"},
    {10000, "b0bf17503abdf0a1208b57bde9af93b978d8c26509742d25de099f2ecd247b88"},
    {16150, "33eab32c1b4c6288094dd0c658129881c83184f51b66a5cb5c32c4830e1c2232"},
    {22000, "81116ba5cbd399550169dbac5652893b3aa17fe2c2933b8f171ec0447524d067"},
    {44000, "80d9b1c02b8721d1034a56d256610a6a6d783b51999ec85b6695a98a9c9fc9f0"},
    {80000, "b6fe3b37a9725769619cabc5fa9111e0b0131046f9fc026d1cce174cecec6436"},
    {100000, "50b182ccfd32f5797bfb4189dd478deddad7c5c2a90e85905749253bdd489212"},
    {150000, "9fb2ea74f7ce5398f664a4936c8da72bc4f85c66f2cc3287ca4ab732d6fe29ed"},
    {200000, "0f3038be17422c0c25fbcbf79ca64adc7037e744bbd3410f92fd4e4bec0b24c0"},
    {250000, "79d7d7e2f6d5bf0875e083807f063c2ca0c4c42cbf1425fde4049524b8fe206f"},
    {300000, "8bb38b9a0f90c52f1eba0ecccf9dcd1834feefbc9c5fd114deb535fa8786c40e"},
    {320000, "d0b1b4d8af0045cf7baa1dae1d233a1b4bc1131b61f39aa482a69bd2e3fa2c19"},
    {330000, "94dee6208616969394ec5af3f5a7aec6990c9d95df04e1c734074878adfd2a2c"},
    {340000, "bc81582e434d0bf2360ab35abcccbcd0172bdb09a9e5aa5ec3fd6469fa3193c5"},
    {360000, "ca3e15d6b371d5c1dcd4b5f59a2cd69788127c2227ddc0d0a8481de232285004"},
    {380000, "8a90991fc02d11f3fb0d18970848d7c58dd4cccd60592e926d643dafad6b0fe7"},
    {385000, "2cda800ab53f0f1ec8cf4ddc37ce548d62198e6910d349126f9125a19ccfba43"},
};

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

#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
class GuardArgsManager : public ArgsManager
{
public:
    bool ReadConfig(const std::string& config, std::string& error)
    {
        std::istringstream stream(config);
        return ReadConfigStream(stream, "guard-test.conf", error);
    }
};

//! Parse argv and optional config text into a fresh manager known to the guard.
std::unique_ptr<ArgsManager> GuardArgs(const std::vector<std::string>& argv, const std::string& config = "")
{
    std::unique_ptr<GuardArgsManager> args(new GuardArgsManager());
    for (const char* name : {"-pqprivatemainparams", "-connect", "-addnode", "-seednode",
                             "-externalip", "-proxy", "-onion", "-dnsseed", "-forcednsseed",
                             "-discover", "-upnp", "-listen", "-listenonion", "-bind",
                             "-whitebind", "-zmqpubhashblock", "-zmqpubhashtx",
                             "-zmqpubrawblock", "-zmqpubrawtx", "-zmqpubhashblockhwm",
                             "-zmqpubhashtxhwm", "-zmqpubrawblockhwm", "-zmqpubrawtxhwm",
                             "-zmqpubsequence", "-zmqpubfuture"}) {
        args->AddArg(name, "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    }
    std::vector<const char*> raw{"scootercoind"};
    for (const std::string& arg : argv) raw.push_back(arg.c_str());
    std::string error;
    BOOST_REQUIRE_MESSAGE(args->ParseParameters(raw.size(), raw.data(), error), error);
    if (!config.empty()) BOOST_REQUIRE_MESSAGE(args->ReadConfig(config, error), error);
    return std::unique_ptr<ArgsManager>(args.release());
}

const std::vector<std::string> ISOLATED{
    "-pqprivatemainparams", "-connect=127.0.0.1:41001", "-dnsseed=0", "-discover=0",
    "-upnp=0", "-listenonion=0", "-listen=0"};

std::vector<std::string> Isolated(std::vector<std::string> extra)
{
    std::vector<std::string> argv(ISOLATED);
    argv.insert(argv.end(), extra.begin(), extra.end());
    return argv;
}

std::vector<std::string> Without(const std::string& removed)
{
    std::vector<std::string> argv;
    for (const std::string& arg : ISOLATED) {
        if (arg != removed) argv.push_back(arg);
    }
    BOOST_REQUIRE_EQUAL(argv.size() + 1, ISOLATED.size());
    return argv;
}

void CheckAccepted(const std::vector<std::string>& argv, const std::string& chain)
{
    const auto args = GuardArgs(argv);
    std::string error;
    BOOST_CHECK_MESSAGE(CheckPqPrivateMainParamsArgs(*args, chain, error), chain + ": " + error);
}

void CheckRefused(const std::vector<std::string>& argv, const std::string& chain, const std::string& reason,
                  const std::string& config = "")
{
    const auto args = GuardArgs(argv, config);
    std::string error;
    const bool accepted = CheckPqPrivateMainParamsArgs(*args, chain, error);
    std::string joined;
    for (const std::string& arg : argv) joined += " " + arg;
    BOOST_CHECK_MESSAGE(!accepted, "accepted:" + joined);
    BOOST_CHECK_MESSAGE(error.rfind("pqprivatemainparams: ", 0) == 0, error);
    BOOST_CHECK_MESSAGE(error.find(reason) != std::string::npos, "'" + error + "' lacks '" + reason + "' for" + joined);
}
#endif

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_mainparams_schedule_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(consensus_parameters_differ_only_in_the_main_schedule)
{
    const auto main_params = CreateChainParams(CBaseChainParams::MAIN);
    const auto test_params = CreateChainParams(CBaseChainParams::TESTNET);
    const auto regtest_params = CreateChainParams(CBaseChainParams::REGTEST);

    CheckConsensus(main_params->GetConsensus(), ExpectedMainConsensus());
    CheckConsensus(test_params->GetConsensus(), ExpectedTestnetConsensus());
    CheckConsensus(regtest_params->GetConsensus(), ExpectedRegtestConsensus());

    const auto& main_pq = main_params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA];
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK_EQUAL(main_pq.nStartTime, MAIN_GENESIS_TIME);
    BOOST_CHECK_LE(main_pq.nStartTime, main_params->GenesisBlock().GetBlockTime());
    const int64_t no_timeout{Consensus::BIP9Deployment::NO_TIMEOUT}; // avoid ODR-use in C++11
    BOOST_CHECK_EQUAL(main_pq.nTimeout, no_timeout);
#else
    BOOST_CHECK_EQUAL(main_pq.nStartTime, 0);
    BOOST_CHECK_EQUAL(main_pq.nTimeout, 0);
#endif
    BOOST_CHECK_EQUAL(main_pq.bit, 3);

    // Genesis, network identity and checkpoints are identical in both builds.
    const CBlock& genesis = main_params->GenesisBlock();
    BOOST_CHECK_EQUAL(genesis.GetHash(), main_params->GetConsensus().hashGenesisBlock);
    BOOST_CHECK_EQUAL(genesis.hashMerkleRoot, uint256S("4db42f7b571df82cc049231f8ac54100e0ba40b7dc9815e4870f52020975ba30"));
    BOOST_CHECK_EQUAL(genesis.nTime, static_cast<uint32_t>(MAIN_GENESIS_TIME));
    BOOST_CHECK_EQUAL(genesis.nNonce, 595800U);
    BOOST_CHECK_EQUAL(genesis.nBits, 0x1e0ffff0U);
    BOOST_CHECK_EQUAL(main_params->NetworkIDString(), CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(main_params->GetDefaultPort(), 25333);
    const auto& start = main_params->MessageStart();
    BOOST_CHECK_EQUAL(start[0], 0xfb);
    BOOST_CHECK_EQUAL(start[1], 0xc0);
    BOOST_CHECK_EQUAL(start[2], 0xb6);
    BOOST_CHECK_EQUAL(start[3], 0xdb);
    BOOST_CHECK_EQUAL(main_params->Bech32HRP(), "scoot");
    BOOST_CHECK(main_params->Base58Prefix(CChainParams::PUBKEY_ADDRESS) == std::vector<unsigned char>(1, 48));
    BOOST_CHECK(main_params->Base58Prefix(CChainParams::SCRIPT_ADDRESS) == std::vector<unsigned char>(1, 5));
    BOOST_CHECK(main_params->Base58Prefix(CChainParams::SECRET_KEY) == std::vector<unsigned char>(1, 176));
    BOOST_CHECK_EQUAL(main_params->DNSSeeds().size(), 9U);
    BOOST_CHECK(!main_params->IsTestChain());
    BOOST_CHECK(!main_params->IsMockableChain());

    const MapCheckpoints& checkpoints = main_params->Checkpoints().mapCheckpoints;
    BOOST_REQUIRE_EQUAL(checkpoints.size(), MAIN_CHECKPOINTS.size());
    for (const auto& checkpoint : MAIN_CHECKPOINTS) {
        const auto it = checkpoints.find(checkpoint.first);
        BOOST_REQUIRE(it != checkpoints.end());
        BOOST_CHECK_EQUAL(it->second, uint256S(checkpoint.second));
    }
    BOOST_CHECK_EQUAL(main_params->TxData().nTime, 1651276525);
    BOOST_CHECK_EQUAL(main_params->TxData().nTxCount, 1327614);
}

BOOST_AUTO_TEST_CASE(versionbits_states_match_the_build_variant)
{
    const auto main_params = CreateChainParams(CBaseChainParams::MAIN);
    const auto test_params = CreateChainParams(CBaseChainParams::TESTNET);

    BOOST_CHECK(PqState(nullptr, main_params->GetConsensus()) == ThresholdState::DEFINED);
    const MockChain main_before_boundary(574, MAIN_GENESIS_TIME);
    const MockChain main_at_boundary(575, MAIN_GENESIS_TIME);
    const MockChain main_second_boundary(1151, MAIN_GENESIS_TIME);
    BOOST_CHECK(PqState(main_before_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::DEFINED);
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK(PqState(main_at_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::STARTED);
    // Signalling bits on PoW headers do not advance this PoS-only deployment.
    BOOST_CHECK(PqState(main_second_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::STARTED);
#else
    // The zero-length default schedule expires directly from DEFINED to FAILED.
    BOOST_CHECK(PqState(main_at_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::FAILED);
    BOOST_CHECK(PqState(main_second_boundary.Tip(), main_params->GetConsensus()) == ThresholdState::FAILED);
#endif

#ifndef ENABLE_PQ_TESTNET_SCHEDULE
    const MockChain test_at_boundary(2015, 1596107187);
    BOOST_CHECK(PqState(test_at_boundary.Tip(), test_params->GetConsensus()) == ThresholdState::FAILED);
#endif
}

BOOST_AUTO_TEST_CASE(version_identity_marks_only_the_scheduled_build)
{
    const std::string full_version = FormatFullVersion();
    const std::string subversion = FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {});
    BOOST_CHECK_EQUAL(CLIENT_VERSION, 210000);
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK(full_version.find(SCHEDULE_MARKER) != std::string::npos);
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1-pqmainsched");
    BOOST_CHECK_EQUAL(subversion, "/Scootercoin:0.21.0(beta1; pqmainsched)/");
    BOOST_CHECK_EQUAL(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, {"synthetic"}),
                      "/Scootercoin:0.21.0(beta1; pqmainsched; synthetic)/");
#else
    BOOST_CHECK(full_version.find(SCHEDULE_MARKER) == std::string::npos);
    BOOST_CHECK(subversion.find(SCHEDULE_MARKER) == std::string::npos);
#endif
#ifndef ENABLE_PQ_TESTNET_SCHEDULE
    BOOST_CHECK(full_version.find(TESTNET_MARKER) == std::string::npos);
#endif
#if !defined(ENABLE_PQ_MAINPARAMS_SCHEDULE) && !defined(ENABLE_PQ_TESTNET_SCHEDULE)
    BOOST_CHECK_EQUAL(CLIENT_BUILD, "v0.21.0-beta1");
    BOOST_CHECK_EQUAL(subversion, "/Scootercoin:0.21.0(beta1)/");
#endif
    // A different numeric client version must not acquire the build marker.
    BOOST_CHECK(FormatSubVersion(CLIENT_NAME, CLIENT_VERSION - 1, {}).find(SCHEDULE_MARKER) == std::string::npos);
}

BOOST_AUTO_TEST_CASE(runtime_flag_exists_only_in_the_scheduled_build)
{
    gArgs.ClearArgs();
    SetupServerArgs();
    const bool registered = static_cast<bool>(gArgs.GetArgFlags("-pqprivatemainparams"));
    const char* argv[] = {"scootercoind", "-pqprivatemainparams"};
    std::string error;
    const bool parsed = gArgs.ParseParameters(2, argv, error);
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK(registered);
    BOOST_CHECK_MESSAGE(parsed, error);
#else
    // A default build rejects the flag as an unknown command-line parameter,
    // so it cannot enable anything.
    BOOST_CHECK(!registered);
    BOOST_CHECK(!parsed);
    BOOST_CHECK_EQUAL(error, "Invalid parameter -pqprivatemainparams");
#endif
    gArgs.ClearArgs();
    const char* empty[] = {"scootercoind"};
    BOOST_CHECK(gArgs.ParseParameters(1, empty, error));
}

#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
BOOST_AUTO_TEST_CASE(guard_accepts_only_isolated_main_configurations)
{
    CheckAccepted(ISOLATED, CBaseChainParams::MAIN);
    CheckAccepted(Isolated({"-connect=[::1]:41002", "-addnode=127.0.0.2:41003",
                            "-seednode=127.0.0.3", "-externalip=127.0.0.1", "-noproxy",
                            "-forcednsseed=0"}),
                  CBaseChainParams::MAIN);
    CheckAccepted(Isolated({"-listen=1", "-bind=127.0.0.1:41004", "-whitebind=noban@[::1]:41005"}),
                  CBaseChainParams::MAIN);
    // Chains other than main are unchanged and need no flag.
    CheckAccepted({}, CBaseChainParams::TESTNET);
    CheckAccepted({}, CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_CASE(guard_refuses_every_routed_or_discovering_configuration)
{
    const std::string main = CBaseChainParams::MAIN;
    // Flag requirement.
    CheckRefused({}, main, "must never join the public network");
    CheckRefused(Without("-pqprivatemainparams"), main, "must never join the public network");
    CheckRefused(Isolated({"-pqprivatemainparams=0"}), main, "must never join the public network");
    CheckRefused({"-pqprivatemainparams"}, CBaseChainParams::TESTNET, "only valid with main-chain parameters");
    CheckRefused({"-pqprivatemainparams"}, CBaseChainParams::REGTEST, "only valid with main-chain parameters");
    // Connect-only to loopback.
    CheckRefused(Without("-connect=127.0.0.1:41001"), main, "at least one -connect");
    CheckRefused(Isolated({"-noconnect"}), main, "at least one -connect");
    CheckRefused(Isolated({"-connect=192.0.2.1:41001"}), main, "-connect must be");
    CheckRefused(Isolated({"-connect=0.0.0.0:41001"}), main, "-connect must be");
    CheckRefused(Isolated({"-connect=10.0.0.1"}), main, "-connect must be");
    CheckRefused(Isolated({"-connect=[2001:db8::1]:41001"}), main, "-connect must be");
    CheckRefused(Isolated({"-connect=localhost:41001"}), main, "-connect must be");
    CheckRefused(Isolated({"-connect=node01.scootercoin.org"}), main, "-connect must be");
    CheckRefused(Isolated({"-connect=0"}), main, "-connect must be");
    CheckRefused(Isolated({"-addnode=192.0.2.1"}), main, "-addnode must be");
    CheckRefused(Isolated({"-seednode=192.0.2.1"}), main, "-seednode must be");
    CheckRefused(Isolated({"-externalip=192.0.2.1"}), main, "-externalip must be");
    CheckRefused(Isolated({"-proxy=127.0.0.1:9050"}), main, "-proxy is not allowed");
    CheckRefused(Isolated({"-onion=127.0.0.1:9050"}), main, "-onion is not allowed");
    // Discovery off.
    CheckRefused(Without("-dnsseed=0"), main, "-dnsseed=0 is required");
    CheckRefused(Isolated({"-dnsseed=1"}), main, "-dnsseed=0 is required");
    CheckRefused(Isolated({"-forcednsseed=1"}), main, "-forcednsseed=0 is required");
    CheckRefused(Without("-discover=0"), main, "-discover=0 is required");
    CheckRefused(Isolated({"-discover=1"}), main, "-discover=0 is required");
    CheckRefused(Without("-upnp=0"), main, "-upnp=0 is required");
    CheckRefused(Isolated({"-upnp=1"}), main, "-upnp=0 is required");
    CheckRefused(Without("-listenonion=0"), main, "-listenonion=0 is required");
    CheckRefused(Isolated({"-listenonion=1"}), main, "-listenonion=0 is required");
    // Listening only on loopback.
    CheckRefused(Without("-listen=0"), main, "-listen=0 or a loopback -bind");
    CheckRefused(Isolated({"-listen=1"}), main, "-listen=0 or a loopback -bind");
    CheckRefused(Isolated({"-listen=1", "-bind=0.0.0.0:41004"}), main, "-bind must be");
    CheckRefused(Isolated({"-listen=1", "-bind=192.0.2.1:41004"}), main, "-bind must be");
    CheckRefused(Isolated({"-listen=1", "-bind=127.0.0.1:41004", "-bind=[::]:41005"}), main, "-bind must be");
    CheckRefused(Isolated({"-listen=1", "-whitebind=noban@0.0.0.0:41005"}), main, "-whitebind must be");
    CheckRefused(Isolated({"-listen=1", "-whitebind=192.0.2.1:41005"}), main, "-whitebind must be");
}

BOOST_AUTO_TEST_CASE(guard_refuses_every_zmq_publisher_setting)
{
    const std::string main = CBaseChainParams::MAIN;
    const std::string suffix = " is not allowed in the private main-parameter build";
    CheckAccepted(ISOLATED, main);
    for (const char* option : {"-zmqpubhashblock", "-zmqpubhashtx", "-zmqpubrawblock",
                               "-zmqpubrawtx", "-zmqpubhashblockhwm", "-zmqpubhashtxhwm",
                               "-zmqpubrawblockhwm", "-zmqpubrawtxhwm", "-zmqpubsequence",
                               "-zmqpubfuture"}) {
        CheckRefused(Isolated({std::string(option) + "=tcp://192.0.2.1:41490"}), main,
                     std::string(option) + suffix);
    }
    CheckRefused(Isolated({"-zmqpubrawblock="}), main, "-zmqpubrawblock" + suffix);
    CheckRefused(Isolated({"-nozmqpubrawblock"}), main, "-zmqpubrawblock" + suffix);
    CheckRefused(ISOLATED, main, "-zmqpubhashtx" + suffix,
                 "zmqpubhashtx=tcp://192.0.2.1:41491\n");
    CheckRefused(ISOLATED, main, "-zmqpubrawtx" + suffix, "nozmqpubrawtx=1\n");
}
#endif

BOOST_AUTO_TEST_SUITE_END()
