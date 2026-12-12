// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>
#include <limits>

namespace Consensus {

enum class PqCapMode {
    WEIGHT,
    COUNT,
};

static constexpr uint64_t DEFAULT_PQ_CAP_WEIGHT = 400000;
static constexpr uint32_t DEFAULT_PQ_CAP_COUNT = 4;
static constexpr uint32_t DEFAULT_PQ_CAP_WINDOW = 24;
static constexpr uint64_t DEFAULT_PQ_CAP_WINDOW_MAX = 48;
static constexpr uint64_t MAX_PQ_CAP_WEIGHT = 4000000;
static constexpr uint32_t MAX_PQ_CAP_WINDOW = 256;
static constexpr uint64_t MAX_PQ_CAP_WINDOW_MAX = 1000000;

enum DeploymentPos
{
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_PQ_MLDSA,
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in versionbits.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit;
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime;
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout;

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /* Block hash that is excepted from BIP16 enforcement */
    uint256 BIP16Exception;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and segwit activations. */
    int MinBIP9WarningHeight;
    /** The size of the step going towards reward matching - rewards from
     * both chains, scootercoin and scootercoin pos are coming in sync with steps of this size. */
    int SCOOTRewardMatchStep;
    /** Block height at which SCOOTRewardMatch becomes active - rewards from
     * both chains, scootercoin and scootercoin pos are in sync as of this height. */
    int SCOOTRewardMatchHeight;
    /** Block height at which SCOOTDiffAdj becomes active - difficulty adjustment
     * formula is changed so that block times are more reliable. */
    int SCOOTDiffAdjHeight;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    /** PQ deployment window and threshold, explicit for each network. */
    uint32_t nPqMldsaConfirmationWindow{0};
    uint32_t nPqMldsaActivationThreshold{0};
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /**
     * PQ witness profiles accepted once DEPLOYMENT_PQ_MLDSA is ACTIVE, as a set:
     * bit n enables witness profile byte n (see PqProfiles() in
     * script/interpreter.h). Zero enables no profile, so every PQ spend fails.
     */
    uint32_t pqEnabledProfiles{0};
    /** PQ-classed transaction resource limits, active with DEPLOYMENT_PQ_MLDSA. */
    PqCapMode pqCapMode{PqCapMode::WEIGHT};
    uint64_t pqCapWeight{DEFAULT_PQ_CAP_WEIGHT};
    uint32_t pqCapCount{DEFAULT_PQ_CAP_COUNT};
    uint32_t pqCapWindow{DEFAULT_PQ_CAP_WINDOW};
    uint64_t pqCapWindowMax{DEFAULT_PQ_CAP_WINDOW_MAX};
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    uint256 nMinimumChainWork;
    uint256 defaultAssumeValid;
    /** Proof of stake parameters */
    uint256 posLimit;
    bool fPoSNoRetargeting;
    int nLastPOWBlock;
    int nFirstMPoSBlock;
    int nMPoSRewardRecipients;
    int nEnableHeaderSignatureHeight;
    /** Block sync-checkpoint span*/
    int nCheckpointSpan;
};
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
