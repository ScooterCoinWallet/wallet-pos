// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_MIGRATION_H
#define BITCOIN_WALLET_MIGRATION_H

#include <amount.h>
#include <interfaces/chain.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <wallet/coincontrol.h>
#include <wallet/exposure.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

class CWallet;
namespace interfaces {
class Chain;
} // namespace interfaces

/** Lower values migrate first. Stake takes precedence over the other classes on its outputs. */
int PqMigrationPriority(const std::set<ExposureClass>& classes);
ExposureClass PqMigrationPrimaryClass(const std::set<ExposureClass>& classes);
const char* PqMigrationReason(ExposureClass primary_class);
const char* PqMigrationStakeChoice();

/** A discarded destination used only for side-effect-free size and fee calculation. */
CTxDestination PqMigrationDummyDestination(bool pq_program);

struct PqMigrationBatch
{
    std::vector<ExposureOutput> outputs;
    CAmount input_amount{0};
    CAmount fee{0};
    int estimated_weight{0};
    int estimated_vsize{0};
};

struct PqMigrationGroup
{
    CKeyID key;
    ExposureClass primary_class{ExposureClass::HIDDEN};
    std::set<ExposureClass> classes;
    std::vector<ExposureOutput> outputs;
    std::vector<PqMigrationBatch> batches;
    CAmount value{0};
    CAmount estimated_fee{0};
    int estimated_weight{0};
    int estimated_vsize{0};
    int oldest_confirmations{0};
    bool historical_priority{false};
    bool selected{false};
    std::string reason;
    //! Outputs also associated with another key group (bare multisig). Each is
    //! listed in every participant group but is spent only once.
    std::set<COutPoint> shared;
    //! Shared outputs held back because another participant group is not
    //! selected or not available; this group is then not key-complete.
    std::vector<ExposureOutput> deferred;
};

struct PqMigrationSkipped
{
    bool has_key{false};
    CKeyID key;
    std::set<ExposureClass> classes;
    std::vector<ExposureOutput> outputs;
    CAmount value{0};
    std::string reason;
};

/** An output associated with several classical key groups. */
struct PqMigrationSharedOutput
{
    ExposureOutput output;
    std::set<CKeyID> keys;
    bool migratable{false};
    std::string reason;
};

struct PqMigrationPlan
{
    bool pq_active{false};
    bool include_stake{false};
    std::vector<PqMigrationGroup> groups;
    std::vector<PqMigrationSkipped> skipped;
    std::vector<PqMigrationSharedOutput> shared;
};

/**
 * A shared output is migratable only when every participant key group is
 * selected and available (viable). Otherwise it is deferred in all of them,
 * so no output of an unselected or blocked key moves as a side effect.
 */
void ApplyPqMigrationSharedOutputRule(std::vector<PqMigrationSharedOutput>& shared, const std::set<CKeyID>& viable);

struct PqMigrationTransaction
{
    CTransactionRef tx;
    CAmount input_amount{0};
    CAmount fee{0};
    int estimated_weight{0};
    int estimated_vsize{0};
};

/** The error a builder returns when a batch exceeds the weight limit; it triggers a split. */
extern const char* const PQ_MIGRATION_TOO_HEAVY_ERROR;

/** The caller holds cs_wallet. No key is reserved and no database record is written. */
bool BuildPqMigrationTransaction(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                                 const std::vector<ExposureOutput>& outputs,
                                 const CTxDestination& destination, CCoinControl coin_control,
                                 bool sign, PqMigrationTransaction& built, std::string& error,
                                 int max_weight = MAX_STANDARD_TX_WEIGHT);

using PqMigrationBatchBuilder =
    std::function<bool(const std::vector<ExposureOutput>&, PqMigrationBatch&, std::string&)>;

/**
 * Halve a part only when the builder reports PQ_MIGRATION_TOO_HEAVY_ERROR. The
 * batches are disjoint, keep the input order and together contain every output.
 */
bool SplitPqMigrationBatches(const std::vector<ExposureOutput>& outputs, const PqMigrationBatchBuilder& build,
                             std::vector<PqMigrationBatch>& batches, std::string& error);

/** Split only when maximum signed standard weight requires it; batches collectively remain key-complete. */
bool BuildPqMigrationBatches(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                             const std::vector<ExposureOutput>& outputs,
                             const CTxDestination& destination, CCoinControl coin_control,
                             std::vector<PqMigrationBatch>& batches, std::string& error,
                             int max_weight = MAX_STANDARD_TX_WEIGHT);

/**
 * The caller holds cs_wallet. Planning is read-only and works before ACTIVE and while locked.
 * When requested_keys is given, only those groups can be selected.
 */
PqMigrationPlan BuildPqMigrationPlan(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                                     const CCoinControl& coin_control, int min_conf, bool include_stake,
                                     const std::set<CKeyID>* requested_keys = nullptr);

/**
 * Commit already built and signed migration transactions in order. Stops at
 * the first failure and returns how many were committed; error explains it.
 */
size_t CommitPqMigrationTransactions(const std::vector<CTransactionRef>& txs,
                                     const std::function<bool(const CTransactionRef&, std::string&)>& commit,
                                     std::string& error);

#endif // BITCOIN_WALLET_MIGRATION_H
