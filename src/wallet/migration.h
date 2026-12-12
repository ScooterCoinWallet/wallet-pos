// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_MIGRATION_H
#define BITCOIN_WALLET_MIGRATION_H

#include <amount.h>
#include <interfaces/chain.h>
#include <key.h>
#include <primitives/transaction.h>
#include <wallet/coincontrol.h>
#include <wallet/exposure.h>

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

struct PqMigrationPlan
{
    bool pq_active{false};
    bool include_stake{false};
    std::vector<PqMigrationGroup> groups;
    std::vector<PqMigrationSkipped> skipped;
};

struct PqMigrationTransaction
{
    CTransactionRef tx;
    CAmount input_amount{0};
    CAmount fee{0};
    int estimated_weight{0};
    int estimated_vsize{0};
};

/** The caller holds cs_wallet. No key is reserved and no database record is written. */
bool BuildPqMigrationTransaction(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                                 const std::vector<ExposureOutput>& outputs,
                                 const CTxDestination& destination, CCoinControl coin_control,
                                 bool sign, PqMigrationTransaction& built, std::string& error);

/** Split only when maximum signed standard weight requires it; batches collectively remain key-complete. */
bool BuildPqMigrationBatches(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                             const std::vector<ExposureOutput>& outputs,
                             const CTxDestination& destination, CCoinControl coin_control,
                             std::vector<PqMigrationBatch>& batches, std::string& error);

/** The caller holds cs_wallet. Planning is read-only and works before ACTIVE and while locked. */
PqMigrationPlan BuildPqMigrationPlan(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                                     const CCoinControl& coin_control, int min_conf, bool include_stake);

#endif // BITCOIN_WALLET_MIGRATION_H
