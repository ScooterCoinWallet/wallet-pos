// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/migration.h>

#include <policy/policy.h>
#include <util/string.h>
#include <util/translation.h>
#include <validation.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>

namespace {

bool IsHistoricalPriorityOutput(const CWallet& wallet, const ExposureOutput& output)
{
    const CWalletTx* wtx = wallet.GetWalletTx(output.outpoint.hash);
    return wtx && (wtx->IsCoinBase() || wtx->IsCoinStake());
}

std::string UnavailableReason(const ExposureOutput& output, int min_conf)
{
    const std::string outpoint = output.outpoint.hash.GetHex() + ":" + ToString(output.outpoint.n);
    if (output.confirmations < min_conf) return "Output has fewer than the requested confirmations: " + outpoint;
    if (output.stake_locked) return "Stake-locked output is immature: " + outpoint;
    if (output.immature) return "Immature output cannot be migrated: " + outpoint;
    if (output.locked) return "Locked output cannot be migrated: " + outpoint;
    if (!output.spendable) return "Output is not spendable with this wallet's keys: " + outpoint;
    if (!output.solvable) return "Output is not solvable with this wallet's keys: " + outpoint;
    return "";
}

void AccumulateEstimate(PqMigrationGroup& group)
{
    group.value = 0;
    group.estimated_fee = 0;
    group.estimated_weight = 0;
    group.estimated_vsize = 0;
    group.oldest_confirmations = 0;
    for (const ExposureOutput& output : group.outputs) {
        group.value += output.txout.nValue;
        group.oldest_confirmations = std::max(group.oldest_confirmations, output.confirmations);
    }
    for (const PqMigrationBatch& batch : group.batches) {
        group.estimated_fee += batch.fee;
        group.estimated_weight += batch.estimated_weight;
        group.estimated_vsize += batch.estimated_vsize;
    }
}

} // namespace

int PqMigrationPriority(const std::set<ExposureClass>& classes)
{
    // Active stake is an explicit choice even though its coinstake script is
    // also P2PK and its key is necessarily revealed.
    if (classes.count(ExposureClass::STAKE_KEY)) return 3;
    if (classes.count(ExposureClass::P2PK) || classes.count(ExposureClass::BARE_MULTISIG)) return 1;
    if (classes.count(ExposureClass::REVEALED_KEY) || classes.count(ExposureClass::MESSAGE_SIGNED)) return 2;
    if (classes.count(ExposureClass::HIDDEN)) return 4;
    return 5;
}

ExposureClass PqMigrationPrimaryClass(const std::set<ExposureClass>& classes)
{
    if (classes.count(ExposureClass::STAKE_KEY)) return ExposureClass::STAKE_KEY;
    if (classes.count(ExposureClass::P2PK)) return ExposureClass::P2PK;
    if (classes.count(ExposureClass::BARE_MULTISIG)) return ExposureClass::BARE_MULTISIG;
    if (classes.count(ExposureClass::MESSAGE_SIGNED)) return ExposureClass::MESSAGE_SIGNED;
    if (classes.count(ExposureClass::REVEALED_KEY)) return ExposureClass::REVEALED_KEY;
    return ExposureClass::HIDDEN;
}

const char* PqMigrationReason(ExposureClass primary_class)
{
    switch (primary_class) {
    case ExposureClass::P2PK:
        return "The public key is already exposed by P2PK; migrate this key completely before lower-priority classes.";
    case ExposureClass::BARE_MULTISIG:
        return "Bare multisig exposes every participant key; migrate all outputs associated with this key.";
    case ExposureClass::REVEALED_KEY:
        return "The key was revealed by an earlier spend or sibling output; leave no UTXO or classical change on it.";
    case ExposureClass::MESSAGE_SIGNED:
        return "Message signing made this funded key recoverable; move every UTXO on the key without classical change.";
    case ExposureClass::STAKE_KEY:
        return "Active classical staking funds require explicit opt-in because migration stops staking until PQ-PoS exists.";
    case ExposureClass::HIDDEN:
        return "The key is still hash-hidden; migrate it after exposed and explicitly selected stake keys.";
    case ExposureClass::PQ:
        break;
    }
    return "Classical migration group.";
}

const char* PqMigrationStakeChoice()
{
    return "Keep staking and stay exposed, or migrate and stop staking until PQ-PoS exists.";
}

CTxDestination PqMigrationDummyDestination(bool pq_program)
{
    if (!pq_program) return WitnessV0ScriptHash(uint256());
    WitnessUnknown destination;
    destination.version = 1;
    destination.length = 32;
    std::memset(destination.program, 0, destination.length);
    return destination;
}

const char* const PQ_MIGRATION_TOO_HEAVY_ERROR = "Migration transaction exceeds maximum signed standard weight";

void ApplyPqMigrationSharedOutputRule(std::vector<PqMigrationSharedOutput>& shared, const std::set<CKeyID>& viable)
{
    for (PqMigrationSharedOutput& item : shared) {
        item.migratable = std::all_of(item.keys.begin(), item.keys.end(), [&](const CKeyID& key) {
            return viable.count(key) > 0;
        });
        item.reason = item.migratable
            ? "Shared by several selected key groups; spent once, by the first of them."
            : "Shared with a key group that is not selected or not currently migratable; deferred in every participant group.";
    }
}

bool BuildPqMigrationTransaction(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                                 const std::vector<ExposureOutput>& outputs,
                                 const CTxDestination& destination, CCoinControl coin_control,
                                 bool sign, PqMigrationTransaction& built, std::string& error,
                                 int max_weight)
{
    AssertLockHeld(wallet.cs_wallet);
    error.clear();
    if (outputs.empty()) {
        error = "A migration transaction requires at least one input";
        return false;
    }

    coin_control.UnSelectAll();
    coin_control.destChange = destination;
    coin_control.fAllowOtherInputs = false;
    coin_control.m_avoid_address_reuse = false;
    coin_control.m_avoid_partial_spends = false;
    coin_control.m_pq_inputs = PqInputSelection::ALLOW;
    coin_control.m_pq_spend = false; // Classical inputs put migration in the classical mempool lane.

    built.input_amount = 0;
    std::set<COutPoint> expected;
    for (const ExposureOutput& output : outputs) {
        if (output.classes.count(ExposureClass::PQ)) {
            error = "Confirmed PQ outputs are never migrated back to classical";
            return false;
        }
        built.input_amount += output.txout.nValue;
        expected.insert(output.outpoint);
        coin_control.Select(output.outpoint);
    }

    const CScript destination_script = GetScriptForDestination(destination);
    const std::vector<CRecipient> recipients{{destination_script, built.input_amount, true}};
    CTransactionRef tx;
    CAmount fee = 0;
    int change_position = -1;
    if (!wallet.CreateTransaction(locked_chain, recipients, tx, fee, change_position, error,
                                  coin_control, sign)) {
        return false;
    }

    std::set<COutPoint> actual;
    for (const CTxIn& input : tx->vin) actual.insert(input.prevout);
    if (actual != expected) {
        error = "Migration transaction did not include every selected UTXO exactly once";
        return false;
    }
    if (tx->vout.size() != 1 || change_position != -1 ||
        tx->vout[0].scriptPubKey != destination_script ||
        tx->vout[0].nValue + fee != built.input_amount) {
        error = "Migration must have exactly one PQ destination and no classical change";
        return false;
    }

    const int64_t estimated_vsize = CalculateMaximumSignedTxSize(*tx, &wallet);
    if (estimated_vsize <= 0 || estimated_vsize > max_weight / WITNESS_SCALE_FACTOR) {
        error = PQ_MIGRATION_TOO_HEAVY_ERROR;
        return false;
    }
    built.tx = tx;
    built.fee = fee;
    built.estimated_vsize = static_cast<int>(estimated_vsize);
    built.estimated_weight = built.estimated_vsize * 4;
    return true;
}

bool SplitPqMigrationBatches(const std::vector<ExposureOutput>& outputs, const PqMigrationBatchBuilder& build,
                             std::vector<PqMigrationBatch>& batches, std::string& error)
{
    batches.clear();
    error.clear();
    std::function<bool(const std::vector<ExposureOutput>&)> append = [&](const std::vector<ExposureOutput>& part) {
        PqMigrationBatch batch;
        std::string build_error;
        if (build(part, batch, build_error)) {
            batch.outputs = part;
            batches.push_back(std::move(batch));
            return true;
        }
        // Only weight is solved by splitting; every other failure (dust, fee,
        // signing) is reported for the whole key so no subset is migrated.
        const bool too_heavy = build_error == PQ_MIGRATION_TOO_HEAVY_ERROR ||
                               build_error == _("Transaction too large").translated;
        if (part.size() == 1 || !too_heavy) {
            error = build_error;
            return false;
        }
        const size_t midpoint = part.size() / 2;
        const std::vector<ExposureOutput> first(part.begin(), part.begin() + midpoint);
        const std::vector<ExposureOutput> second(part.begin() + midpoint, part.end());
        return append(first) && append(second);
    };
    if (!append(outputs)) {
        batches.clear();
        if (error.empty()) error = "Could not build a standard-weight key-complete migration";
        return false;
    }
    return true;
}

bool BuildPqMigrationBatches(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                             const std::vector<ExposureOutput>& outputs,
                             const CTxDestination& destination, CCoinControl coin_control,
                             std::vector<PqMigrationBatch>& batches, std::string& error,
                             int max_weight)
{
    return SplitPqMigrationBatches(outputs, [&](const std::vector<ExposureOutput>& part, PqMigrationBatch& batch, std::string& build_error) {
        PqMigrationTransaction built;
        if (!BuildPqMigrationTransaction(wallet, locked_chain, part, destination,
                                         coin_control, false, built, build_error, max_weight)) {
            return false;
        }
        batch.input_amount = built.input_amount;
        batch.fee = built.fee;
        batch.estimated_weight = built.estimated_weight;
        batch.estimated_vsize = built.estimated_vsize;
        return true;
    }, batches, error);
}

size_t CommitPqMigrationTransactions(const std::vector<CTransactionRef>& txs,
                                     const std::function<bool(const CTransactionRef&, std::string&)>& commit,
                                     std::string& error)
{
    error.clear();
    size_t committed = 0;
    for (const CTransactionRef& tx : txs) {
        std::string commit_error;
        if (!commit(tx, commit_error)) {
            error = commit_error.empty() ? "Migration transaction could not be committed" : commit_error;
            break;
        }
        ++committed;
    }
    return committed;
}

PqMigrationPlan BuildPqMigrationPlan(CWallet& wallet, interfaces::Chain::Lock& locked_chain,
                                     const CCoinControl& coin_control, int min_conf, bool include_stake,
                                     const std::set<CKeyID>* requested_keys)
{
    AssertLockHeld(wallet.cs_wallet);
    PqMigrationPlan plan;
    plan.pq_active = IsPqPolicyAllowed();
    plan.include_stake = include_stake;

    std::map<CKeyID, PqMigrationGroup> keyed;
    std::map<COutPoint, PqMigrationSharedOutput> shared_by_outpoint;
    for (const ExposureOutput& output : ListWalletExposure(wallet, 0)) {
        if (output.classes.count(ExposureClass::PQ)) {
            PqMigrationSkipped skipped;
            skipped.classes = output.classes;
            skipped.outputs.push_back(output);
            skipped.value = output.txout.nValue;
            skipped.reason = "Already a PQ output; migration never moves confirmed PQ funds back to classical.";
            plan.skipped.push_back(std::move(skipped));
            continue;
        }
        const std::set<CKeyID> keys = WalletOutputKeys(wallet, output.txout.scriptPubKey);
        if (keys.empty()) {
            PqMigrationSkipped skipped;
            skipped.classes = output.classes;
            skipped.outputs.push_back(output);
            skipped.value = output.txout.nValue;
            skipped.reason = "No classical wallet key can be associated with this output.";
            plan.skipped.push_back(std::move(skipped));
            continue;
        }
        if (keys.size() > 1) {
            PqMigrationSharedOutput& shared = shared_by_outpoint[output.outpoint];
            shared.output = output;
            shared.keys = keys;
        }
        for (const CKeyID& key : keys) {
            auto inserted = keyed.emplace(key, PqMigrationGroup{});
            PqMigrationGroup& group = inserted.first->second;
            group.key = key;
            group.outputs.push_back(output);
            group.classes.insert(output.classes.begin(), output.classes.end());
            if (keys.size() > 1) group.shared.insert(output.outpoint);
        }
    }

    // Availability and selection come first: a shared output may only move
    // when every participant group can and will be migrated.
    std::vector<PqMigrationGroup> candidates;
    for (auto& item : keyed) {
        PqMigrationGroup group = std::move(item.second);
        group.primary_class = PqMigrationPrimaryClass(group.classes);
        group.reason = PqMigrationReason(group.primary_class);
        AccumulateEstimate(group);

        std::string unavailable;
        for (const ExposureOutput& output : group.outputs) {
            unavailable = UnavailableReason(output, min_conf);
            if (!unavailable.empty()) break;
        }
        if (!unavailable.empty()) {
            PqMigrationSkipped skipped;
            skipped.has_key = true;
            skipped.key = group.key;
            skipped.classes = group.classes;
            skipped.outputs = group.outputs;
            skipped.value = group.value;
            skipped.reason = "The complete key group is not currently spendable; no subset is migrated. " + unavailable;
            plan.skipped.push_back(std::move(skipped));
            continue;
        }

        std::vector<ExposureOutput>& outputs = group.outputs;
        std::sort(outputs.begin(), outputs.end(), [&](const ExposureOutput& a, const ExposureOutput& b) {
            const bool a_historical = IsHistoricalPriorityOutput(wallet, a);
            const bool b_historical = IsHistoricalPriorityOutput(wallet, b);
            if (a_historical != b_historical) return a_historical > b_historical;
            if (a.confirmations != b.confirmations) return a.confirmations > b.confirmations;
            return a.outpoint < b.outpoint;
        });
        group.historical_priority = std::any_of(outputs.begin(), outputs.end(), [&](const ExposureOutput& output) {
            return IsHistoricalPriorityOutput(wallet, output);
        });
        group.selected = (group.primary_class != ExposureClass::STAKE_KEY || include_stake) &&
                         (!requested_keys || requested_keys->count(group.key));
        candidates.push_back(std::move(group));
    }

    std::vector<PqMigrationSharedOutput> shared;
    for (auto& item : shared_by_outpoint) shared.push_back(std::move(item.second));
    std::set<CKeyID> blocked;
    std::vector<PqMigrationGroup> built_groups;
    // A group that cannot be built blocks its shared outputs in the other
    // groups, which can change their batches; repeat until nothing changes.
    for (size_t round = 0; round <= candidates.size(); ++round) {
        std::set<CKeyID> viable;
        for (const PqMigrationGroup& group : candidates) {
            if (group.selected && !blocked.count(group.key)) viable.insert(group.key);
        }
        ApplyPqMigrationSharedOutputRule(shared, viable);
        std::set<COutPoint> deferred_outpoints;
        for (const PqMigrationSharedOutput& item : shared) {
            if (!item.migratable) deferred_outpoints.insert(item.output.outpoint);
        }

        built_groups.clear();
        bool newly_blocked = false;
        for (const PqMigrationGroup& candidate : candidates) {
            if (blocked.count(candidate.key)) continue;
            PqMigrationGroup group = candidate;
            group.outputs.clear();
            for (const ExposureOutput& output : candidate.outputs) {
                if (deferred_outpoints.count(output.outpoint)) {
                    group.deferred.push_back(output);
                } else {
                    group.outputs.push_back(output);
                }
            }
            std::string error;
            if (group.outputs.empty()) {
                error = "Every output of this key is shared with a key group that is not selected or not currently migratable.";
            } else if (!BuildPqMigrationBatches(wallet, locked_chain, group.outputs, PqMigrationDummyDestination(false),
                                                coin_control, group.batches, error)) {
                error = "Key-complete migration is below dust after fee or cannot be built; no subset is migrated. " + error;
            }
            if (!error.empty()) {
                blocked.insert(group.key);
                newly_blocked = true;
                PqMigrationSkipped skipped;
                skipped.has_key = true;
                skipped.key = group.key;
                skipped.classes = group.classes;
                skipped.outputs = candidate.outputs;
                for (const ExposureOutput& output : candidate.outputs) skipped.value += output.txout.nValue;
                skipped.reason = error;
                // Only record the final reason; earlier rounds are recomputed.
                plan.skipped.erase(std::remove_if(plan.skipped.begin(), plan.skipped.end(), [&](const PqMigrationSkipped& item) {
                    return item.has_key && item.key == group.key;
                }), plan.skipped.end());
                plan.skipped.push_back(std::move(skipped));
                continue;
            }
            AccumulateEstimate(group);
            built_groups.push_back(std::move(group));
        }
        if (!newly_blocked) break;
    }
    plan.groups = std::move(built_groups);
    plan.shared = std::move(shared);

    std::sort(plan.groups.begin(), plan.groups.end(), [](const PqMigrationGroup& a, const PqMigrationGroup& b) {
        const int a_priority = PqMigrationPriority(a.classes);
        const int b_priority = PqMigrationPriority(b.classes);
        if (a_priority != b_priority) return a_priority < b_priority;
        if (a_priority == 1 && a.historical_priority != b.historical_priority) {
            return a.historical_priority > b.historical_priority;
        }
        if (a_priority == 2 && a.primary_class != b.primary_class) {
            return a.primary_class == ExposureClass::REVEALED_KEY;
        }
        if (a.oldest_confirmations != b.oldest_confirmations) return a.oldest_confirmations > b.oldest_confirmations;
        return a.key < b.key;
    });
    return plan;
}
