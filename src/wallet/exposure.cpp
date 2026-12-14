// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/exposure.h>

#include <chainparams.h>
#include <validation.h>
#include <versionbits.h>

#include <script/sign.h>
#include <tinyformat.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/wallet.h>

#include <algorithm>

namespace {

template <typename T>
void RememberReveal(std::map<T, uint256>& reveals, const T& value, const uint256& txid)
{
    auto it = reveals.find(value);
    if (it == reveals.end()) {
        reveals.emplace(value, txid);
    } else if (it->second.IsNull() && !txid.IsNull()) {
        it->second = txid;
    }
}

template <typename T>
bool FindReveal(const std::map<T, uint256>& reveals, const T& value, uint256& txid)
{
    const auto it = reveals.find(value);
    if (it == reveals.end()) return false;
    txid = it->second;
    return true;
}

bool IsPqOutput(const CWallet& wallet, const CScript& script)
{
    if (IsPqWitnessScript(script)) return true;
    std::vector<std::vector<unsigned char>> solutions;
    if (Solver(script, solutions) != TX_SCRIPTHASH || solutions.size() != 1) return false;
    const auto provider = wallet.GetSolvingProvider(script);
    CScript redeem_script;
    return provider && provider->GetCScript(CScriptID(uint160(solutions[0])), redeem_script) && IsPqWitnessScript(redeem_script);
}

} // namespace

bool IsWhollyOwnedBareMultisig(const CWallet& wallet, const CScript& script)
{
    std::vector<std::vector<unsigned char>> solutions;
    if (Solver(script, solutions) != TX_MULTISIG) return false;
    const LegacyScriptPubKeyMan* spk_man = wallet.GetLegacyScriptPubKeyMan();
    if (!spk_man) return false;
    const auto keys = WalletOutputKeys(wallet, script);
    return !keys.empty() && std::all_of(keys.begin(), keys.end(), [&](const CKeyID& key) { return spk_man->HaveKey(key); });
}

const char* ExposureClassName(ExposureClass exposure_class)
{
    switch (exposure_class) {
    case ExposureClass::P2PK: return "p2pk";
    case ExposureClass::BARE_MULTISIG: return "bare_multisig";
    case ExposureClass::REVEALED_KEY: return "revealed_key";
    case ExposureClass::MESSAGE_SIGNED: return "message_signed";
    case ExposureClass::STAKE_KEY: return "stake_key";
    case ExposureClass::HIDDEN: return "hidden";
    case ExposureClass::PQ: return "pq";
    }
    return "unknown";
}

const std::vector<ExposureClass>& AllExposureClasses()
{
    static const std::vector<ExposureClass> classes{
        ExposureClass::P2PK,
        ExposureClass::BARE_MULTISIG,
        ExposureClass::REVEALED_KEY,
        ExposureClass::MESSAGE_SIGNED,
        ExposureClass::STAKE_KEY,
        ExposureClass::HIDDEN,
        ExposureClass::PQ,
    };
    return classes;
}

const char* ExposureWarningMessage()
{
    return "received to an address whose public key is already revealed";
}

bool IsWalletPqOutput(const CWallet& wallet, const CScript& script)
{
    return IsPqOutput(wallet, script);
}

PqProtection GetWalletPqProtection()
{
    return GetPqProtection();
}

std::string PqDeploymentStateName()
{
    const Consensus::Params& params = Params().GetConsensus();
    if (params.vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout == 0) return "not defined on this chain";
    switch (VersionBitsTipState(params, Consensus::DEPLOYMENT_PQ_MLDSA)) {
    case ThresholdState::DEFINED: return "defined";
    case ThresholdState::STARTED: return "started";
    case ThresholdState::LOCKED_IN: return "locked_in";
    case ThresholdState::ACTIVE: return "active";
    case ThresholdState::FAILED: return "failed";
    } // no default case, so the compiler can warn about missing cases
    return "unknown";
}

PqProtectionSummary SummarizePqProtection(const CWallet& wallet, PqProtection protection)
{
    AssertLockHeld(wallet.cs_wallet);
    PqProtectionSummary summary;
    summary.protection = protection;
    if (protection == PqProtection::ACTIVE) return summary;
    for (const ExposureOutput& output : ListWalletExposure(wallet, 0)) {
        if (!output.classes.count(ExposureClass::PQ)) continue;
        ++summary.unprotected_outputs;
        summary.unprotected_amount += output.txout.nValue;
    }
    return summary;
}

const char* PqConsensusWarning()
{
    return "Explicit consensus warning before ACTIVE: a PQ output created before the PQ deployment is ACTIVE is "
           "anyone-can-spend at consensus level, even on a patched node, because the PQ rule is not yet active. "
           "Unpatched nodes relay the creation of such outputs, so the wallet and mempool refusals are not a "
           "network-wide protection. If someone creates the output anyway, anyone can spend it without an ML-DSA "
           "signature for as long as the rule is not active; the wallet marks the output as unprotected and the "
           "owner must assume the funds may be lost. If the deployment fails or times out without reaching ACTIVE, "
           "such outputs remain permanently without PQ protection. A rollback or a failed activation does not make "
           "an already created output safe.";
}

std::string PqUnprotectedWarning(const PqProtectionSummary& summary)
{
    if (summary.unprotected_outputs <= 0) return "";
    std::string warning = strprintf("This wallet holds %d unprotected PQ output(s): a PQ output is anyone-can-spend at "
                                    "consensus level until the PQ deployment is ACTIVE, and permanently if the "
                                    "deployment fails or times out.", summary.unprotected_outputs);
    if (summary.protection == PqProtection::UNPROTECTED_PERMANENT) {
        warning += " The PQ deployment has failed or is not defined on this chain, so these outputs are permanently unprotected.";
    }
    return warning;
}

std::set<CKeyID> WalletOutputKeys(const CWallet& wallet, const CScript& script)
{
    AssertLockHeld(wallet.cs_wallet);
    std::set<CKeyID> keys;
    const auto provider = wallet.GetSolvingProvider(script);
    if (provider) {
        const auto affected = GetAffectedKeys(script, *provider);
        keys.insert(affected.begin(), affected.end());
    }

    // Keep direct forms classifiable even for a watch-only or incomplete provider.
    std::vector<std::vector<unsigned char>> solutions;
    const txnouttype type = Solver(script, solutions);
    if (type == TX_PUBKEY && solutions.size() == 1) {
        keys.insert(CPubKey(solutions[0]).GetID());
    } else if ((type == TX_PUBKEYHASH || type == TX_WITNESS_V0_KEYHASH) && solutions.size() == 1 && solutions[0].size() == 20) {
        keys.insert(CKeyID(uint160(solutions[0])));
    } else if (type == TX_MULTISIG) {
        for (size_t i = 1; i + 1 < solutions.size(); ++i) {
            keys.insert(CPubKey(solutions[i]).GetID());
        }
    }
    return keys;
}

ExposureHistory::ExposureHistory(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<uint256> transactions;
    transactions.reserve(wallet.mapWallet.size());
    for (const auto& item : wallet.mapWallet) transactions.push_back(item.first);
    ProcessTransactions(wallet, transactions);
}

void ExposureHistory::AddTransaction(const CWallet& wallet, const CWalletTx& wtx)
{
    AssertLockHeld(wallet.cs_wallet);
    if (processed_transactions.count(wtx.GetHash())) return;
    ProcessTransactions(wallet, {wtx.GetHash()});
}

void ExposureHistory::ProcessTransactions(const CWallet& wallet, const std::vector<uint256>& seeds)
{
    AssertLockHeld(wallet.cs_wallet);

    // Discover the affected descendant graph without recursion. A child that
    // spends several outputs of one parent is still a single graph edge.
    std::vector<uint256> worklist = seeds;
    std::set<uint256> visited;
    std::map<uint256, std::set<uint256>> children_by_parent;
    for (size_t next = 0; next < worklist.size(); ++next) {
        const uint256 txid = worklist[next];
        if (!visited.insert(txid).second) continue;
        const auto current = wallet.mapWallet.find(txid);
        if (current == wallet.mapWallet.end()) continue;

        std::set<uint256> children;
        for (unsigned int n = 0; n < current->second.tx->vout.size(); ++n) {
            const auto spends = wallet.mapTxSpends.equal_range(COutPoint(txid, n));
            for (auto it = spends.first; it != spends.second; ++it) {
                if (wallet.mapWallet.count(it->second)) children.insert(it->second);
            }
        }
        for (const uint256& child : children) worklist.push_back(child);
        children_by_parent.emplace(txid, std::move(children));
    }

    // Revisited transactions may have supplied a later reveal while a parent
    // was absent. Remove only this subgraph's contributions before replaying it
    // parent-first, so the remembered revealing txid matches a full rebuild.
    const bool reprocessing = std::any_of(visited.begin(), visited.end(), [&](const uint256& txid) {
        return processed_transactions.count(txid);
    });
    if (reprocessing) {
        for (auto it = revealed_scripts.begin(); it != revealed_scripts.end();) {
            if (visited.count(it->second)) it = revealed_scripts.erase(it); else ++it;
        }
        for (auto it = revealed_keys.begin(); it != revealed_keys.end();) {
            if (visited.count(it->second)) it = revealed_keys.erase(it); else ++it;
        }
        for (auto it = stake_keys.begin(); it != stake_keys.end();) {
            if (visited.count(it->second)) it = stake_keys.erase(it); else ++it;
        }
    }

    // Kahn's algorithm gives a deterministic topological order, including
    // diamonds and children with multiple distinct parents in the subgraph.
    std::map<uint256, size_t> parent_counts;
    for (const uint256& txid : visited) parent_counts.emplace(txid, 0);
    for (const auto& item : children_by_parent) {
        for (const uint256& child : item.second) ++parent_counts.at(child);
    }

    std::set<uint256> ready;
    for (const auto& item : parent_counts) {
        if (item.second == 0) ready.insert(item.first);
    }
    while (!ready.empty()) {
        const uint256 txid = *ready.begin();
        ready.erase(ready.begin());
        AddTransactionStep(wallet, wallet.mapWallet.at(txid));
        for (const uint256& child : children_by_parent[txid]) {
            auto& count = parent_counts.at(child);
            if (--count == 0) ready.insert(child);
        }
    }
}

void ExposureHistory::AddTransactionStep(const CWallet& wallet, const CWalletTx& wtx)
{
    AssertLockHeld(wallet.cs_wallet);
    const uint256& txid = wtx.GetHash();
    processed_transactions.insert(txid);

    if (!wtx.tx->IsCoinBase()) {
        for (const CTxIn& input : wtx.tx->vin) {
            const auto previous = wallet.mapWallet.find(input.prevout.hash);
            if (previous == wallet.mapWallet.end() || input.prevout.n >= previous->second.tx->vout.size()) continue;
            const CScript& spent_script = previous->second.tx->vout[input.prevout.n].scriptPubKey;
            if (wallet.IsMine(spent_script) == ISMINE_NO) continue;

            RememberReveal(revealed_scripts, spent_script, txid);
            for (const CKeyID& key : WalletOutputKeys(wallet, spent_script)) {
                RememberReveal(revealed_keys, key, txid);
                if (wtx.IsCoinStake()) RememberReveal(stake_keys, key, txid);
            }
        }
    }

    for (const CTxOut& output : wtx.tx->vout) {
        const CScript& script = output.scriptPubKey;
        std::vector<std::vector<unsigned char>> solutions;
        const txnouttype type = Solver(script, solutions);
        const bool owned_p2pk = type == TX_PUBKEY && wallet.IsMine(script) != ISMINE_NO;
        const auto keys = WalletOutputKeys(wallet, script);
        if (owned_p2pk || type == TX_MULTISIG) {
            // A published output reveals its keys even before it is spent. Bare
            // multisig publishes every participant key, including participants
            // for which this wallet has only watch-only or partial ownership.
            for (const CKeyID& key : keys) RememberReveal(revealed_keys, key, txid);
        }
        if (wallet.IsMine(script) == ISMINE_NO) continue;
        for (const CKeyID& key : keys) {
            if (wallet.HasSignedMessage(PKHash(key))) message_signed_keys.insert(key);
        }
    }
}

const ExposureHistory& CWallet::GetExposureHistory() const
{
    AssertLockHeld(cs_wallet);
    if (!m_exposure_history) {
        m_exposure_history.reset(new ExposureHistory(*this));
        WalletLogPrintf("Exposure history rebuilt with %u wallet transactions\n", mapWallet.size());
    }
    return *m_exposure_history;
}

void CWallet::NoteExposureTransaction(const CWalletTx& wtx)
{
    AssertLockHeld(cs_wallet);
    if (!m_exposure_history) {
        GetExposureHistory();
        return;
    }
    m_exposure_history->AddTransaction(*this, wtx);
}

std::set<ExposureClass> ClassifyOutputExposure(const CWallet& wallet, const ExposureHistory& history,
                                               const CScript& script, uint256* revealed_by)
{
    AssertLockHeld(wallet.cs_wallet);
    std::set<ExposureClass> classes;
    uint256 script_reveal;
    uint256 key_reveal;
    if (revealed_by) *revealed_by = uint256();

    if (IsPqOutput(wallet, script)) {
        classes.insert(ExposureClass::PQ);
        return classes;
    }

    std::vector<std::vector<unsigned char>> solutions;
    const txnouttype type = Solver(script, solutions);
    if (type == TX_PUBKEY) classes.insert(ExposureClass::P2PK);
    if (type == TX_MULTISIG) classes.insert(ExposureClass::BARE_MULTISIG);

    const bool hash_committed = type == TX_PUBKEYHASH || type == TX_WITNESS_V0_KEYHASH ||
                                type == TX_SCRIPTHASH || type == TX_WITNESS_V0_SCRIPTHASH;
    const bool script_revealed = FindReveal(history.revealed_scripts, script, script_reveal);
    bool key_revealed = false;
    bool message_signed = false;
    bool stake_key = false;
    for (const CKeyID& key : WalletOutputKeys(wallet, script)) {
        uint256 candidate;
        if (FindReveal(history.revealed_keys, key, candidate)) {
            key_revealed = true;
            if (!candidate.IsNull() || key_reveal.IsNull()) key_reveal = candidate;
        }
        if (history.message_signed_keys.count(key) || wallet.HasSignedMessage(PKHash(key))) {
            // The destination check must also cover an identity key that has
            // signed a message but has never had a wallet output.
            key_revealed = true;
            message_signed = true;
        }
        if (history.stake_keys.count(key)) stake_key = true;
    }

    if (script_revealed || key_revealed) classes.insert(ExposureClass::REVEALED_KEY);
    if (message_signed) classes.insert(ExposureClass::MESSAGE_SIGNED);
    if (stake_key) classes.insert(ExposureClass::STAKE_KEY);
    if (hash_committed && !script_revealed && !key_revealed) classes.insert(ExposureClass::HIDDEN);

    if (revealed_by) {
        if (script_revealed) {
            *revealed_by = script_reveal;
        } else if (key_revealed) {
            *revealed_by = key_reveal;
        }
    }
    return classes;
}

std::vector<ExposureOutput> ListWalletExposure(const CWallet& wallet, int min_conf)
{
    AssertLockHeld(wallet.cs_wallet);
    const ExposureHistory& history = wallet.GetExposureHistory();
    std::vector<ExposureOutput> outputs;
    for (const auto& item : wallet.mapWallet) {
        const CWalletTx& wtx = item.second;
        const int depth = wtx.GetDepthInMainChain();
        if (depth < min_conf || depth < 0) continue;
        if (depth == 0 && !wtx.InMempool()) continue;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& txout = wtx.tx->vout[i];
            if (wallet.IsSpent(item.first, i)) continue;
            isminetype mine = wallet.IsMine(txout);
            if (mine == ISMINE_NO && IsWhollyOwnedBareMultisig(wallet, txout.scriptPubKey)) {
                // The stock wallet deliberately excludes bare multisig from IsMine at TOP.
                // Inventory it only when every participant key is controlled by this wallet.
                mine = ISMINE_SPENDABLE;
            }
            if (mine == ISMINE_NO) continue;

            ExposureOutput output;
            output.outpoint = COutPoint(item.first, i);
            output.txout = txout;
            output.has_address = ExtractDestination(txout.scriptPubKey, output.address);
            output.confirmations = depth;
            output.spendable = (mine & ISMINE_SPENDABLE) != ISMINE_NO && !IsPqOutput(wallet, txout.scriptPubKey);
            const auto provider = wallet.GetSolvingProvider(txout.scriptPubKey);
            output.solvable = provider && IsSolvable(*provider, txout.scriptPubKey) && !IsPqOutput(wallet, txout.scriptPubKey);
            output.immature = wtx.IsImmature();
            output.stake_locked = wtx.IsImmatureCoinStake();
            output.locked = wallet.IsLockedCoin(item.first, i);
            output.classes = ClassifyOutputExposure(wallet, history, txout.scriptPubKey, &output.revealed_by);
            outputs.push_back(std::move(output));
        }
    }
    return outputs;
}

bool IsClassicalSingleKeyScript(const CWallet& wallet, const CScript& script)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<std::vector<unsigned char>> solutions;
    const txnouttype type = Solver(script, solutions);
    if (type == TX_PUBKEY || type == TX_PUBKEYHASH || type == TX_WITNESS_V0_KEYHASH) return true;
    if (type != TX_SCRIPTHASH) return false;
    const auto provider = wallet.GetSolvingProvider(script);
    CScript redeem_script;
    if (!provider || !provider->GetCScript(CScriptID(uint160(solutions[0])), redeem_script)) return false;
    std::vector<std::vector<unsigned char>> redeem_solutions;
    return Solver(redeem_script, redeem_solutions) == TX_WITNESS_V0_KEYHASH;
}

bool HasExposureWarning(const CWallet& wallet, const ExposureHistory& history, const CScript& script)
{
    const auto classes = ClassifyOutputExposure(wallet, history, script);
    return classes.count(ExposureClass::P2PK) || classes.count(ExposureClass::REVEALED_KEY);
}

std::vector<unsigned int> GetExposureWarningOutputs(const CWallet& wallet, const CWalletTx& wtx)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<unsigned int> outputs;
    bool has_owned_output = false;
    for (const CTxOut& output : wtx.tx->vout) {
        if (wallet.IsMine(output.scriptPubKey) != ISMINE_NO || IsWhollyOwnedBareMultisig(wallet, output.scriptPubKey)) {
            has_owned_output = true;
            break;
        }
    }
    if (!has_owned_output) return outputs;

    // Do not filter by script type: watch-only bare multisig and revealed
    // nonstandard scripts need the same receive warning as standard outputs.
    const ExposureHistory& history = wallet.GetExposureHistory();
    for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
        const CScript& script = wtx.tx->vout[i].scriptPubKey;
        if ((wallet.IsMine(script) != ISMINE_NO || IsWhollyOwnedBareMultisig(wallet, script)) &&
            HasExposureWarning(wallet, history, script)) {
            outputs.push_back(i);
        }
    }
    return outputs;
}
