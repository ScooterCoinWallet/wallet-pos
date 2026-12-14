// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_EXPOSURE_H
#define BITCOIN_WALLET_EXPOSURE_H

#include <amount.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/standard.h>
#include <uint256.h>
#include <validation.h>

#include <map>
#include <set>
#include <string>
#include <vector>

class CWallet;
class CWalletTx;

/** Classes are deliberately centralized so a future local-only class needs one new enumerator. */
enum class ExposureClass {
    P2PK,
    BARE_MULTISIG,
    REVEALED_KEY,
    MESSAGE_SIGNED,
    STAKE_KEY,
    HIDDEN,
    PQ,
};

const char* ExposureClassName(ExposureClass exposure_class);
const std::vector<ExposureClass>& AllExposureClasses();
const char* ExposureWarningMessage();

/** Wallet-local reveal history, updated incrementally as wallet transactions arrive. */
class ExposureHistory
{
public:
    explicit ExposureHistory(const CWallet& wallet);
    void AddTransaction(const CWallet& wallet, const CWalletTx& wtx);

private:
    void ProcessTransactions(const CWallet& wallet, const std::vector<uint256>& seeds);
    void AddTransactionStep(const CWallet& wallet, const CWalletTx& wtx);

    std::set<uint256> processed_transactions;
    std::map<CScript, uint256> revealed_scripts;
    std::map<CKeyID, uint256> revealed_keys;
    std::set<CKeyID> message_signed_keys;
    std::map<CKeyID, uint256> stake_keys;

    friend std::set<ExposureClass> ClassifyOutputExposure(const CWallet&, const ExposureHistory&, const CScript&, uint256*);
};

struct ExposureOutput
{
    COutPoint outpoint;
    CTxOut txout;
    CTxDestination address{CNoDestination()};
    bool has_address{false};
    int confirmations{0};
    bool spendable{false};
    bool solvable{false};
    bool immature{false};
    bool stake_locked{false};
    bool locked{false};
    std::set<ExposureClass> classes;
    uint256 revealed_by;
};

/** Return every classical key the wallet can associate with an output script. */
std::set<CKeyID> WalletOutputKeys(const CWallet& wallet, const CScript& script);
/** Bare multisig is outside stock IsMine; migration may explicitly select it when every key is ours. */
bool IsWhollyOwnedBareMultisig(const CWallet& wallet, const CScript& script);

/** The single classification routine shared by inventory, sweep and receive warnings. */
std::set<ExposureClass> ClassifyOutputExposure(const CWallet& wallet, const ExposureHistory& history,
                                               const CScript& script, uint256* revealed_by = nullptr);

/** List only this wallet's unspent outputs. No chain or other-wallet scan is performed. */
std::vector<ExposureOutput> ListWalletExposure(const CWallet& wallet, int min_conf);

/** True for P2PK, P2PKH, P2WPKH and known P2SH-P2WPKH, but not multisig or PQ. */
bool IsClassicalSingleKeyScript(const CWallet& wallet, const CScript& script);

bool HasExposureWarning(const CWallet& wallet, const ExposureHistory& history, const CScript& script);
std::vector<unsigned int> GetExposureWarningOutputs(const CWallet& wallet, const CWalletTx& wtx);

/** True for a native PQ program or a P2SH output whose redeemscript this wallet knows to be one. */
bool IsWalletPqOutput(const CWallet& wallet, const CScript& script);

/**
 * The "pq_protection" value shown on PQ outputs: the shared policy predicate
 * GetPqProtection() at the active tip. Takes cs_main, so call it with cs_main
 * already held or before taking cs_wallet.
 */
PqProtection GetWalletPqProtection();

struct PqProtectionSummary
{
    PqProtection protection{PqProtection::UNPROTECTED};
    int unprotected_outputs{0};
    CAmount unprotected_amount{0};
};
/** Count this wallet's unspent PQ outputs (confirmed or in the mempool) that are not protected. */
PqProtectionSummary SummarizePqProtection(const CWallet& wallet, PqProtection protection);
/**
 * BIP9 state name of the PQ deployment at the active tip ("defined", "started",
 * "locked_in", "active", "failed"), or "not defined on this chain". Takes cs_main.
 */
std::string PqDeploymentStateName();
/** The planning study's explicit consensus warning before ACTIVE, for RPC help texts. */
const char* PqConsensusWarning();
/** getwalletinfo "warnings" text for unprotected PQ outputs, or "" when there are none. */
std::string PqUnprotectedWarning(const PqProtectionSummary& summary);

#endif // BITCOIN_WALLET_EXPOSURE_H
