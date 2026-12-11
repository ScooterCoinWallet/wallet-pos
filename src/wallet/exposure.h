// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_EXPOSURE_H
#define BITCOIN_WALLET_EXPOSURE_H

#include <key.h>
#include <primitives/transaction.h>
#include <script/standard.h>
#include <uint256.h>

#include <map>
#include <set>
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

/** The single classification routine shared by inventory, sweep and receive warnings. */
std::set<ExposureClass> ClassifyOutputExposure(const CWallet& wallet, const ExposureHistory& history,
                                               const CScript& script, uint256* revealed_by = nullptr);

/** List only this wallet's unspent outputs. No chain or other-wallet scan is performed. */
std::vector<ExposureOutput> ListWalletExposure(const CWallet& wallet, int min_conf);

/** True for P2PK, P2PKH, P2WPKH and known P2SH-P2WPKH, but not multisig or PQ. */
bool IsClassicalSingleKeyScript(const CWallet& wallet, const CScript& script);

bool HasExposureWarning(const CWallet& wallet, const ExposureHistory& history, const CScript& script);
std::vector<unsigned int> GetExposureWarningOutputs(const CWallet& wallet, const CWalletTx& wtx);

#endif // BITCOIN_WALLET_EXPOSURE_H
