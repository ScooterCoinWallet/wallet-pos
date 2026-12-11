// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include <script/script_error.h>
#include <primitives/transaction.h>

#include <string>
#include <vector>
#include <stdint.h>

class CPubKey;
class CScript;
class CTransaction;
class uint256;

typedef std::vector<unsigned char> valtype;

/** Signature hash types/flags */
enum
{
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,
};

/** Script verification flags.
 *
 *  All flags are intended to be soft forks: the set of acceptable scripts under
 *  flags (A | B) is a subset of the acceptable scripts under flag (A).
 */
enum
{
    SCRIPT_VERIFY_NONE      = 0,

    // Evaluate P2SH subscripts (BIP16).
    SCRIPT_VERIFY_P2SH      = (1U << 0),

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC = (1U << 1),

    // Passing a non-strict-DER signature to a checksig operation causes script failure (BIP62 rule 1)
    SCRIPT_VERIFY_DERSIG    = (1U << 2),

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S     = (1U << 3),

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY = (1U << 4),

    // Using a non-push operator in the scriptSig causes script failure (BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY = (1U << 5),

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    SCRIPT_VERIFY_MINIMALDATA = (1U << 6),

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    // NOPs that have associated forks to give them new meaning (CLTV, CSV)
    // are not subject to this rule.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS  = (1U << 7),

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH or WITNESS.
    SCRIPT_VERIFY_CLEANSTACK = (1U << 8),

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9),

    // support CHECKSEQUENCEVERIFY opcode
    //
    // See BIP112 for details
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10),

    // Support segregated witness
    //
    SCRIPT_VERIFY_WITNESS = (1U << 11),

    // Making v1-v16 witness program non-standard
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM = (1U << 12),

    // Segwit script only: Require the argument of OP_IF/NOTIF to be exactly 0x01 or empty vector
    //
    SCRIPT_VERIFY_MINIMALIF = (1U << 13),

    // Signature(s) must be empty vector if a CHECK(MULTI)SIG operation failed
    //
    SCRIPT_VERIFY_NULLFAIL = (1U << 14),

    // Public keys in segregated witness scripts must be compressed
    //
    SCRIPT_VERIFY_WITNESS_PUBKEYTYPE = (1U << 15),

    // Making OP_CODESEPARATOR and FindAndDelete fail any non-segwit scripts
    //
    SCRIPT_VERIFY_CONST_SCRIPTCODE = (1U << 16),

    // Enforce the PQ witness rule for native and P2SH-wrapped v1/32 witness programs.
    // Which profiles are accepted is selected by the SCRIPT_VERIFY_PQ_PROFILE_* flags.
    SCRIPT_VERIFY_PQ_MLDSA = (1U << 17),

    // Enabled PQ witness profiles. These flags only have an effect together with
    // SCRIPT_VERIFY_PQ_MLDSA. A PQ spend whose profile flag is absent fails with
    // SCRIPT_ERR_PQ_PROFILE_DISABLED, so an empty profile set fails closed.
    SCRIPT_VERIFY_PQ_PROFILE_MLDSA44 = (1U << 18),
    SCRIPT_VERIFY_PQ_PROFILE_MLDSA65 = (1U << 19),
};

/** All SCRIPT_VERIFY_PQ_PROFILE_* flags, for clearing them. Never used to enable profiles. */
static constexpr unsigned int SCRIPT_VERIFY_PQ_PROFILE_MASK = SCRIPT_VERIFY_PQ_PROFILE_MLDSA44 | SCRIPT_VERIFY_PQ_PROFILE_MLDSA65;

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, unsigned int flags, ScriptError* serror);

struct PrecomputedTransactionData
{
    uint256 hashPrevouts, hashSequence, hashOutputs;
    bool ready = false;

    template <class T>
    explicit PrecomputedTransactionData(const T& tx);
};

enum class SigVersion
{
    BASE = 0,
    WITNESS_V0 = 1,
};

/** Signature hash sizes */
static constexpr size_t WITNESS_V0_SCRIPTHASH_SIZE = 32;
static constexpr size_t WITNESS_V0_KEYHASH_SIZE = 20;

template <class T>
uint256 SignatureHash(const CScript& scriptCode, const T& txTo, unsigned int nIn, int nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = nullptr);

/**
 * Return the effective witness program for a native or P2SH-wrapped spend.
 * For P2SH, the final scriptSig push supplies the redeem script; the outer
 * scriptPubKey is never returned as the effective witness program.
 */
bool GetEffectiveWitnessProgram(const CScript& scriptPubKey, const CScript& scriptSig, CScript& effectiveScript);
bool IsPqWitnessScript(const CScript& script);

/**
 * Post-quantum witness profile. A v1/32 PQ spend carries exactly three witness
 * items [profile, pubkey, signature], where profile is a single byte naming an
 * entry of this table. The program commits to SHA256(profile || pubkey) and the
 * signature message commits to the same profile byte. This table is the only
 * place that defines profile ids, algorithms and exact element lengths.
 */
struct PqProfile {
    unsigned char id;            //!< Witness profile byte
    const char* name;            //!< -pqprofile and RPC token
    const char* algorithm;       //!< liboqs algorithm name
    size_t pubkey_size;          //!< Exact public key length
    size_t signature_size;       //!< Exact signature length
    unsigned int script_flag;    //!< SCRIPT_VERIFY_PQ_PROFILE_* flag that enables this profile
    bool (*verify)(const unsigned char* message, size_t message_len, const unsigned char* signature, size_t signature_len, const unsigned char* pubkey);
};

static constexpr unsigned char PQ_PROFILE_ID_MLDSA44 = 0x01;
static constexpr unsigned char PQ_PROFILE_ID_MLDSA65 = 0x02;

/** All known PQ witness profiles. */
const std::vector<PqProfile>& PqProfiles();
/** Return the profile with this witness byte, or nullptr if the byte is unknown. */
const PqProfile* GetPqProfile(unsigned char id);
/** Return the profile with this -pqprofile/RPC name, or nullptr if unknown. */
const PqProfile* GetPqProfileByName(const std::string& name);
/** Comma-separated list of known profile names, for help and error messages. */
std::string PqProfileNames();
/** Bit for a profile id in a consensus enabled-profile mask (bit n enables profile id n). */
constexpr uint32_t PqProfileMaskBit(unsigned char id) { return id < 32 ? (uint32_t{1} << id) : 0; }
/** Script flags enabling exactly the known profiles present in a consensus enabled-profile mask. */
unsigned int PqProfileScriptFlags(uint32_t enabled_profile_mask);

/** Witness program SHA256(profile || pubkey) for any profile byte, known or not. */
valtype PqProgram(unsigned char profile_id, const valtype& pubkey);
/** PQ signature message: SHA256d(domain || profile || BIP143 sighash). */
uint256 PqSignatureHash(unsigned char profile_id, const uint256& bip143);
/** Profile 0x01 (ML-DSA-44) shorthands kept for the prototype wallet. */
valtype PqMldsa44Program(const valtype& pubkey);
uint256 PqMldsa44SignatureHash(const uint256& bip143);

class BaseSignatureChecker
{
public:
    virtual bool CheckPqSignature(const PqProfile&, const valtype&, const valtype&, const CScript&) const
    {
        return false;
    }

    virtual bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
         return false;
    }

    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
         return false;
    }

    virtual ~BaseSignatureChecker() {}
};

template <class T>
class GenericTransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const T* txTo;
    unsigned int nIn;
    const CAmount amount;
    const PrecomputedTransactionData* txdata;

protected:
    virtual bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;

public:
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(nullptr) {}
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(&txdataIn) {}
    bool CheckPqSignature(const PqProfile& profile, const valtype& signature, const valtype& pubkey, const CScript& spentScript) const override;
    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CheckLockTime(const CScriptNum& nLockTime) const override;
    bool CheckSequence(const CScriptNum& nSequence) const override;
};

using TransactionSignatureChecker = GenericTransactionSignatureChecker<CTransaction>;
using MutableTransactionSignatureChecker = GenericTransactionSignatureChecker<CMutableTransaction>;

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = nullptr);
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* serror = nullptr);

/** Number of actual ML-DSA library verification calls; does not alter semantics. */
uint64_t GetPqMldsaVerificationCount();
void ResetPqMldsaVerificationCount();

size_t CountWitnessSigOps(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags);

int FindAndDelete(CScript& script, const CScript& b);

bool IsLowDERSignature(const valtype &vchSig, ScriptError* serror = NULL, bool haveHashType = true);
bool IsDERSignature(const valtype &vchSig, ScriptError* serror = NULL, bool haveHashType = true);
bool IsCompressedOrUncompressedPubKey(const valtype &vchPubKey);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
