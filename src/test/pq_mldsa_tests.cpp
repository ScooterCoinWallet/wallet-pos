// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <chainparams.h>
#include <chainparamsbase.h>
#include <init.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <util/system.h>
#include <validation.h>

extern "C" {
#include <oqs/sig.h>
}

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr CAmount TEST_AMOUNT = 1000;
constexpr unsigned int PQ_RULE_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_PQ_MLDSA;
constexpr unsigned int OLD_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
constexpr unsigned int ALL_PROFILES_FLAGS = PQ_RULE_FLAGS | SCRIPT_VERIFY_PQ_PROFILE_MASK;

/** PQ rule with exactly one profile enabled. */
unsigned int OnlyProfileFlags(const PqProfile& profile)
{
    return PQ_RULE_FLAGS | profile.script_flag;
}

const PqProfile& Profile(unsigned char id)
{
    const PqProfile* profile = GetPqProfile(id);
    BOOST_REQUIRE(profile != nullptr);
    return *profile;
}

const PqProfile& OtherProfile(const PqProfile& profile)
{
    return Profile(profile.id == PQ_PROFILE_ID_MLDSA44 ? PQ_PROFILE_ID_MLDSA65 : PQ_PROFILE_ID_MLDSA44);
}

struct OqsSigDeleter {
    void operator()(OQS_SIG* sig) const { OQS_SIG_free(sig); }
};

std::unique_ptr<OQS_SIG, OqsSigDeleter> NewOqsSig(const PqProfile& profile)
{
    std::unique_ptr<OQS_SIG, OqsSigDeleter> sig(OQS_SIG_new(profile.algorithm));
    BOOST_REQUIRE(sig != nullptr);
    BOOST_REQUIRE_EQUAL(sig->length_public_key, profile.pubkey_size);
    BOOST_REQUIRE_EQUAL(sig->length_signature, profile.signature_size);
    return sig;
}

struct TestPqKey {
    const PqProfile* profile;
    valtype pubkey;
    valtype secret;
};

TestPqKey MakeTestKey(const PqProfile& profile)
{
    // liboqs 0.14 exposes fresh keypair generation, not a seeded ML-DSA API.
    // Every key is generated locally for this test process and never persisted.
    auto sig = NewOqsSig(profile);
    TestPqKey key{&profile, valtype(sig->length_public_key), valtype(sig->length_secret_key)};
    BOOST_REQUIRE_EQUAL(OQS_SIG_keypair(sig.get(), key.pubkey.data(), key.secret.data()), OQS_SUCCESS);
    return key;
}

/** Sign the PQ message for spentScript, binding hashProfile (normally the key's own profile byte). */
valtype SignPq(const CMutableTransaction& tx, const CScript& spentScript, const TestPqKey& key, unsigned char hashProfile)
{
    const auto bip143 = SignatureHash(spentScript, tx, 0, SIGHASH_ALL, TEST_AMOUNT, SigVersion::WITNESS_V0);
    const auto sighash = PqSignatureHash(hashProfile, bip143);
    auto sig = NewOqsSig(*key.profile);
    valtype signature(sig->length_signature);
    size_t signatureSize = 0;
    BOOST_REQUIRE_EQUAL(OQS_SIG_sign(sig.get(), signature.data(), &signatureSize, sighash.begin(), sighash.size(), key.secret.data()), OQS_SUCCESS);
    BOOST_REQUIRE_EQUAL(signatureSize, signature.size());
    return signature;
}

valtype SignPq(const CMutableTransaction& tx, const CScript& spentScript, const TestPqKey& key)
{
    return SignPq(tx, spentScript, key, key.profile->id);
}

CScript PqScript(unsigned char profileByte, const valtype& pubkey)
{
    return CScript() << OP_1 << PqProgram(profileByte, pubkey);
}

valtype ProfileItem(unsigned char profileByte)
{
    return valtype{profileByte};
}

CScriptWitness Witness(std::vector<valtype> stack)
{
    CScriptWitness witness;
    witness.stack = std::move(stack);
    return witness;
}

void CheckSpend(const std::string& label, const CScript& prevoutScript, const CScript& scriptSig,
                const CScriptWitness& witness, unsigned int flags, ScriptError expected)
{
    const CMutableTransaction credit = BuildCreditingTransaction(prevoutScript, TEST_AMOUNT);
    CMutableTransaction tx = BuildSpendingTransaction(scriptSig, witness, CTransaction(credit));
    ScriptError error = SCRIPT_ERR_UNKNOWN_ERROR;
    const MutableTransactionSignatureChecker checker(&tx, 0, TEST_AMOUNT);
    const bool valid = VerifyScript(scriptSig, prevoutScript, &witness, flags, checker, &error);
    BOOST_CHECK_MESSAGE(valid == (expected == SCRIPT_ERR_OK), label);
    BOOST_CHECK_MESSAGE(error == expected, label << ": error " << ScriptErrorString(error)
                                                 << ", expected " << ScriptErrorString(expected));
}

CMutableTransaction UnsignedSpend(const CScript& prevoutScript, const CScript& scriptSig)
{
    const CMutableTransaction credit = BuildCreditingTransaction(prevoutScript, TEST_AMOUNT);
    return BuildSpendingTransaction(scriptSig, CScriptWitness(), CTransaction(credit));
}

CScript WrappedScript(const CScript& redeemScript)
{
    return CScript() << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
}

CScript WrappedScriptSig(const CScript& redeemScript)
{
    return CScript() << valtype(redeemScript.begin(), redeemScript.end());
}

/** A native or P2SH-wrapped spend of an effective OP_1 <32> program. */
struct SpendForm {
    std::string name;
    CScript prevout;
    CScript scriptSig;
};

std::vector<SpendForm> Forms(const CScript& effective)
{
    return {
        {"native", effective, CScript()},
        {"wrapped", WrappedScript(effective), WrappedScriptSig(effective)},
    };
}

using Case = std::pair<std::string, std::pair<CScriptWitness, ScriptError>>;

/** Each invalid case must fail with its error under flags and pass under OLD_FLAGS. */
void CheckInvalidCases(const SpendForm& form, const std::vector<Case>& cases, unsigned int flags)
{
    for (const auto& test : cases) {
        const std::string label = form.name + " " + test.first;
        CheckSpend(label, form.prevout, form.scriptSig, test.second.first, flags, test.second.second);
        // Old nodes see unknown witness versions as anyone-can-spend. Removing
        // only the PQ rule must restore that behavior for every invalid form.
        CheckSpend(label + " without PQ flag", form.prevout, form.scriptSig, test.second.first, OLD_FLAGS, SCRIPT_ERR_OK);
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(profile_table)
{
    BOOST_REQUIRE_EQUAL(PqProfiles().size(), 2U);
    const PqProfile& mldsa44 = Profile(0x01);
    const PqProfile& mldsa65 = Profile(0x02);
    BOOST_CHECK_EQUAL(std::string(mldsa44.name), "mldsa44");
    BOOST_CHECK_EQUAL(std::string(mldsa44.algorithm), "ML-DSA-44");
    BOOST_CHECK_EQUAL(mldsa44.pubkey_size, 1312U);
    BOOST_CHECK_EQUAL(mldsa44.signature_size, 2420U);
    BOOST_CHECK_EQUAL(mldsa44.script_flag, (unsigned int)SCRIPT_VERIFY_PQ_PROFILE_MLDSA44);
    BOOST_CHECK_EQUAL(std::string(mldsa65.name), "mldsa65");
    BOOST_CHECK_EQUAL(std::string(mldsa65.algorithm), "ML-DSA-65");
    BOOST_CHECK_EQUAL(mldsa65.pubkey_size, 1952U);
    BOOST_CHECK_EQUAL(mldsa65.signature_size, 3309U);
    BOOST_CHECK_EQUAL(mldsa65.script_flag, (unsigned int)SCRIPT_VERIFY_PQ_PROFILE_MLDSA65);

    for (const unsigned char unknown : {0x00, 0x03, 0x80, 0xff}) {
        BOOST_CHECK(GetPqProfile(unknown) == nullptr);
    }
    BOOST_CHECK(GetPqProfileByName("mldsa44") == &mldsa44);
    BOOST_CHECK(GetPqProfileByName("mldsa65") == &mldsa65);
    BOOST_CHECK(GetPqProfileByName("bogus") == nullptr);
    BOOST_CHECK(GetPqProfileByName("MLDSA65") == nullptr);
    BOOST_CHECK(GetPqProfileByName("ML-DSA-65") == nullptr);

    // Consensus mask bit n enables profile byte n; unknown bits enable nothing.
    BOOST_CHECK_EQUAL(PqProfileScriptFlags(0), 0U);
    BOOST_CHECK_EQUAL(PqProfileScriptFlags(PqProfileMaskBit(0x01)), (unsigned int)SCRIPT_VERIFY_PQ_PROFILE_MLDSA44);
    BOOST_CHECK_EQUAL(PqProfileScriptFlags(PqProfileMaskBit(0x02)), (unsigned int)SCRIPT_VERIFY_PQ_PROFILE_MLDSA65);
    BOOST_CHECK_EQUAL(PqProfileScriptFlags(PqProfileMaskBit(0x01) | PqProfileMaskBit(0x02)), SCRIPT_VERIFY_PQ_PROFILE_MASK);
    BOOST_CHECK_EQUAL(PqProfileScriptFlags(PqProfileMaskBit(0x00) | PqProfileMaskBit(0x03) | PqProfileMaskBit(0x1f)), 0U);
    BOOST_CHECK_EQUAL(PqProfileMaskBit(0xff), 0U);

    // The profile byte is committed by the program and by the signature message.
    const valtype pubkey(mldsa65.pubkey_size, 0x5a);
    BOOST_CHECK(PqProgram(0x01, pubkey) != PqProgram(0x02, pubkey));
    BOOST_CHECK(PqSignatureHash(0x01, UINT256_ONE()) != PqSignatureHash(0x02, UINT256_ONE()));
    // ML-DSA-44 shorthands used by the prototype wallet are exactly profile 0x01.
    BOOST_CHECK(PqMldsa44Program(pubkey) == PqProgram(0x01, pubkey));
    BOOST_CHECK(PqMldsa44SignatureHash(UINT256_ONE()) == PqSignatureHash(0x01, UINT256_ONE()));

    for (const ScriptError error : {SCRIPT_ERR_PQ_WITNESS_STACK_SIZE, SCRIPT_ERR_PQ_PROFILE_SIZE, SCRIPT_ERR_PQ_PROFILE_UNKNOWN,
                                    SCRIPT_ERR_PQ_PROFILE_DISABLED, SCRIPT_ERR_PQ_ELEMENT_SIZE, SCRIPT_ERR_PQ_PUBKEY_COMMITMENT,
                                    SCRIPT_ERR_PQ_SIGNATURE}) {
        BOOST_CHECK(IsPqScriptError(error));
    }
    BOOST_CHECK(!IsPqScriptError(SCRIPT_ERR_OK));
    BOOST_CHECK(!IsPqScriptError(SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH));
}

BOOST_AUTO_TEST_CASE(per_profile_signature_verification)
{
    for (const auto& profile : PqProfiles()) {
        BOOST_TEST_MESSAGE("profile " << profile.name);
        const TestPqKey key = MakeTestKey(profile);
        const TestPqKey wrongKey = MakeTestKey(profile);
        const CScript effective = PqScript(profile.id, key.pubkey);
        const valtype profileItem = ProfileItem(profile.id);
        const unsigned int flags = OnlyProfileFlags(profile);

        for (const auto& form : Forms(effective)) {
            const std::string prefix = std::string(profile.name) + " " + form.name;
            const CMutableTransaction tx = UnsignedSpend(form.prevout, form.scriptSig);
            const valtype signature = SignPq(tx, effective, key);

            CheckSpend(prefix + " valid", form.prevout, form.scriptSig, Witness({profileItem, key.pubkey, signature}), flags, SCRIPT_ERR_OK);
            CheckSpend(prefix + " valid with all profiles enabled", form.prevout, form.scriptSig, Witness({profileItem, key.pubkey, signature}), ALL_PROFILES_FLAGS, SCRIPT_ERR_OK);
            // The profile set is part of the flags: no profile flag means no profile.
            CheckSpend(prefix + " valid but no profile enabled", form.prevout, form.scriptSig, Witness({profileItem, key.pubkey, signature}), PQ_RULE_FLAGS, SCRIPT_ERR_PQ_PROFILE_DISABLED);
            CheckSpend(prefix + " valid but only the other profile enabled", form.prevout, form.scriptSig, Witness({profileItem, key.pubkey, signature}), OnlyProfileFlags(OtherProfile(profile)), SCRIPT_ERR_PQ_PROFILE_DISABLED);

            valtype wrongSignature = signature;
            wrongSignature[0] ^= 1;
            valtype shortSignature = signature;
            shortSignature.pop_back();
            valtype longSignature = signature;
            longSignature.push_back(0);
            valtype shortPubkey = key.pubkey;
            shortPubkey.pop_back();
            valtype longPubkey = key.pubkey;
            longPubkey.push_back(0);
            const valtype wrongKeySignature = SignPq(tx, effective, wrongKey);

            std::vector<Case> invalid = {
                {"missing signature", {Witness({profileItem, key.pubkey}), SCRIPT_ERR_PQ_WITNESS_STACK_SIZE}},
                {"empty witness", {Witness({}), SCRIPT_ERR_PQ_WITNESS_STACK_SIZE}},
                {"wrong signature", {Witness({profileItem, key.pubkey, wrongSignature}), SCRIPT_ERR_PQ_SIGNATURE}},
                {"empty signature", {Witness({profileItem, key.pubkey, valtype{}}), SCRIPT_ERR_PQ_ELEMENT_SIZE}},
                {"wrong key", {Witness({profileItem, wrongKey.pubkey, wrongKeySignature}), SCRIPT_ERR_PQ_PUBKEY_COMMITMENT}},
                {"short pubkey", {Witness({profileItem, shortPubkey, signature}), SCRIPT_ERR_PQ_ELEMENT_SIZE}},
                {"long pubkey", {Witness({profileItem, longPubkey, signature}), SCRIPT_ERR_PQ_ELEMENT_SIZE}},
                {"short signature", {Witness({profileItem, key.pubkey, shortSignature}), SCRIPT_ERR_PQ_ELEMENT_SIZE}},
                {"long signature", {Witness({profileItem, key.pubkey, longSignature}), SCRIPT_ERR_PQ_ELEMENT_SIZE}},
                {"extra item", {Witness({profileItem, key.pubkey, signature, valtype{}}), SCRIPT_ERR_PQ_WITNESS_STACK_SIZE}},
                {"two-item witness", {Witness({key.pubkey, signature}), SCRIPT_ERR_PQ_WITNESS_STACK_SIZE}},
                {"items swapped", {Witness({profileItem, signature, key.pubkey}), SCRIPT_ERR_PQ_ELEMENT_SIZE}},
                {"profile last", {Witness({key.pubkey, signature, profileItem}), SCRIPT_ERR_PQ_PROFILE_SIZE}},
                {"empty profile", {Witness({valtype{}, key.pubkey, signature}), SCRIPT_ERR_PQ_PROFILE_SIZE}},
                {"two-byte profile", {Witness({valtype{profile.id, 0x00}, key.pubkey, signature}), SCRIPT_ERR_PQ_PROFILE_SIZE}},
                {"two-byte profile prefix", {Witness({valtype{0x00, profile.id}, key.pubkey, signature}), SCRIPT_ERR_PQ_PROFILE_SIZE}},
                {"other profile byte", {Witness({ProfileItem(OtherProfile(profile).id), key.pubkey, signature}), SCRIPT_ERR_PQ_PROFILE_DISABLED}},
            };
            if (form.name == "wrapped") {
                const valtype outerSignature = SignPq(tx, form.prevout, key);
                invalid.push_back({"signature over outer P2SH script", {Witness({profileItem, key.pubkey, outerSignature}), SCRIPT_ERR_PQ_SIGNATURE}});
            }
            CheckInvalidCases({prefix, form.prevout, form.scriptSig}, invalid, flags);
        }
    }
}

BOOST_AUTO_TEST_CASE(unknown_profile_rejected)
{
    for (const auto& profile : PqProfiles()) {
        const TestPqKey key = MakeTestKey(profile);
        for (const unsigned char unknown : {0x00, 0x03, 0xff}) {
            // The program and signature message both commit to the unknown byte,
            // so the reject can only come from the profile rule.
            const CScript effective = PqScript(unknown, key.pubkey);
            for (const auto& form : Forms(effective)) {
                const CMutableTransaction tx = UnsignedSpend(form.prevout, form.scriptSig);
                const valtype signature = SignPq(tx, effective, key, unknown);
                const std::string label = std::string(profile.name) + " key with unknown profile " + std::to_string(unknown);
                const std::vector<Case> invalid = {
                    {label, {Witness({ProfileItem(unknown), key.pubkey, signature}), SCRIPT_ERR_PQ_PROFILE_UNKNOWN}},
                };
                CheckInvalidCases(form, invalid, ALL_PROFILES_FLAGS);
                CheckSpend(form.name + " " + label + " single profile", form.prevout, form.scriptSig,
                           Witness({ProfileItem(unknown), key.pubkey, signature}), OnlyProfileFlags(profile), SCRIPT_ERR_PQ_PROFILE_UNKNOWN);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(cross_profile_rejected)
{
    const PqProfile& mldsa44 = Profile(PQ_PROFILE_ID_MLDSA44);
    const PqProfile& mldsa65 = Profile(PQ_PROFILE_ID_MLDSA65);
    const TestPqKey key44 = MakeTestKey(mldsa44);
    const TestPqKey key65 = MakeTestKey(mldsa65);

    // A fully valid spend of one profile is refused while only the other is enabled.
    for (const auto* key : {&key44, &key65}) {
        const PqProfile& profile = *key->profile;
        const CScript effective = PqScript(profile.id, key->pubkey);
        for (const auto& form : Forms(effective)) {
            const CMutableTransaction tx = UnsignedSpend(form.prevout, form.scriptSig);
            const valtype signature = SignPq(tx, effective, *key);
            const CScriptWitness witness = Witness({ProfileItem(profile.id), key->pubkey, signature});
            CheckSpend(form.name + " " + profile.name + " enabled", form.prevout, form.scriptSig, witness, OnlyProfileFlags(profile), SCRIPT_ERR_OK);
            CheckInvalidCases(form, {{std::string(profile.name) + " while only " + OtherProfile(profile).name + " is enabled", {witness, SCRIPT_ERR_PQ_PROFILE_DISABLED}}},
                              OnlyProfileFlags(OtherProfile(profile)));
        }
    }

    // A key/signature of one profile labelled with the other profile byte fails
    // on the labelled profile's exact lengths, even when the program and the
    // signature message commit to that label and both profiles are enabled.
    for (const auto* key : {&key44, &key65}) {
        const PqProfile& label = OtherProfile(*key->profile);
        const CScript effective = PqScript(label.id, key->pubkey);
        for (const auto& form : Forms(effective)) {
            const CMutableTransaction tx = UnsignedSpend(form.prevout, form.scriptSig);
            const valtype signature = SignPq(tx, effective, *key, label.id);
            const CScriptWitness witness = Witness({ProfileItem(label.id), key->pubkey, signature});
            const std::string name = std::string(key->profile->name) + " lengths labelled " + label.name;
            CheckInvalidCases(form, {{name, {witness, SCRIPT_ERR_PQ_ELEMENT_SIZE}}}, ALL_PROFILES_FLAGS);
            CheckSpend(form.name + " " + name + " label enabled", form.prevout, form.scriptSig, witness, OnlyProfileFlags(label), SCRIPT_ERR_PQ_ELEMENT_SIZE);
        }
    }
}

BOOST_AUTO_TEST_CASE(profile_byte_is_committed)
{
    // Swapping the profile byte between the program commitment, the witness and
    // the signature message must fail. Use the valid ML-DSA-65 key with a
    // program or signature made under profile byte 0x01.
    const PqProfile& mldsa65 = Profile(PQ_PROFILE_ID_MLDSA65);
    const TestPqKey key = MakeTestKey(mldsa65);
    const CScript effective = PqScript(mldsa65.id, key.pubkey);
    const CScript swappedProgram = PqScript(PQ_PROFILE_ID_MLDSA44, key.pubkey);

    for (const auto& form : Forms(effective)) {
        const CMutableTransaction tx = UnsignedSpend(form.prevout, form.scriptSig);
        const valtype swappedSignature = SignPq(tx, effective, key, PQ_PROFILE_ID_MLDSA44);
        CheckInvalidCases(form, {{"signature message under another profile byte", {Witness({ProfileItem(mldsa65.id), key.pubkey, swappedSignature}), SCRIPT_ERR_PQ_SIGNATURE}}},
                          ALL_PROFILES_FLAGS);
    }
    for (const auto& form : Forms(swappedProgram)) {
        const CMutableTransaction tx = UnsignedSpend(form.prevout, form.scriptSig);
        const valtype signature = SignPq(tx, swappedProgram, key);
        CheckInvalidCases(form, {{"program committed under another profile byte", {Witness({ProfileItem(mldsa65.id), key.pubkey, signature}), SCRIPT_ERR_PQ_PUBKEY_COMMITMENT}}},
                          ALL_PROFILES_FLAGS);
    }
}

BOOST_AUTO_TEST_CASE(wrapped_scriptsig_rules)
{
    for (const auto& profile : PqProfiles()) {
        const TestPqKey key = MakeTestKey(profile);
        const CScript effective = PqScript(profile.id, key.pubkey);
        const CScript wrapped = WrappedScript(effective);
        const CMutableTransaction tx = UnsignedSpend(wrapped, WrappedScriptSig(effective));
        const CScriptWitness witness = Witness({ProfileItem(profile.id), key.pubkey, SignPq(tx, effective, key)});

        const CScript extraPushScriptSig = CScript() << OP_0 << valtype(effective.begin(), effective.end());
        const CScript nonPushScriptSig = CScript() << OP_NOP << valtype(effective.begin(), effective.end());
        const std::vector<std::pair<std::string, std::pair<CScript, ScriptError>>> invalidScriptSig = {
            {"wrapped extra scriptSig push", {extraPushScriptSig, SCRIPT_ERR_WITNESS_MALLEATED_P2SH}},
            {"wrapped non-push scriptSig", {nonPushScriptSig, SCRIPT_ERR_SIG_PUSHONLY}},
        };
        for (const auto& test : invalidScriptSig) {
            CheckSpend(test.first, wrapped, test.second.first, witness, OnlyProfileFlags(profile), test.second.second);
            // These are pre-existing P2SH/witness rules, not PQ-gated tightening.
            CheckSpend(test.first + " without PQ flag", wrapped, test.second.first, witness, OLD_FLAGS, test.second.second);
        }
    }
}

BOOST_AUTO_TEST_CASE(cross_form_signature_replay)
{
    for (const auto& profile : PqProfiles()) {
        const TestPqKey key = MakeTestKey(profile);
        const CScript effective = PqScript(profile.id, key.pubkey);
        const CScript wrapped = WrappedScript(effective);
        const CScript scriptSig = WrappedScriptSig(effective);
        const CMutableTransaction nativeTx = UnsignedSpend(effective, CScript());
        const CMutableTransaction wrappedTx = UnsignedSpend(wrapped, scriptSig);
        const valtype item = ProfileItem(profile.id);
        const valtype nativeSignature = SignPq(nativeTx, effective, key);
        const valtype wrappedSignature = SignPq(wrappedTx, effective, key);
        const unsigned int flags = OnlyProfileFlags(profile);

        CheckSpend("native form with its own signature", effective, CScript(), Witness({item, key.pubkey, nativeSignature}), flags, SCRIPT_ERR_OK);
        CheckSpend("wrapped form with its own signature", wrapped, scriptSig, Witness({item, key.pubkey, wrappedSignature}), flags, SCRIPT_ERR_OK);
        // Both forms sign the same effective script, but their credit transactions
        // have different txids and therefore different BIP143 outpoint commitments.
        CheckSpend("native signature on wrapped spend", wrapped, scriptSig, Witness({item, key.pubkey, nativeSignature}), flags, SCRIPT_ERR_PQ_SIGNATURE);
        CheckSpend("wrapped signature on native spend", effective, CScript(), Witness({item, key.pubkey, wrappedSignature}), flags, SCRIPT_ERR_PQ_SIGNATURE);
        CheckSpend("native signature on wrapped spend without PQ flag", wrapped, scriptSig, Witness({item, key.pubkey, nativeSignature}), OLD_FLAGS, SCRIPT_ERR_OK);
        CheckSpend("wrapped signature on native spend without PQ flag", effective, CScript(), Witness({item, key.pubkey, wrappedSignature}), OLD_FLAGS, SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(nonconsensus_profile_verification)
{
    // BasicTestingSetup selects main, whose enabled set is {ML-DSA-65}. The
    // generic completeness and signrawtransaction paths must recognize a fully
    // signed spend of that profile and still reject the disabled profile.
    for (const auto& profile : PqProfiles()) {
        const bool enabled = profile.id == PQ_PROFILE_ID_MLDSA65;
        const TestPqKey key = MakeTestKey(profile);
        const CScript effective = PqScript(profile.id, key.pubkey);
        for (const auto& form : Forms(effective)) {
            const CMutableTransaction credit = BuildCreditingTransaction(form.prevout, TEST_AMOUNT);
            CMutableTransaction tx = BuildSpendingTransaction(form.scriptSig, CScriptWitness(), CTransaction(credit));
            const valtype signature = SignPq(tx, effective, key);
            tx.vin[0].scriptWitness = Witness({ProfileItem(profile.id), key.pubkey, signature});

            const SignatureData extracted = DataFromTransaction(tx, 0, credit.vout[0]);
            BOOST_CHECK_MESSAGE(extracted.complete == enabled,
                                form.name << " " << profile.name << " generic completeness");

            std::map<COutPoint, Coin> coins;
            coins[tx.vin[0].prevout] = Coin(credit.vout[0], 1, false, false);
            FillableSigningProvider provider;
            std::map<int, std::string> input_errors;
            BOOST_CHECK_MESSAGE(SignTransaction(tx, &provider, coins, SIGHASH_ALL, input_errors) == enabled,
                                form.name << " " << profile.name << " generic signing");
            BOOST_CHECK_EQUAL(input_errors.empty(), enabled);
        }
    }
}

BOOST_AUTO_TEST_CASE(coinstake_classification)
{
    // Classification is by the effective v1/32 program, so the stake ban, the
    // pre-ACTIVE guard and the reorg cleanup cover every profile byte alike.
    for (const unsigned char profileByte : {PQ_PROFILE_ID_MLDSA44, PQ_PROFILE_ID_MLDSA65, (unsigned char)0x00, (unsigned char)0xff}) {
        const valtype pubkey(profileByte == PQ_PROFILE_ID_MLDSA44 ? Profile(PQ_PROFILE_ID_MLDSA44).pubkey_size : Profile(PQ_PROFILE_ID_MLDSA65).pubkey_size, 0x42);
        const CScript effective = PqScript(profileByte, pubkey);
        const CScript wrapped = WrappedScript(effective);
        CTxIn input;
        input.scriptSig = WrappedScriptSig(effective);

        BOOST_CHECK(IsPqWitnessScript(effective));
        CScript classified;
        BOOST_REQUIRE(GetEffectiveWitnessProgram(wrapped, input.scriptSig, classified));
        BOOST_CHECK(classified == effective);
        BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, wrapped), input));
        BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, effective), CTxIn()));

        // The stake ban uses the final push even when a later consensus check would
        // reject a malleated wrapped witness scriptSig.
        input.scriptSig = CScript() << OP_0 << valtype(effective.begin(), effective.end());
        BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, wrapped), input));
    }

    CTxIn input;
    const CScript v0 = CScript() << OP_0 << valtype(32, 1);
    input.scriptSig = WrappedScriptSig(v0);
    BOOST_CHECK(!IsPqMldsaSpend(CTxOut(TEST_AMOUNT, WrappedScript(v0)), input));
    BOOST_CHECK(!IsPqMldsaSpend(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), CTxIn()));
    BOOST_CHECK(!IsPqWitnessScript(CScript() << OP_1 << valtype(20, 1)));
    BOOST_CHECK(!IsPqWitnessScript(CScript() << OP_2 << valtype(32, 1)));
}

BOOST_AUTO_TEST_CASE(pqprofile_option)
{
    const uint32_t bit44 = PqProfileMaskBit(PQ_PROFILE_ID_MLDSA44);
    const uint32_t bit65 = PqProfileMaskBit(PQ_PROFILE_ID_MLDSA65);

    {
        ArgsManager args;
        BOOST_CHECK_EQUAL(ParsePqProfileArgs(args, CBaseChainParams::REGTEST), bit65);
        BOOST_CHECK_EQUAL(ParsePqProfileArgs(args, CBaseChainParams::MAIN), bit65);
        BOOST_CHECK_EQUAL(ParsePqProfileArgs(args, CBaseChainParams::TESTNET), bit65);
    }
    {
        ArgsManager args;
        args.ForceSetArg("-pqprofile", "mldsa44");
        BOOST_CHECK_EQUAL(ParsePqProfileArgs(args, CBaseChainParams::REGTEST), bit44);
        args.ForceSetArg("-pqprofile", "mldsa65");
        BOOST_CHECK_EQUAL(ParsePqProfileArgs(args, CBaseChainParams::REGTEST), bit65);
        // Any use outside regtest is a startup error, even with a valid value.
        BOOST_CHECK_THROW(ParsePqProfileArgs(args, CBaseChainParams::MAIN), std::runtime_error);
        BOOST_CHECK_THROW(ParsePqProfileArgs(args, CBaseChainParams::TESTNET), std::runtime_error);
    }
    for (const std::string bad : {"bogus", "", "0", "1", "MLDSA65", "ML-DSA-65", "mldsa87", "mldsa44,mldsa65"}) {
        ArgsManager args;
        args.ForceSetArg("-pqprofile", bad);
        BOOST_CHECK_THROW(ParsePqProfileArgs(args, CBaseChainParams::REGTEST), std::runtime_error);
    }

    // Chain parameters built without the option carry exactly {ML-DSA-65}, and
    // the script flags derived from them enable only that profile.
    for (const std::string& chain : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::REGTEST}) {
        const auto params = CreateChainParams(chain);
        BOOST_CHECK_EQUAL(params->GetConsensus().pqEnabledProfiles, bit65);
        BOOST_CHECK_EQUAL(PqProfileScriptFlags(params->GetConsensus().pqEnabledProfiles), (unsigned int)SCRIPT_VERIFY_PQ_PROFILE_MLDSA65);
    }
    // Mainnet and testnet schedules depend on their mutually exclusive build options.
#ifdef ENABLE_PQ_MAINPARAMS_SCHEDULE
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].bit, 3);
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime, 1477265354);
    BOOST_CHECK(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout == Consensus::BIP9Deployment::NO_TIMEOUT);
#else
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout, 0);
#endif
#ifdef ENABLE_PQ_TESTNET_SCHEDULE
    BOOST_CHECK(CreateChainParams(CBaseChainParams::TESTNET)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout == Consensus::BIP9Deployment::NO_TIMEOUT);
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::TESTNET)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nStartTime, 1596107187);
#else
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::TESTNET)->GetConsensus().vDeployments[Consensus::DEPLOYMENT_PQ_MLDSA].nTimeout, 0);
#endif
}

BOOST_AUTO_TEST_CASE(pqprofile_datadir_guard)
{
    const fs::path datadir = GetDataDir() / "pqprofile-guard";
    BOOST_REQUIRE(fs::create_directories(datadir));
    const uint32_t bit44 = PqProfileMaskBit(PQ_PROFILE_ID_MLDSA44);
    const uint32_t bit65 = PqProfileMaskBit(PQ_PROFILE_ID_MLDSA65);
    std::string error;

    // First start stores the selected set, and the same selection can restart.
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, false, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(fs::exists(datadir / PQ_PROFILE_DATADIR_FILENAME));
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, false, error));

    // A different profile cannot reinterpret already connected blocks, and a
    // failed comparison leaves the original marker untouched.
    BOOST_CHECK(!CheckPqProfileDatadir(datadir, bit44, false, error));
    BOOST_CHECK(error.find("mldsa65") != std::string::npos);
    BOOST_CHECK(error.find("mldsa44") != std::string::npos);
    BOOST_CHECK(error.find("-reindex") != std::string::npos);
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, false, error));

    // Once reindexing has started, the requested set replaces the marker and
    // becomes the only accepted selection on subsequent ordinary starts.
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit44, true, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit44, false, error));
    BOOST_CHECK(!CheckPqProfileDatadir(datadir, bit65, false, error));

    // Corruption also fails closed, with reindex as the explicit recovery path.
    {
        fsbridge::ofstream marker(datadir / PQ_PROFILE_DATADIR_FILENAME, std::ios::out | std::ios::trunc);
        marker << "not-a-profile-marker\n";
    }
    BOOST_CHECK(!CheckPqProfileDatadir(datadir, bit44, false, error));
    BOOST_CHECK(error.find("-reindex") != std::string::npos);
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, true, error));
    BOOST_CHECK(CheckPqProfileDatadir(datadir, bit65, false, error));
}

BOOST_AUTO_TEST_SUITE_END()
