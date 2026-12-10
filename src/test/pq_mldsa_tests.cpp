// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/interpreter.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <validation.h>

extern "C" {
#include <oqs/sig_ml_dsa.h>
}

#include <boost/test/unit_test.hpp>

#include <string>
#include <utility>
#include <vector>

namespace {

constexpr CAmount TEST_AMOUNT = 1000;
constexpr unsigned int PQ_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_PQ_MLDSA;
constexpr unsigned int OLD_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;

struct TestPqKey {
    valtype pubkey = valtype(OQS_SIG_ml_dsa_44_length_public_key);
    valtype secret = valtype(OQS_SIG_ml_dsa_44_length_secret_key);
};

TestPqKey MakeTestKey()
{
    // liboqs 0.14 exposes fresh keypair generation, not a seeded ML-DSA API.
    // Every key is generated locally for this test process and never persisted.
    TestPqKey key;
    BOOST_REQUIRE_EQUAL(OQS_SIG_ml_dsa_44_keypair(key.pubkey.data(), key.secret.data()), OQS_SUCCESS);
    return key;
}

valtype SignPq(const CMutableTransaction& tx, const CScript& spentScript, const TestPqKey& key)
{
    const auto bip143 = SignatureHash(spentScript, tx, 0, SIGHASH_ALL, TEST_AMOUNT, SigVersion::WITNESS_V0);
    const auto sighash = PqMldsa44SignatureHash(bip143);
    valtype signature(OQS_SIG_ml_dsa_44_length_signature);
    size_t signatureSize = 0;
    BOOST_REQUIRE_EQUAL(OQS_SIG_ml_dsa_44_sign(signature.data(), &signatureSize, sighash.begin(), sighash.size(), key.secret.data()), OQS_SUCCESS);
    BOOST_REQUIRE_EQUAL(signatureSize, signature.size());
    return signature;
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
    BOOST_CHECK_MESSAGE(error == expected, label << ": error " << ScriptErrorString(error));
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

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_mldsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(native_signature_verification)
{
    const TestPqKey key = MakeTestKey();
    const CScript effective = CScript() << OP_1 << PqMldsa44Program(key.pubkey);
    const CMutableTransaction tx = UnsignedSpend(effective, CScript());
    const valtype signature = SignPq(tx, effective, key);

    CheckSpend("native valid", effective, CScript(), Witness({key.pubkey, signature}), PQ_FLAGS, SCRIPT_ERR_OK);
    CheckSpend("native missing signature", effective, CScript(), Witness({key.pubkey}), PQ_FLAGS, SCRIPT_ERR_PQ_WITNESS_SHAPE);

    valtype wrongSignature = signature;
    wrongSignature[0] ^= 1;
    CheckSpend("native wrong signature", effective, CScript(), Witness({key.pubkey, wrongSignature}), PQ_FLAGS, SCRIPT_ERR_PQ_SIGNATURE);
}

BOOST_AUTO_TEST_CASE(wrapped_signature_verification)
{
    const TestPqKey key = MakeTestKey();
    const TestPqKey wrongKey = MakeTestKey();
    const CScript effective = CScript() << OP_1 << PqMldsa44Program(key.pubkey);
    const CScript wrapped = WrappedScript(effective);
    const CScript scriptSig = WrappedScriptSig(effective);
    const CMutableTransaction tx = UnsignedSpend(wrapped, scriptSig);
    const valtype signature = SignPq(tx, effective, key);

    CheckSpend("wrapped valid over effective script", wrapped, scriptSig,
               Witness({key.pubkey, signature}), PQ_FLAGS, SCRIPT_ERR_OK);

    valtype wrongSignature = signature;
    wrongSignature[0] ^= 1;
    valtype shortSignature = signature;
    shortSignature.pop_back();
    const valtype wrongKeySignature = SignPq(tx, effective, wrongKey);
    const valtype outerSignature = SignPq(tx, wrapped, key);

    const std::vector<std::pair<std::string, std::pair<CScriptWitness, ScriptError>>> invalid = {
        {"wrapped missing signature", {Witness({key.pubkey}), SCRIPT_ERR_PQ_WITNESS_SHAPE}},
        {"wrapped wrong signature", {Witness({key.pubkey, wrongSignature}), SCRIPT_ERR_PQ_SIGNATURE}},
        {"wrapped wrong key", {Witness({wrongKey.pubkey, wrongKeySignature}), SCRIPT_ERR_PQ_PUBKEY_COMMITMENT}},
        {"wrapped wrong length", {Witness({key.pubkey, shortSignature}), SCRIPT_ERR_PQ_WITNESS_SHAPE}},
        {"wrapped extra item", {Witness({key.pubkey, signature, valtype{}}), SCRIPT_ERR_PQ_WITNESS_SHAPE}},
        {"wrapped signature over outer script", {Witness({key.pubkey, outerSignature}), SCRIPT_ERR_PQ_SIGNATURE}},
    };

    for (const auto& test : invalid) {
        CheckSpend(test.first, wrapped, scriptSig, test.second.first, PQ_FLAGS, test.second.second);
        // Old nodes see unknown witness versions as anyone-can-spend. Removing
        // only the PQ flag must restore that behavior for every invalid form.
        CheckSpend(test.first + " without PQ flag", wrapped, scriptSig, test.second.first, OLD_FLAGS, SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(wrapped_coinstake_classification)
{
    const TestPqKey key = MakeTestKey();
    const CScript effective = CScript() << OP_1 << PqMldsa44Program(key.pubkey);
    const CScript wrapped = WrappedScript(effective);
    CTxIn input;
    input.scriptSig = WrappedScriptSig(effective);

    CScript classified;
    BOOST_REQUIRE(GetEffectiveWitnessProgram(wrapped, input.scriptSig, classified));
    BOOST_CHECK(classified == effective);
    BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, wrapped), input));
    BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, effective), CTxIn()));

    // The stake ban uses the final push even when a later consensus check would
    // reject a malleated wrapped witness scriptSig.
    input.scriptSig = CScript() << OP_0 << valtype(effective.begin(), effective.end());
    BOOST_CHECK(IsPqMldsaSpend(CTxOut(TEST_AMOUNT, wrapped), input));

    const CScript v0 = CScript() << OP_0 << valtype(32, 1);
    input.scriptSig = WrappedScriptSig(v0);
    BOOST_CHECK(!IsPqMldsaSpend(CTxOut(TEST_AMOUNT, WrappedScript(v0)), input));
    BOOST_CHECK(!IsPqMldsaSpend(CTxOut(TEST_AMOUNT, CScript() << OP_TRUE), CTxIn()));
}

BOOST_AUTO_TEST_SUITE_END()
