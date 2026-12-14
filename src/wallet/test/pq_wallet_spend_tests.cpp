// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <interfaces/chain.h>
#include <interfaces/wallet.h>
#include <node/context.h>
#include <key.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <psbt.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/system.h>
#include <validation.h>
#include <versionbits.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

extern "C" {
#include <oqs/sig.h>
}

namespace {

struct PqWalletSpendTestingSetup : TestingSetup {
    NodeContext m_node;
    std::unique_ptr<interfaces::Chain> m_chain = interfaces::MakeChain(m_node);
    std::unique_ptr<interfaces::ChainClient> m_chain_client = interfaces::MakeWalletClient(*m_chain, {});
    CWallet m_wallet;
    std::unique_ptr<interfaces::Handler> m_chain_notifications_handler;

    PqWalletSpendTestingSetup()
        : TestingSetup(CBaseChainParams::REGTEST),
          m_wallet(m_chain.get(), WalletLocation((GetDataDir() / "pq-spend-wallet").string()),
                   WalletDatabase::Create(GetDataDir() / "pq-spend-wallet"))
    {
        bool first_run{false};
        BOOST_REQUIRE_EQUAL(m_wallet.LoadWallet(first_run), DBErrors::LOAD_OK);
        // PQ is opt-in per wallet; these tests exercise an enabled wallet.
        std::string pq_error;
        BOOST_REQUIRE(m_wallet.EnablePq(pq_error));
        m_chain_notifications_handler = m_chain->handleNotifications({&m_wallet, [](CWallet*) {}});
        m_chain_client->registerRpcs();
    }
};

PqWalletKey MakePqKey(unsigned char profile_id)
{
    const PqProfile* profile = GetPqProfile(profile_id);
    BOOST_REQUIRE(profile != nullptr);
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> sig(OQS_SIG_new(profile->algorithm), &OQS_SIG_free);
    BOOST_REQUIRE(sig != nullptr);
    PqWalletKey key;
    key.profile = profile->id;
    key.pubkey.resize(profile->pubkey_size);
    key.secret.resize(sig->length_secret_key);
    BOOST_REQUIRE_EQUAL(OQS_SIG_keypair(sig.get(), key.pubkey.data(), key.secret.data()), OQS_SUCCESS);
    return key;
}

CScript AddPqKey(CWallet& wallet, unsigned char profile_id)
{
    PqWalletKey key = MakePqKey(profile_id);
    const CScript script = CScript() << OP_1 << PqProgram(profile_id, key.pubkey);
    LOCK(wallet.cs_wallet);
    BOOST_REQUIRE(wallet.AddPqKey(std::move(key)));
    return script;
}

/** Selects an always-active PQ deployment for one test and restores regtest afterwards. */
struct ActivePqDeployment {
    GlobalForcedArgsGuard args_guard;
    ActivePqDeployment()
    {
        gArgs.ForceSetArg("-vbparams", "pqmldsa:-1:-1");
        SelectParams(CBaseChainParams::REGTEST);
        versionbitscache.Clear();
    }
    ~ActivePqDeployment()
    {
        args_guard.Restore();
        SelectParams(CBaseChainParams::REGTEST);
        versionbitscache.Clear();
    }
};

uint256 AddConfirmedCoin(CWallet& wallet, const CScript& script, CAmount value)
{
    CMutableTransaction funding;
    funding.vout.emplace_back(value, script);
    CTransactionRef funding_ref = MakeTransactionRef(std::move(funding));
    CWalletTx wallet_tx(&wallet, funding_ref);
    wallet_tx.m_confirm.status = CWalletTx::CONFIRMED;
    wallet_tx.m_confirm.block_height = 0;
    wallet_tx.m_confirm.hashBlock = ::ChainActive().Tip()->GetBlockHash();
    LOCK(wallet.cs_wallet);
    wallet.mapWallet.emplace(funding_ref->GetHash(), std::move(wallet_tx));
    wallet.SetLastBlockProcessed(0, ::ChainActive().Tip()->GetBlockHash());
    return funding_ref->GetHash();
}

PartiallySignedTransaction MakePqPsbt(const COutPoint& outpoint)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(outpoint);
    tx.vout.emplace_back(COIN / 2, CScript() << OP_TRUE);
    return PartiallySignedTransaction(tx);
}

void CorruptProducedPqSignature(valtype& signature)
{
    signature.at(0) ^= 1;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_wallet_spend_tests, PqWalletSpendTestingSetup)

BOOST_AUTO_TEST_CASE(pq_dummy_witness_has_exact_profile_sizes)
{
    for (unsigned char profile_id : {PQ_PROFILE_ID_MLDSA44, PQ_PROFILE_ID_MLDSA65}) {
        const CScript script = AddPqKey(m_wallet, profile_id);
        const PqProfile* profile = GetPqProfile(profile_id);
        const CTxOut output(COIN, script);
        CTxIn input{COutPoint()};
        {
            LOCK(m_wallet.cs_wallet);
            BOOST_REQUIRE(m_wallet.DummySignInput(input, output));
        }
        BOOST_REQUIRE_EQUAL(input.scriptWitness.stack.size(), 3U);
        BOOST_CHECK_EQUAL(input.scriptWitness.stack[0].size(), 1U);
        BOOST_CHECK_EQUAL(input.scriptWitness.stack[0][0], profile_id);
        BOOST_CHECK_EQUAL(input.scriptWitness.stack[1].size(), profile->pubkey_size);
        BOOST_CHECK_EQUAL(input.scriptWitness.stack[2].size(), profile->signature_size);
        BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(output, &m_wallet), GetVirtualTransactionInputSize(input));
    }
}

BOOST_AUTO_TEST_CASE(pq_dummy_transaction_sizes_scale_for_multi_input)
{
    const CScript script44 = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA44);
    const CScript script65 = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA65);
    for (size_t count : {1U, 2U, 4U, 8U}) {
        CMutableTransaction tx;
        std::vector<CTxOut> outputs;
        for (size_t index = 0; index < count; ++index) {
            tx.vin.emplace_back(COutPoint(uint256S(strprintf("%064x", index + 1)), index));
            outputs.emplace_back(COIN, index % 2 ? script65 : script44);
        }
        tx.vout.emplace_back(COIN, CScript() << OP_RETURN << std::vector<unsigned char>{1});
        LOCK(m_wallet.cs_wallet);
        BOOST_REQUIRE(m_wallet.DummySignTx(tx, outputs));
        for (size_t index = 0; index < count; ++index) {
            const PqProfile* profile = GetPqProfile(index % 2 ? PQ_PROFILE_ID_MLDSA65 : PQ_PROFILE_ID_MLDSA44);
            BOOST_CHECK_EQUAL(tx.vin[index].scriptWitness.stack[1].size(), profile->pubkey_size);
            BOOST_CHECK_EQUAL(tx.vin[index].scriptWitness.stack[2].size(), profile->signature_size);
        }
        BOOST_CHECK(GetVirtualTransactionSize(CTransaction(tx)) > 0);
    }
}

BOOST_AUTO_TEST_CASE(pq_coin_is_not_spendable_before_active)
{
    BOOST_REQUIRE(!IsPqPolicyAllowed());
    const CScript script = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA44);
    CMutableTransaction funding;
    funding.vout.emplace_back(COIN, script);
    CTransactionRef funding_ref = MakeTransactionRef(std::move(funding));
    CWalletTx wallet_tx(&m_wallet, funding_ref);
    wallet_tx.m_confirm.status = CWalletTx::CONFIRMED;
    wallet_tx.m_confirm.block_height = 0;
    wallet_tx.m_confirm.hashBlock = ::ChainActive().Tip()->GetBlockHash();
    m_wallet.mapWallet.emplace(funding_ref->GetHash(), std::move(wallet_tx));

    CCoinControl control;
    control.m_pq_inputs = PqInputSelection::ALLOW;
    auto locked_chain = m_chain->lock();
    LOCK(m_wallet.cs_wallet);
    m_wallet.SetLastBlockProcessed(0, ::ChainActive().Tip()->GetBlockHash());
    std::vector<COutput> outputs;
    CCoinControl classical_control;
    m_wallet.AvailableCoins(*locked_chain, outputs, false, &classical_control);
    BOOST_CHECK(outputs.empty());
    m_wallet.AvailableCoins(*locked_chain, outputs, false, &control);
    BOOST_REQUIRE_EQUAL(outputs.size(), 1U);
    BOOST_CHECK(!outputs[0].fSpendable);
    BOOST_CHECK(!outputs[0].fSolvable);
    BOOST_CHECK_EQUAL(outputs[0].nInputBytes, -1);
    m_wallet.mapWallet.erase(funding_ref->GetHash());
}

BOOST_AUTO_TEST_CASE(pq_minimum_fee_holds_without_estimate_or_fallback)
{
    // Must run before any test that feeds the shared PQ lane estimator.
    m_wallet.m_fallback_fee = CFeeRate(0);
    m_wallet.m_allow_fallback_fee = false;
    CCoinControl control;
    FeeCalculation calc;

    // Classical behaviour is upstream behaviour: zero rate, fallback reason.
    const CFeeRate classical = GetMinimumFeeRate(m_wallet, control, &calc);
    BOOST_CHECK(classical == CFeeRate(0));
    BOOST_CHECK(calc.reason == FeeReason::FALLBACK);

    // The PQ lane never drops below its own and the required minimum; the
    // reason still reports the failed estimate so CreateTransaction refuses.
    control.m_pq_spend = true;
    calc = FeeCalculation();
    const CFeeRate pq = GetMinimumFeeRate(m_wallet, control, &calc);
    BOOST_CHECK(pq > CFeeRate(0));
    BOOST_CHECK(pq >= CFeeRate(PQ_MIN_RELAY_TX_FEE));
    BOOST_CHECK(pq >= GetRequiredFeeRate(m_wallet, true));
    BOOST_CHECK(pq >= m_wallet.chain().mempoolMinFee(true));
    BOOST_CHECK(calc.reason == FeeReason::FALLBACK);
    BOOST_CHECK(GetMinimumFee(m_wallet, 1000, control, nullptr) >= CFeeRate(PQ_MIN_RELAY_TX_FEE).GetFee(1000));
}

BOOST_AUTO_TEST_CASE(pq_fee_class_does_not_depend_on_new_change_key)
{
    ActivePqDeployment active;
    BOOST_REQUIRE(IsPqPolicyAllowed());
    const CScript source = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA65);
    const CScript existing_change = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA65);
    const uint256 funding = AddConfirmedCoin(m_wallet, source, COIN);
    CKey recipient_key;
    recipient_key.MakeNewKey(true);
    const CScript recipient = GetScriptForDestination(PKHash(recipient_key.GetPubKey()));

    CCoinControl control;
    control.m_pq_inputs = PqInputSelection::ONLY;
    control.m_feerate = CFeeRate(20000);
    control.fOverrideFeeRate = true;
    // Fee bumping keeps its existing PQ change key: no new key is created, yet
    // the transaction spends a PQ input and pays the PQ lane.
    control.m_reuse_pq_change = true;
    CTxDestination change_destination;
    BOOST_REQUIRE(ExtractDestination(existing_change, change_destination));
    control.destChange = change_destination;

    const size_t keys_before = WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetPqKeys().size());
    auto locked_chain = m_chain->lock();
    CTransactionRef tx;
    CAmount fee = 0;
    int change_position = -1;
    std::string error;
    bool pq_change_created = true;
    bool pq_spend = false;
    BOOST_REQUIRE_MESSAGE(m_wallet.CreateTransaction(*locked_chain, {{recipient, COIN, true}}, tx, fee, change_position,
                                                     error, control, false, nullptr, &pq_change_created, nullptr, &pq_spend),
                          error);
    BOOST_CHECK(pq_spend);
    BOOST_CHECK(!pq_change_created);
    BOOST_CHECK_EQUAL(change_position, -1);
    BOOST_CHECK_EQUAL(tx->vout.size(), 1U);
    BOOST_CHECK_EQUAL(WITH_LOCK(m_wallet.cs_wallet, return m_wallet.GetPqKeys().size()), keys_before);
    BOOST_CHECK(fee >= CFeeRate(PQ_MIN_RELAY_TX_FEE).GetFee(GetVirtualTransactionSize(*tx)));

    // A classical-only request reports a classical fee class.
    pq_spend = true;
    CCoinControl classical;
    classical.m_feerate = CFeeRate(20000);
    BOOST_CHECK(!m_wallet.CreateTransaction(*locked_chain, {{recipient, COIN / 2, false}}, tx, fee, change_position,
                                            error, classical, false, nullptr, nullptr, nullptr, &pq_spend));
    BOOST_CHECK(!pq_spend);
    WITH_LOCK(m_wallet.cs_wallet, m_wallet.mapWallet.erase(funding));
}

BOOST_AUTO_TEST_CASE(unknown_pq_key_cannot_be_estimated)
{
    const PqWalletKey key = MakePqKey(PQ_PROFILE_ID_MLDSA44);
    const CScript script = CScript() << OP_1 << PqProgram(key.profile, key.pubkey);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(CTxOut(COIN, script), &m_wallet), -1);
}

BOOST_AUTO_TEST_CASE(cost_of_change_uses_the_pq_discard_rate)
{
    // Feed only the PQ lane of the shared estimator, at heights well above any
    // test chain so its own block processing is not skipped.
    constexpr unsigned int BASE_HEIGHT = 100000;
    constexpr CAmount PQ_FEE = 6000;
    std::vector<const CTxMemPoolEntry*> no_entries;
    ::feeEstimator.processBlock(BASE_HEIGHT, no_entries);
    for (unsigned int height = BASE_HEIGHT; height < BASE_HEIGHT + 30; ++height) {
        std::vector<CTxMemPoolEntry> owned;
        owned.reserve(4);
        std::vector<const CTxMemPoolEntry*> entries;
        for (unsigned int i = 0; i < 4; ++i) {
            CMutableTransaction tx;
            tx.nVersion = 2;
            tx.vin.emplace_back(COutPoint(uint256S("02"), height * 10 + i));
            tx.vout.emplace_back(0, CScript() << OP_TRUE);
            owned.emplace_back(MakeTransactionRef(tx), PQ_FEE, height * 16, height, false, 4, LockPoints(), true);
            ::feeEstimator.processTransaction(owned.back(), true);
        }
        for (const CTxMemPoolEntry& entry : owned) entries.push_back(&entry);
        ::feeEstimator.processBlock(height + 1, entries);
    }

    m_wallet.m_discard_rate = CFeeRate(COIN);
    const CFeeRate classical_discard = GetDiscardRate(m_wallet, false);
    const CFeeRate pq_discard = GetDiscardRate(m_wallet, true);
    BOOST_TEST_MESSAGE("classical discard " << classical_discard.ToString() << ", PQ discard " << pq_discard.ToString());
    BOOST_REQUIRE(pq_discard < classical_discard);

    CoinSelectionParams params(true, 34, 2000, CFeeRate(5000), 10);
    params.m_pq_spend = false;
    const CAmount classical_cost = m_wallet.GetCostOfChange(params);
    params.m_pq_spend = true;
    const CAmount pq_cost = m_wallet.GetCostOfChange(params);
    BOOST_CHECK_EQUAL(classical_cost, classical_discard.GetFee(2000) + CFeeRate(5000).GetFee(34));
    BOOST_CHECK_EQUAL(pq_cost, pq_discard.GetFee(2000) + CFeeRate(5000).GetFee(34));
    BOOST_CHECK(pq_cost < classical_cost);
}

BOOST_AUTO_TEST_CASE(pq_psbt_prevouts_are_authenticated)
{
    ActivePqDeployment active;
    const CScript script = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA65);
    const uint256 funding = AddConfirmedCoin(m_wallet, script, COIN);
    const COutPoint outpoint(funding, 0);
    const CTxOut prevout(COIN, script);
    auto locked_chain = m_chain->lock();
    LOCK(m_wallet.cs_wallet);

    // Both honest PSBT forms sign and normalize to the wallet's own prevout.
    for (bool use_witness : {false, true}) {
        auto psbt = MakePqPsbt(outpoint);
        if (use_witness) {
            psbt.inputs[0].witness_utxo = prevout;
        } else {
            psbt.inputs[0].non_witness_utxo = m_wallet.mapWallet.at(funding).tx;
        }
        bool complete = false;
        std::string error;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, true, true, nullptr, &error) == TransactionError::OK);
        BOOST_CHECK_MESSAGE(complete, error);
        BOOST_REQUIRE_EQUAL(psbt.inputs[0].final_script_witness.stack.size(), 3U);
        BOOST_CHECK(psbt.inputs[0].witness_utxo == prevout);
    }

    // A witness_utxo that lies about the amount is rejected without a witness.
    {
        auto psbt = MakePqPsbt(outpoint);
        psbt.inputs[0].witness_utxo = CTxOut(COIN - 1, script);
        bool complete = true;
        std::string error;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, true, true, nullptr, &error) == TransactionError::INVALID_PSBT);
        BOOST_CHECK_EQUAL(error, "PQ input witness_utxo disagrees with the wallet's prevout");
        BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
    }

    // Even with a wallet copy, a contradictory full transaction is invalid.
    {
        auto psbt = MakePqPsbt(outpoint);
        CMutableTransaction wrong;
        wrong.nVersion = 1;
        wrong.vout.emplace_back(COIN, script);
        psbt.inputs[0].non_witness_utxo = MakeTransactionRef(std::move(wrong));
        bool complete = true;
        std::string error;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, true, true, nullptr, &error) == TransactionError::INVALID_PSBT);
        BOOST_CHECK_EQUAL(error, "PQ input non_witness_utxo does not match its outpoint hash");
        BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
    }

    // Without mapWallet, a witness-only prevout is unauthenticated and refused.
    CMutableTransaction external;
    external.nVersion = 1;
    external.vout.emplace_back(COIN, script);
    const CTransactionRef external_ref = MakeTransactionRef(std::move(external));
    const COutPoint external_outpoint(external_ref->GetHash(), 0);
    {
        auto psbt = MakePqPsbt(external_outpoint);
        psbt.inputs[0].witness_utxo = prevout;
        bool complete = true;
        std::string error;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, true, true, nullptr, &error) == TransactionError::INVALID_PSBT);
        BOOST_CHECK_EQUAL(error, "PQ input requires a non_witness_utxo when the wallet has no prevout");
        BOOST_CHECK(psbt.inputs[0].final_script_witness.IsNull());
    }

    // A hash-matching full transaction is sufficient without mapWallet.
    {
        auto psbt = MakePqPsbt(external_outpoint);
        psbt.inputs[0].non_witness_utxo = external_ref;
        bool complete = false;
        std::string error;
        BOOST_CHECK(m_wallet.FillPSBT(psbt, complete, SIGHASH_ALL, true, true, nullptr, &error) == TransactionError::OK);
        BOOST_CHECK_MESSAGE(complete, error);
        BOOST_REQUIRE_EQUAL(psbt.inputs[0].final_script_witness.stack.size(), 3U);
    }

    WITH_LOCK(m_wallet.cs_wallet, m_wallet.mapWallet.erase(funding));
}

BOOST_AUTO_TEST_CASE(pq_signatures_are_verified_and_hedged)
{
    ActivePqDeployment active;
    const CScript script = AddPqKey(m_wallet, PQ_PROFILE_ID_MLDSA65);
    const PqProfile* profile = GetPqProfile(PQ_PROFILE_ID_MLDSA65);
    BOOST_REQUIRE(profile != nullptr);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256S("01"), 0));
    tx.vout.emplace_back(COIN / 2, CScript() << OP_TRUE);
    const CTxOut prevout(COIN, script);
    const auto bip143 = SignatureHash(script, tx, 0, SIGHASH_ALL, prevout.nValue, SigVersion::WITNESS_V0);
    const auto sighash = PqSignatureHash(profile->id, bip143);

    LOCK(m_wallet.cs_wallet);
    std::string error;
    BOOST_REQUIRE(m_wallet.SignPqInput(tx, 0, prevout, error));
    const valtype first = tx.vin[0].scriptWitness.stack.at(2);
    BOOST_REQUIRE(m_wallet.SignPqInput(tx, 0, prevout, error));
    const valtype second = tx.vin[0].scriptWitness.stack.at(2);
    BOOST_CHECK(first != second);
    BOOST_CHECK(profile->verify(sighash.begin(), sighash.size(), first.data(), first.size(), tx.vin[0].scriptWitness.stack[1].data()));
    BOOST_CHECK(profile->verify(sighash.begin(), sighash.size(), second.data(), second.size(), tx.vin[0].scriptWitness.stack[1].data()));

    // Fault injection proves that the real signature is checked before use.
    m_wallet.m_pq_signature_test_hook = &CorruptProducedPqSignature;
    CMutableTransaction faulty = tx;
    faulty.vin[0].scriptWitness.SetNull();
    const bool signed_ok = m_wallet.SignPqInput(faulty, 0, prevout, error);
    m_wallet.m_pq_signature_test_hook = nullptr;
    BOOST_CHECK(!signed_ok);
    BOOST_CHECK_EQUAL(error, "Created PQ signature failed verification");
    BOOST_CHECK(faulty.vin[0].scriptWitness.IsNull());
}

BOOST_AUTO_TEST_SUITE_END()
