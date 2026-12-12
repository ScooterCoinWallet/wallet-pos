// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <interfaces/chain.h>
#include <interfaces/wallet.h>
#include <node/context.h>
#include <policy/policy.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <wallet/coincontrol.h>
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

BOOST_AUTO_TEST_CASE(unknown_pq_key_cannot_be_estimated)
{
    const PqWalletKey key = MakePqKey(PQ_PROFILE_ID_MLDSA44);
    const CScript script = CScript() << OP_1 << PqProgram(key.profile, key.pubkey);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(CTxOut(COIN, script), &m_wallet), -1);
}

BOOST_AUTO_TEST_SUITE_END()
