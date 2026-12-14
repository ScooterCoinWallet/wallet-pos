// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <interfaces/chain.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <wallet/coincontrol.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>

extern "C" {
#include <oqs/sig.h>
}

namespace {

struct PqOptInTestingSetup : TestingSetup {
    NodeContext m_node;
    std::unique_ptr<interfaces::Chain> m_chain = interfaces::MakeChain(m_node);

    PqOptInTestingSetup() : TestingSetup(CBaseChainParams::REGTEST) {}

    std::shared_ptr<CWallet> NewWallet(const std::string& name, uint64_t flags = 0)
    {
        auto wallet = std::make_shared<CWallet>(m_chain.get(), WalletLocation((GetDataDir() / name).string()),
                                                WalletDatabase::Create(GetDataDir() / name));
        bool first_run{false};
        BOOST_REQUIRE_EQUAL(wallet->LoadWallet(first_run), DBErrors::LOAD_OK);
        if (flags) wallet->SetWalletFlags(flags, false);
        return wallet;
    }
};

PqWalletKey MakeKey()
{
    const PqProfile* profile = GetPqProfile(PQ_PROFILE_ID_MLDSA65);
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

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_optin_tests, PqOptInTestingSetup)

BOOST_AUTO_TEST_CASE(pq_is_off_by_default_and_guards_key_creation)
{
    auto wallet = NewWallet("optin-default");
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_PQ_ENABLED));
    BOOST_CHECK(!wallet->IsPqEnabled());
    {
        LOCK(wallet->cs_wallet);
        CTxDestination dest;
        BOOST_CHECK(!wallet->GeneratePqAddress(dest));
        BOOST_CHECK(!wallet->AddPqKey(MakeKey()));
        BOOST_CHECK(wallet->GetPqKeys().empty());
    }

    std::string error;
    BOOST_REQUIRE(wallet->EnablePq(error));
    BOOST_CHECK(wallet->IsWalletFlagSet(WALLET_FLAG_PQ_ENABLED));
    BOOST_CHECK(wallet->IsPqEnabled());
    {
        LOCK(wallet->cs_wallet);
        // Enabling itself created no key.
        BOOST_CHECK(wallet->GetPqKeys().empty());
        CTxDestination dest;
        BOOST_CHECK(wallet->GeneratePqAddress(dest));
        BOOST_CHECK_EQUAL(wallet->GetPqKeys().size(), 1U);
    }
    // Enabling is idempotent.
    BOOST_CHECK(wallet->EnablePq(error));
}

BOOST_AUTO_TEST_CASE(pq_flag_is_mandatory_for_older_versions)
{
    // Wallet flags above bit 31 are mandatory: a version that does not know
    // the flag refuses to open the wallet (CWallet::SetWalletFlags logic).
    BOOST_CHECK(WALLET_FLAG_PQ_ENABLED >= (1ULL << 32));
    BOOST_CHECK(KNOWN_WALLET_FLAGS & WALLET_FLAG_PQ_ENABLED);
    BOOST_CHECK(!(MUTABLE_WALLET_FLAGS & WALLET_FLAG_PQ_ENABLED));
    const uint64_t older_known = KNOWN_WALLET_FLAGS & ~WALLET_FLAG_PQ_ENABLED;
    const auto older_refuses = [&](uint64_t flags) {
        return (((flags & older_known) >> 32) ^ (flags >> 32)) != 0;
    };
    BOOST_CHECK(older_refuses(DEFAULT_WALLET_CREATE_FLAGS | WALLET_FLAG_PQ_ENABLED));
    BOOST_CHECK(!older_refuses(DEFAULT_WALLET_CREATE_FLAGS));
    BOOST_CHECK(!older_refuses(DEFAULT_WALLET_CREATE_FLAGS | WALLET_FLAG_KEY_ORIGIN_METADATA));

    // This version knows the flag and accepts it.
    auto wallet = NewWallet("optin-flag");
    BOOST_CHECK(wallet->SetWalletFlags(DEFAULT_WALLET_CREATE_FLAGS | WALLET_FLAG_PQ_ENABLED, true));
    BOOST_CHECK(wallet->IsPqEnabled());
}

BOOST_AUTO_TEST_CASE(pq_inputs_require_opt_in)
{
    auto wallet = NewWallet("optin-inputs");
    CKey key;
    key.MakeNewKey(true);
    const std::vector<CRecipient> recipients{{GetScriptForDestination(PKHash(key.GetPubKey())), COIN, false}};
    // Automatic PQ-only selection is a PQ spend. ("allow" without an explicit
    // PQ input is classical; the RPC layer refuses "allow" separately.)
    {
        CCoinControl coin_control;
        coin_control.m_pq_inputs = PqInputSelection::ONLY;
        CTransactionRef tx;
        CAmount fee = 0;
        int change_pos = -1;
        std::string error;
        auto locked_chain = m_chain->lock();
        BOOST_CHECK(!wallet->CreateTransaction(*locked_chain, recipients, tx, fee, change_pos, error, coin_control, true));
        BOOST_CHECK_EQUAL(error, PQ_WALLET_DISABLED_ERROR);
        BOOST_CHECK(!tx);
    }
}

BOOST_AUTO_TEST_CASE(pq_enable_needs_private_keys)
{
    auto wallet = NewWallet("optin-watchonly", WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    std::string error;
    BOOST_CHECK(!wallet->EnablePq(error));
    BOOST_CHECK_EQUAL(error, "PQ cannot be enabled for a wallet with private keys disabled");
    BOOST_CHECK(!wallet->IsWalletFlagSet(WALLET_FLAG_PQ_ENABLED));
}

BOOST_AUTO_TEST_CASE(prototype_wallet_with_pq_keys_stays_usable_without_flag)
{
    // A wallet created by an earlier prototype build holds PQ key records but
    // no opt-in flag. Its PQ keys are still loaded and count as enabled, and
    // loading writes no flag.
    const std::string name = "optin-prototype";
    {
        auto wallet = NewWallet(name);
        BOOST_REQUIRE(WalletBatch(wallet->GetDBHandle()).WritePqKey(MakeKey()));
    }
    auto reloaded = std::make_shared<CWallet>(m_chain.get(), WalletLocation((GetDataDir() / name).string()),
                                              WalletDatabase::Create(GetDataDir() / name));
    bool first_run{false};
    BOOST_REQUIRE_EQUAL(reloaded->LoadWallet(first_run), DBErrors::LOAD_OK);
    BOOST_CHECK(!reloaded->IsWalletFlagSet(WALLET_FLAG_PQ_ENABLED));
    BOOST_CHECK(reloaded->IsPqEnabled());
}

BOOST_AUTO_TEST_SUITE_END()
