// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_io.h>
#include <rpc/server.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <wallet/crypter.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

extern UniValue dumpwallet(const JSONRPCRequest& request);

extern "C" {
#include <oqs/sig.h>
}

struct PqWalletTestingSetup : TestingSetup {
    NodeContext m_node;
    std::unique_ptr<interfaces::Chain> m_chain = interfaces::MakeChain(m_node);
    std::unique_ptr<interfaces::ChainClient> m_chain_client = interfaces::MakeWalletClient(*m_chain, {});
    CWallet m_wallet;
    std::unique_ptr<interfaces::Handler> m_chain_notifications_handler;

    PqWalletTestingSetup()
        : TestingSetup(CBaseChainParams::REGTEST),
          m_wallet(m_chain.get(), WalletLocation((GetDataDir() / "pq-wallet").string()),
                   WalletDatabase::Create(GetDataDir() / "pq-wallet"))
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

BOOST_FIXTURE_TEST_SUITE(pq_wallet_crypto_tests, PqWalletTestingSetup)

BOOST_AUTO_TEST_CASE(pq_secret_encryption_round_trip)
{
    CKeyingMaterial master_key(WALLET_CRYPTO_KEY_SIZE);
    for (size_t i = 0; i < master_key.size(); ++i) master_key[i] = static_cast<unsigned char>(i + 1);
    std::vector<unsigned char> pubkey(1952);
    CPrivKey secret(4032);
    for (size_t i = 0; i < pubkey.size(); ++i) pubkey[i] = static_cast<unsigned char>((3 * i + 7) & 0xff);
    for (size_t i = 0; i < secret.size(); ++i) secret[i] = static_cast<unsigned char>((5 * i + 11) & 0xff);

    std::vector<unsigned char> crypted;
    BOOST_REQUIRE(EncryptPqSecret(master_key, secret, pubkey, crypted));
    BOOST_CHECK_EQUAL(crypted.size(), secret.size() + 16);
    CPrivKey decrypted;
    BOOST_REQUIRE(DecryptPqSecret(master_key, crypted, pubkey, decrypted));
    BOOST_CHECK(decrypted == secret);

    CKeyingMaterial wrong_key(master_key);
    wrong_key[0] ^= 1;
    BOOST_CHECK(!DecryptPqSecret(wrong_key, crypted, pubkey, decrypted) || decrypted != secret);
    auto wrong_pubkey = pubkey;
    wrong_pubkey[0] ^= 1;
    BOOST_CHECK(!DecryptPqSecret(master_key, crypted, wrong_pubkey, decrypted) || decrypted != secret);
    auto corrupted = crypted;
    corrupted.back() ^= 1;
    BOOST_CHECK(!DecryptPqSecret(master_key, corrupted, pubkey, decrypted));
}

static PqWalletKey MakeStandalonePqKey()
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

static CScript GenerateWalletPqKey(CWallet& wallet, CPrivKey& plaintext)
{
    CTxDestination destination;
    {
        LOCK(wallet.cs_wallet);
        BOOST_REQUIRE(wallet.GeneratePqAddress(destination));
        const PqWalletKey* key = wallet.GetPqKey(GetScriptForDestination(destination));
        BOOST_REQUIRE(key != nullptr);
        plaintext = key->secret;
    }
    return GetScriptForDestination(destination);
}

BOOST_AUTO_TEST_CASE(pq_rng_callback_chunks_large_requests)
{
    std::vector<unsigned char> output(97, 0xa5);
    const uint64_t before = PqWalletStrongRandomBytesForTesting();
    BOOST_REQUIRE_NO_THROW(PqWalletStrongRandomBytesCallbackForTesting(output.data(), output.size()));
    BOOST_CHECK_EQUAL(PqWalletStrongRandomBytesForTesting(), before + output.size());
    BOOST_CHECK(std::any_of(output.begin(), output.end(), [](unsigned char byte) { return byte != 0xa5; }));
}

BOOST_AUTO_TEST_CASE(pq_keygen_and_validation_use_node_rng)
{
    const uint64_t before = PqWalletStrongRandomBytesForTesting();
    CPrivKey plaintext;
    BOOST_REQUIRE_NO_THROW(GenerateWalletPqKey(m_wallet, plaintext));
    // ML-DSA key generation and the key-validation signature each request 32
    // bytes through the callback registered by the wallet.
    BOOST_CHECK(PqWalletStrongRandomBytesForTesting() >= before + 64);
}

BOOST_AUTO_TEST_CASE(encrypted_wallet_lock_unlock_and_staking_only)
{
    CPrivKey plaintext;
    const CScript script = GenerateWalletPqKey(m_wallet, plaintext);
    BOOST_REQUIRE(m_wallet.EncryptWallet("synthetic-passphrase"));
    BOOST_CHECK(m_wallet.IsCrypted());
    BOOST_CHECK(m_wallet.IsLocked());
    {
        LOCK(m_wallet.cs_wallet);
        const PqWalletKey* stored = m_wallet.GetPqKey(script);
        BOOST_REQUIRE(stored != nullptr);
        BOOST_CHECK(stored->secret.empty());
        BOOST_CHECK(!stored->crypted_secret.empty());
        CPrivKey secret;
        std::string error;
        BOOST_CHECK(!m_wallet.GetPqSecret(script, secret, error));
        BOOST_CHECK(secret.empty());
    }
    BOOST_CHECK(!m_wallet.Unlock("wrong-synthetic-passphrase"));
    BOOST_REQUIRE(m_wallet.Unlock("synthetic-passphrase"));
    {
        LOCK(m_wallet.cs_wallet);
        CPrivKey secret;
        std::string error;
        BOOST_REQUIRE(m_wallet.GetPqSecret(script, secret, error));
        BOOST_CHECK(secret == plaintext);
    }
    m_wallet.m_wallet_unlock_staking_only = true;
    {
        LOCK(m_wallet.cs_wallet);
        CPrivKey secret;
        std::string error;
        BOOST_CHECK(!m_wallet.GetPqSecret(script, secret, error));
        BOOST_CHECK(secret.empty());
    }
    m_wallet.m_wallet_unlock_staking_only = false;
    BOOST_REQUIRE(m_wallet.ChangeWalletPassphrase("synthetic-passphrase", "new-synthetic-passphrase"));
    BOOST_REQUIRE(m_wallet.Lock());
    BOOST_CHECK(!m_wallet.Unlock("synthetic-passphrase"));
    BOOST_REQUIRE(m_wallet.Unlock("new-synthetic-passphrase"));
}

BOOST_AUTO_TEST_CASE(unlock_checks_every_crypted_pq_key)
{
    CPrivKey plaintext;
    const CScript script = GenerateWalletPqKey(m_wallet, plaintext);
    BOOST_REQUIRE(m_wallet.EncryptWallet("synthetic-passphrase"));
    {
        LOCK(m_wallet.cs_wallet);
        PqWalletKey* stored = const_cast<PqWalletKey*>(m_wallet.GetPqKey(script));
        BOOST_REQUIRE(stored != nullptr && !stored->crypted_secret.empty());
        stored->crypted_secret.back() ^= 1;
    }
    BOOST_CHECK(!m_wallet.Unlock("synthetic-passphrase"));
    BOOST_CHECK(m_wallet.IsLocked());
}

static void FlipCryptedByte(CWallet& wallet, const CScript& script)
{
    LOCK(wallet.cs_wallet);
    PqWalletKey* stored = const_cast<PqWalletKey*>(wallet.GetPqKey(script));
    BOOST_REQUIRE(stored != nullptr && !stored->crypted_secret.empty());
    stored->crypted_secret.back() ^= 1;
}

BOOST_AUTO_TEST_CASE(unlock_checks_every_crypted_pq_key_not_only_the_first)
{
    CPrivKey first_plaintext;
    CPrivKey second_plaintext;
    const CScript generated_a = GenerateWalletPqKey(m_wallet, first_plaintext);
    const CScript generated_b = GenerateWalletPqKey(m_wallet, second_plaintext);
    BOOST_REQUIRE(m_wallet.EncryptWallet("synthetic-passphrase"));
    BOOST_REQUIRE(m_wallet.Lock());
    CScript first;
    CScript second;
    {
        LOCK(m_wallet.cs_wallet);
        // Unlock walks the keys in map order; name them in that order.
        BOOST_REQUIRE_EQUAL(m_wallet.GetPqKeys().size(), 2U);
        first = m_wallet.GetPqKeys().begin()->first;
        second = std::next(m_wallet.GetPqKeys().begin())->first;
    }
    BOOST_REQUIRE((first == generated_a && second == generated_b) || (first == generated_b && second == generated_a));
    const CPrivKey& second_expected = second == generated_a ? first_plaintext : second_plaintext;

    // A later key that fails after an earlier key decrypted is wallet
    // corruption, not a wrong passphrase: unlock must not stop at the first key.
    FlipCryptedByte(m_wallet, second);
    BOOST_CHECK_THROW(m_wallet.Unlock("synthetic-passphrase"), std::runtime_error);
    BOOST_CHECK(m_wallet.IsLocked());
    FlipCryptedByte(m_wallet, second);

    // A failing first key fails the unlock before any key passed.
    FlipCryptedByte(m_wallet, first);
    bool unlocked = true;
    BOOST_CHECK_NO_THROW(unlocked = m_wallet.Unlock("synthetic-passphrase"));
    BOOST_CHECK(!unlocked);
    BOOST_CHECK(m_wallet.IsLocked());
    FlipCryptedByte(m_wallet, first);

    // Both keys intact: unlock succeeds and the later key still decrypts.
    BOOST_REQUIRE(m_wallet.Unlock("synthetic-passphrase"));
    LOCK(m_wallet.cs_wallet);
    CPrivKey secret;
    std::string error;
    BOOST_REQUIRE(m_wallet.GetPqSecret(second, secret, error));
    BOOST_CHECK(secret == second_expected);
}

BOOST_AUTO_TEST_CASE(failed_pq_record_write_leaves_wallet_unencrypted)
{
    CPrivKey plaintext;
    const CScript script = GenerateWalletPqKey(m_wallet, plaintext);
    PqWalletKey stale;
    {
        LOCK(m_wallet.cs_wallet);
        const PqWalletKey* key = m_wallet.GetPqKey(script);
        BOOST_REQUIRE(key != nullptr);
        stale.profile = key->profile;
        stale.pubkey = key->pubkey;
    }
    // A pre-existing crypted record makes the non-overwriting write inside
    // EncryptWallet fail for this key.
    stale.crypted_secret.assign(48, 0x5a);
    BOOST_REQUIRE(WalletBatch(m_wallet.GetDBHandle()).WriteCryptedPqKey(stale));

    BOOST_CHECK(!m_wallet.EncryptWallet("synthetic-passphrase"));
    BOOST_CHECK(!m_wallet.IsCrypted());
    BOOST_CHECK(!m_wallet.IsLocked());
    LOCK(m_wallet.cs_wallet);
    const PqWalletKey* key = m_wallet.GetPqKey(script);
    BOOST_REQUIRE(key != nullptr);
    BOOST_CHECK(key->secret == plaintext);
    BOOST_CHECK(key->crypted_secret.empty());
    CPrivKey secret;
    std::string error;
    BOOST_CHECK(m_wallet.GetPqSecret(script, secret, error));
    BOOST_CHECK(secret == plaintext);
    CTxDestination another;
    BOOST_CHECK(m_wallet.GeneratePqAddress(another));
}

BOOST_AUTO_TEST_CASE(encrypted_wallet_rejects_plaintext_pq_record)
{
    CPrivKey plaintext;
    GenerateWalletPqKey(m_wallet, plaintext);
    PqWalletKey plaintext_record = MakeStandalonePqKey();
    BOOST_REQUIRE(m_wallet.EncryptWallet("synthetic-passphrase"));
    LOCK(m_wallet.cs_wallet);
    BOOST_CHECK(!m_wallet.LoadPqKey(std::move(plaintext_record)));
}

BOOST_AUTO_TEST_CASE(unencrypted_wallet_rejects_crypted_pq_record_on_load)
{
    PqWalletKey crypted_record = MakeStandalonePqKey();
    CKeyingMaterial master_key(WALLET_CRYPTO_KEY_SIZE, 7);
    std::vector<unsigned char> crypted_secret;
    BOOST_REQUIRE(EncryptPqSecret(master_key, crypted_record.secret, crypted_record.pubkey, crypted_secret));
    memory_cleanse(crypted_record.secret.data(), crypted_record.secret.size());
    crypted_record.secret.clear();
    crypted_record.crypted_secret = std::move(crypted_secret);
    BOOST_REQUIRE(WalletBatch(m_wallet.GetDBHandle()).WriteCryptedPqKey(crypted_record));
    bool first_run{false};
    BOOST_CHECK(m_wallet.LoadWallet(first_run) == DBErrors::PQ_KEY_ENCRYPTION);
}

BOOST_AUTO_TEST_CASE(corrupt_pq_record_does_not_leave_partial_dump)
{
    auto wallet = std::make_shared<CWallet>(m_chain.get(),
        WalletLocation((GetDataDir() / "pq-dump-wallet").string()),
        WalletDatabase::Create(GetDataDir() / "pq-dump-wallet"));
    bool first_run{false};
    BOOST_REQUIRE_EQUAL(wallet->LoadWallet(first_run), DBErrors::LOAD_OK);
    std::string pq_error;
    BOOST_REQUIRE(wallet->EnablePq(pq_error));
    AddWallet(wallet);
    struct RemoveOnExit {
        std::shared_ptr<CWallet> wallet;
        ~RemoveOnExit() { RemoveWallet(wallet); }
    } remove_on_exit{wallet};

    CTxDestination destination;
    CKey classical_key;
    classical_key.MakeNewKey(true);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->GeneratePqAddress(destination));
        auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
        LOCK(spk_man->cs_KeyStore);
        BOOST_REQUIRE(spk_man->AddKeyPubKey(classical_key, classical_key.GetPubKey()));
    }
    BOOST_REQUIRE(wallet->EncryptWallet("synthetic-dump-passphrase"));
    BOOST_REQUIRE(wallet->Unlock("synthetic-dump-passphrase"));

    const fs::path honest_path = GetDataDir() / "honest-pq-dump.txt";
    JSONRPCRequest honest_request;
    honest_request.params.setArray();
    honest_request.params.push_back(honest_path.string());
    BOOST_REQUIRE_NO_THROW(::dumpwallet(honest_request));
    BOOST_CHECK(fs::exists(honest_path));

    {
        LOCK(wallet->cs_wallet);
        PqWalletKey* stored = const_cast<PqWalletKey*>(wallet->GetPqKey(GetScriptForDestination(destination)));
        BOOST_REQUIRE(stored != nullptr && !stored->crypted_secret.empty());
        stored->crypted_secret.back() ^= 1;
    }
    const fs::path corrupt_path = GetDataDir() / "corrupt-pq-dump.txt";
    JSONRPCRequest corrupt_request;
    corrupt_request.params.setArray();
    corrupt_request.params.push_back(corrupt_path.string());
    BOOST_CHECK_THROW(::dumpwallet(corrupt_request), UniValue);
    BOOST_CHECK(!fs::exists(corrupt_path));
}

BOOST_AUTO_TEST_SUITE_END()
