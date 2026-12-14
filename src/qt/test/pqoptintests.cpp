// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/pqoptintests.h>

#include <clientversion.h>
#include <coins.h>
#include <interfaces/chain.h>
#include <interfaces/node.h>
#include <key_io.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/createwalletdialog.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/utilitydialog.h>
#include <qt/walletmodel.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <validation.h>
#include <wallet/wallet.h>

#include <memory>

#include <QApplication>
#include <QCheckBox>
#include <QGroupBox>
#include <QLabel>
#include <QTranslator>
#include <QVBoxLayout>

namespace
{
std::shared_ptr<CWallet> MakeTestWallet(interfaces::Node& node)
{
    auto wallet = std::make_shared<CWallet>(node.context()->chain.get(), WalletLocation(), WalletDatabase::CreateMock());
    bool first_run;
    wallet->LoadWallet(first_run);
    return wallet;
}

void ScanWallet(CWallet& wallet)
{
    {
        LOCK(wallet.cs_wallet);
        wallet.SetLastBlockProcessed(::ChainActive().Height(), ::ChainActive().Tip()->GetBlockHash());
    }
    auto locked_chain = wallet.chain().lock();
    LockAssertion lock(::cs_main);
    WalletRescanReserver reserver(&wallet);
    reserver.reserve();
    CWallet::ScanResult result = wallet.ScanForWalletTransactions(locked_chain->getBlockHash(0), {} /* stop_block */, reserver, true /* fUpdate */);
    QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
}

QString Format(const WalletModel& model, CAmount amount)
{
    return BitcoinUnits::formatWithUnit(const_cast<WalletModel&>(model).getOptionsModel()->getDisplayUnit(), amount, false, BitcoinUnits::separatorAlways);
}
} // namespace

void PqOptInTests::pqOptInTests()
{
    // B1: the create-wallet dialog offers PQ unchecked, with an explanation.
    {
        CreateWalletDialog dialog(nullptr);
        QCheckBox* pq_box = dialog.findChild<QCheckBox*>("pq_enabled_checkbox");
        QVERIFY(pq_box);
        QVERIFY(!pq_box->isChecked());
        QVERIFY(pq_box->isEnabled()); // regtest
        QVERIFY(!dialog.isPqEnabledChecked());
        QLabel* explanation = dialog.findChild<QLabel*>("pq_explanation_label");
        QVERIFY(explanation);
        QVERIFY(explanation->text().contains("0.20.1"));
        QVERIFY(explanation->text().contains("cannot be undone"));
        pq_box->setChecked(true);
        QVERIFY(dialog.isPqEnabledChecked());
        // PQ needs private keys.
        QCheckBox* encrypt_box = dialog.findChild<QCheckBox*>("encrypt_wallet_checkbox");
        QCheckBox* no_keys_box = dialog.findChild<QCheckBox*>("disable_privkeys_checkbox");
        encrypt_box->setChecked(false);
        no_keys_box->setChecked(true);
        QVERIFY(!pq_box->isEnabled());
        QVERIFY(!dialog.isPqEnabledChecked());
    }

    // Regtest chain with 105 blocks; the coinbase key owns the classical funds.
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    m_node.context()->connman = std::move(test.m_node.connman);
    m_node.context()->mempool = std::move(test.m_node.mempool);
    QVERIFY(!IsPqPolicyAllowed());

    // A PQ-enabled wallet that receives one PQ output before ACTIVE: a signed
    // classical spend in a PoW block. Consensus accepts the block because the
    // PQ rule is not active; the wallet must treat the output as unprotected.
    std::shared_ptr<CWallet> pq_wallet = MakeTestWallet(m_node);
    std::string error;
    QVERIFY(!pq_wallet->IsPqEnabled());
    QVERIFY(pq_wallet->EnablePq(error));
    CTxDestination pq_destination;
    {
        LOCK(pq_wallet->cs_wallet);
        QVERIFY(pq_wallet->GeneratePqAddress(pq_destination));
    }
    const CScript pq_script = GetScriptForDestination(pq_destination);
    QVERIFY(IsPqWitnessScript(pq_script));
    const CAmount pq_amount = 5 * COIN;
    {
        const CTransactionRef& funding = test.m_coinbase_txns[0];
        const COutPoint prevout(funding->GetHash(), 0);
        CMutableTransaction mtx;
        mtx.vin.emplace_back(prevout);
        mtx.vout.emplace_back(pq_amount, pq_script);
        mtx.vout.emplace_back(funding->vout[0].nValue - pq_amount - 100000, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
        FillableSigningProvider keystore;
        keystore.AddKey(test.coinbaseKey);
        std::map<COutPoint, Coin> coins;
        coins[prevout] = Coin(funding->vout[0], 1, /* fCoinBase */ true, /* fCoinStake */ false);
        std::map<int, std::string> input_errors;
        QVERIFY(SignTransaction(mtx, &keystore, coins, SIGHASH_ALL, input_errors));
        const int height = ::ChainActive().Height();
        test.CreateAndProcessBlock({mtx}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
        QCOMPARE(::ChainActive().Height(), height + 1);
    }
    QVERIFY(!IsPqPolicyAllowed());

    // A classical wallet that never enabled PQ.
    std::shared_ptr<CWallet> wallet = MakeTestWallet(m_node);
    {
        auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
        auto locked_chain = wallet->chain().lock();
        LOCK2(wallet->cs_wallet, spk_man->cs_KeyStore);
        wallet->SetAddressBook(GetDestinationForKey(test.coinbaseKey.GetPubKey(), wallet->m_default_address_type), "", "receive");
        spk_man->AddKeyPubKey(test.coinbaseKey, test.coinbaseKey.GetPubKey());
    }
    ScanWallet(*wallet);
    ScanWallet(*pq_wallet);
    wallet->SetBroadcastTransactions(true);

    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    OptionsModel optionsModel(m_node);
    AddWallet(wallet);
    WalletModel walletModel(interfaces::MakeWallet(wallet), m_node, platformStyle.get(), &optionsModel);
    RemoveWallet(wallet);
    AddWallet(pq_wallet);
    WalletModel pqWalletModel(interfaces::MakeWallet(pq_wallet), m_node, platformStyle.get(), &optionsModel);
    RemoveWallet(pq_wallet);

    // B3: a classical wallet without PQ shows no PQ figures.
    {
        OverviewPage overview(platformStyle.get());
        overview.setWalletModel(&walletModel);
        QGroupBox* group = overview.findChild<QGroupBox*>("groupPqBalances");
        QVERIFY(group);
        QVERIFY(group->isHidden());
    }

    // B3: the PQ wallet shows three separate figures, and the ordinary total
    // never contains the unprotected PQ output.
    {
        const interfaces::WalletBalances balances = pqWalletModel.wallet().getBalances();
        QVERIFY(balances.pq_enabled);
        QVERIFY(!balances.pq_active);
        QCOMPARE(balances.pqUnprotectedTotal(), pq_amount);
        QCOMPARE(balances.pqProtectedTotal(), CAmount{0});
        QCOMPARE(balances.balance + balances.unconfirmed_balance + balances.immature_balance + balances.stake, CAmount{0});
        QCOMPARE(balances.classicalTotal(), CAmount{0});

        OverviewPage overview(platformStyle.get());
        overview.setWalletModel(&pqWalletModel);
        QGroupBox* group = overview.findChild<QGroupBox*>("groupPqBalances");
        QVERIFY(group);
        QVERIFY(!group->isHidden());
        QCOMPARE(overview.findChild<QLabel*>("labelTotal")->text(), Format(pqWalletModel, 0));
        QCOMPARE(overview.findChild<QLabel*>("labelBalance")->text(), Format(pqWalletModel, 0));
        QCOMPARE(overview.findChild<QLabel*>("labelPqClassical")->text(), Format(pqWalletModel, 0));
        QCOMPARE(overview.findChild<QLabel*>("labelPqProtected")->text(), Format(pqWalletModel, 0));
        QCOMPARE(overview.findChild<QLabel*>("labelPqUnprotected")->text(), Format(pqWalletModel, pq_amount));
        QLabel* warning = overview.findChild<QLabel*>("labelPqWarning");
        QVERIFY(!warning->isHidden());
        QVERIFY(warning->text().contains("anyone-can-spend"));
    }

    // B3: the classical wallet's ordinary total is unchanged by the PQ block
    // and equals the classical figure.
    {
        const interfaces::WalletBalances balances = walletModel.wallet().getBalances();
        QVERIFY(!balances.pq_enabled);
        QCOMPARE(balances.pq_outputs, 0);
        QCOMPARE(balances.classicalTotal(), balances.balance + balances.unconfirmed_balance + balances.immature_balance + balances.stake);
    }

    // B4: the send dialog refuses a PQ recipient before ACTIVE; nothing is created.
    {
        SendCoinsDialog sendCoinsDialog(platformStyle.get());
        sendCoinsDialog.setModel(&walletModel);
        QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
        SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
        entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(pq_destination)));
        entry->findChild<BitcoinAmountField*>("payAmount")->setValue(1 * COIN);
        QString refusal;
        QObject::connect(&sendCoinsDialog, &SendCoinsDialog::message,
                         [&refusal](const QString&, const QString& message, unsigned int) { refusal = message; });
        size_t wallet_txs;
        {
            LOCK(wallet->cs_wallet);
            wallet_txs = wallet->mapWallet.size();
        }
        const unsigned long mempool_before = m_node.context()->mempool->size();
        bool created = false;
        boost::signals2::scoped_connection c(wallet->NotifyTransactionChanged.connect(
            [&created](CWallet*, const uint256&, ChangeType status) { if (status == CT_NEW) created = true; }));
        QVERIFY(QMetaObject::invokeMethod(&sendCoinsDialog, "on_sendButton_clicked"));
        QVERIFY2(refusal.contains("Nothing was sent"), qPrintable(refusal));
        QVERIFY2(refusal.contains("not ACTIVE"), qPrintable(refusal));
        QVERIFY2(refusal.contains("state: "), qPrintable(refusal));
        QVERIFY2(refusal.contains("anyone-can-spend"), qPrintable(refusal));
        QVERIFY(!created);
        {
            LOCK(wallet->cs_wallet);
            QCOMPARE(wallet->mapWallet.size(), wallet_txs);
        }
        QCOMPARE(m_node.context()->mempool->size(), mempool_before);
    }

    // B1: the classical wallet never gained PQ by any of the above.
    QVERIFY(!wallet->IsPqEnabled());
    QVERIFY(!wallet->IsWalletFlagSet(WALLET_FLAG_PQ_ENABLED));
}

void PqOptInTests::aboutDialogTests()
{
    const QString version = QString::fromStdString(CLIENT_BUILD);
    QVERIFY(version.contains("beta"));
    {
        HelpMessageDialog about(m_node, nullptr, true);
        const QString text = about.findChild<QLabel*>("aboutMessage")->text();
        QVERIFY2(text.contains(version), qPrintable(text.left(300)));
        QVERIFY(text.contains("BETA TEST BUILD"));
        QVERIFY(text.contains("OFF by default"));
    }
    // Swedish: the compiled translation is embedded in the binary.
    Q_INIT_RESOURCE(bitcoin_locale);
    QTranslator translator;
    QVERIFY(translator.load("sv", ":/translations/"));
    QApplication::installTranslator(&translator);
    {
        HelpMessageDialog about(m_node, nullptr, true);
        const QString text = about.findChild<QLabel*>("aboutMessage")->text();
        QVERIFY(text.contains(version));
        QVERIFY2(text.contains(QString::fromUtf8("BETATESTBYGGE")), qPrintable(text.left(300)));
        QVERIFY(text.contains(QString::fromUtf8("AVAKTIVERADE som standard")));
        QVERIFY(!text.contains("BETA TEST BUILD"));

        // The new PQ opt-in texts are translated too.
        CreateWalletDialog dialog(nullptr);
        QCOMPARE(dialog.findChild<QCheckBox*>("pq_enabled_checkbox")->text(), QString::fromUtf8("Aktivera PQ-funktioner (postkvant)"));
        QVERIFY(dialog.findChild<QLabel*>("pq_explanation_label")->text().contains(QString::fromUtf8("0.20.1 och äldre vägrar")));
    }
    QApplication::removeTranslator(&translator);
}
