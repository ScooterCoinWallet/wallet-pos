// Copyright (c) 2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <qt/createwalletdialog.h>
#include <qt/forms/ui_createwalletdialog.h>

#include <chainparams.h>
#include <chainparamsbase.h>

#include <QPushButton>

CreateWalletDialog::CreateWalletDialog(QWidget* parent) :
    QDialog(parent),
    ui(new Ui::CreateWalletDialog)
{
    ui->setupUi(this);
    ui->buttonBox->button(QDialogButtonBox::Ok)->setText(tr("Create"));
    ui->buttonBox->button(QDialogButtonBox::Ok)->setEnabled(false);
    ui->wallet_name_line_edit->setFocus(Qt::ActiveWindowFocusReason);

    connect(ui->wallet_name_line_edit, &QLineEdit::textEdited, [this](const QString& text) {
        ui->buttonBox->button(QDialogButtonBox::Ok)->setEnabled(!text.isEmpty());
    });

    connect(ui->encrypt_wallet_checkbox, &QCheckBox::toggled, [this](bool checked) {
        // Disable the disable_privkeys_checkbox when isEncryptWalletChecked is
        // set to true, enable it when isEncryptWalletChecked is false.
        ui->disable_privkeys_checkbox->setEnabled(!checked);

        // When the disable_privkeys_checkbox is disabled, uncheck it.
        if (!ui->disable_privkeys_checkbox->isEnabled()) {
            ui->disable_privkeys_checkbox->setChecked(false);
        }
    });

    // PQ needs private keys and, in this beta, the regtest chain. Keep the
    // opt-in unchecked by default and unavailable where it cannot apply.
    const bool pq_chain = Params().NetworkIDString() == CBaseChainParams::REGTEST;
    ui->pq_enabled_checkbox->setChecked(false);
    ui->pq_enabled_checkbox->setEnabled(pq_chain);
    if (!pq_chain) {
        ui->pq_enabled_checkbox->setToolTip(tr("PQ wallet functions are only available on regtest in this beta."));
    }
    connect(ui->disable_privkeys_checkbox, &QCheckBox::toggled, [this, pq_chain](bool checked) {
        ui->pq_enabled_checkbox->setEnabled(pq_chain && !checked);
        if (checked) ui->pq_enabled_checkbox->setChecked(false);
    });
}

CreateWalletDialog::~CreateWalletDialog()
{
    delete ui;
}

QString CreateWalletDialog::walletName() const
{
    return ui->wallet_name_line_edit->text();
}

bool CreateWalletDialog::isEncryptWalletChecked() const
{
    return ui->encrypt_wallet_checkbox->isChecked();
}

bool CreateWalletDialog::isDisablePrivateKeysChecked() const
{
    return ui->disable_privkeys_checkbox->isChecked();
}

bool CreateWalletDialog::isMakeBlankWalletChecked() const
{
    return ui->blank_wallet_checkbox->isChecked();
}

bool CreateWalletDialog::isPqEnabledChecked() const
{
    return ui->pq_enabled_checkbox->isEnabled() && ui->pq_enabled_checkbox->isChecked();
}
