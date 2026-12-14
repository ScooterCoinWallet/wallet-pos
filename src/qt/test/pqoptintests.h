// Copyright (c) 2026 The ScooterCoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_PQOPTINTESTS_H
#define BITCOIN_QT_TEST_PQOPTINTESTS_H

#include <QObject>
#include <QTest>

namespace interfaces {
class Node;
} // namespace interfaces

/** GUI behaviour of the per-wallet PQ opt-in, the PQ balance split and the beta About text. */
class PqOptInTests : public QObject
{
public:
    explicit PqOptInTests(interfaces::Node& node) : m_node(node) {}
    interfaces::Node& m_node;

    Q_OBJECT

private Q_SLOTS:
    void pqOptInTests();
    void aboutDialogTests();
};

#endif // BITCOIN_QT_TEST_PQOPTINTESTS_H
