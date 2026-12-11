// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_PROCESSING_H
#define BITCOIN_NET_PROCESSING_H

#include <consensus/consensus.h>
#include <consensus/params.h>
#include <net.h>
#include <sync.h>
#include <validationinterface.h>
#include <chainparams.h>

class CTxMemPool;
class CFeeRate;

/** Maximum number of PQ transactions being processed from one peer. */
static constexpr size_t MAX_PEER_PQ_TX_IN_FLIGHT = 10;
/** Three full 10% PQ blocks per 150-second target interval, per peer. */
static constexpr uint64_t DEFAULT_PQ_RELAY_BYTES_PER_SECOND = 8000;
static constexpr uint64_t DEFAULT_PQ_RELAY_BURST = 1200000;
static constexpr int64_t MAX_PQ_RELAY_RATE = 100000000;

/** Check and expose the per-peer PQ relay startup options. */
bool CheckPqRelayOptions(const ArgsManager& args, std::string& error);
uint64_t GetPqRelayBytesPerSecond(const ArgsManager& args);
uint64_t GetPqRelayBurst(const ArgsManager& args);

/** A byte token bucket with saturating 64-bit refill arithmetic. */
class PqTokenBucket
{
public:
    PqTokenBucket(uint64_t rate, uint64_t burst);
    bool TrySpend(uint64_t bytes, std::chrono::microseconds now);
    uint64_t GetTokens() const { return m_tokens; }

private:
    const uint64_t m_rate;
    const uint64_t m_burst;
    uint64_t m_tokens;
    uint64_t m_refill_fraction{0};
    std::chrono::microseconds m_last_refill{0};
};

/** Separate active PQ receive slots; the existing 100 request slots stay class-blind. */
class PqInFlightCount
{
public:
    bool TryAcquire();
    void Release();
    size_t Size() const { return m_count; }

private:
    size_t m_count{0};
};

CFeeRate PqAnnouncementMinFee(const CFeeRate& peer_filter, const CFeeRate& pq_rolling_min_fee);

extern RecursiveMutex cs_main;
extern RecursiveMutex g_cs_orphans;

/** Default for -maxorphantx, maximum number of orphan transactions kept in memory */
static const unsigned int DEFAULT_MAX_ORPHAN_TRANSACTIONS = 100;
/** Default number of orphan+recently-replaced txn to keep around for block reconstruction */
static const unsigned int DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN = 100;
static const bool DEFAULT_PEERBLOOMFILTERS = false;
/** Default maximum orphan blocks */
static const unsigned int DEFAULT_MAX_ORPHAN_BLOCKS = 40;
/** Default for -headerspamfilter, use header spam filter */
static const bool DEFAULT_HEADER_SPAM_FILTER = true;
/** Default for -headerspamfiltermaxsize, maximum size of the list of indexes in the header spam filter */
static const unsigned int DEFAULT_HEADER_SPAM_FILTER_MAX_SIZE = COINBASE_MATURITY;
/** Default for -headerspamfiltermaxavg, maximum average size of an index occurrence in the header spam filter */
static const unsigned int DEFAULT_HEADER_SPAM_FILTER_MAX_AVG = 10;
/** Default for -headerspamfilterignoreport, ignore the port in the ip address when looking for header spam,
 multiple nodes on the same ip will be treated as the one when computing the filter*/
static const unsigned int DEFAULT_HEADER_SPAM_FILTER_IGNORE_PORT = true;
/** Default for -cleanblockindex. */
static const bool DEFAULT_CLEANBLOCKINDEX = true;
/** Default for -cleanblockindextimeout. */
static const unsigned int DEFAULT_CLEANBLOCKINDEXTIMEOUT = 600;

class PeerLogicValidation final : public CValidationInterface, public NetEventsInterface {
private:
    CConnman* const connman;
    BanMan* const m_banman;
    CTxMemPool& m_mempool;

    bool CheckIfBanned(CNode* pnode) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

public:
    PeerLogicValidation(CConnman* connman, BanMan* banman, CScheduler& scheduler, CTxMemPool& pool);

    /**
     * Overridden from CValidationInterface.
     */
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexConnected) override;
    void BlockDisconnected(const std::shared_ptr<const CBlock> &block, const CBlockIndex* pindex) override;
    /**
     * Overridden from CValidationInterface.
     */
    void UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload) override;
    /**
     * Overridden from CValidationInterface.
     */
    void BlockChecked(const CBlock& block, const BlockValidationState& state) override;
    /**
     * Overridden from CValidationInterface.
     */
    void NewPoWValidBlock(const CBlockIndex *pindex, const std::shared_ptr<const CBlock>& pblock) override;

    /** Initialize a peer by adding it to mapNodeState and pushing a message requesting its version */
    void InitializeNode(CNode* pnode) override;
    /** Handle removal of a peer by updating various state and removing it from mapNodeState */
    void FinalizeNode(NodeId nodeid, bool& fUpdateConnectionTime) override;
    /**
    * Process protocol messages received from a given node
    *
    * @param[in]   pfrom           The node which we have received messages from.
    * @param[in]   interrupt       Interrupt condition for processing threads
    */
    bool ProcessMessages(CNode* pfrom, std::atomic<bool>& interrupt) override;
    /**
    * Send queued protocol messages to be sent to a give node.
    *
    * @param[in]   pto             The node which we are sending messages to.
    * @return                      True if there is more work to be done
    */
    bool SendMessages(CNode* pto) override EXCLUSIVE_LOCKS_REQUIRED(pto->cs_sendProcessing);

    /** Consider evicting an outbound peer based on the amount of time they've been behind our tip */
    void ConsiderEviction(CNode *pto, int64_t time_in_seconds) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Evict extra outbound peers. If we think our tip may be stale, connect to an extra outbound */
    void CheckForStaleTipAndEvictPeers(const Consensus::Params &consensusParams);
    /** If we have extra outbound peers, try to disconnect the one with the oldest block announcement */
    void EvictExtraOutboundPeers(int64_t time_in_seconds) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    int64_t m_stale_tip_check_time; //!< Next time to check for stale tip
};

struct CNodeStateStats {
    int nMisbehavior = 0;
    int nSyncHeight = -1;
    int nCommonHeight = -1;
    std::vector<int> vHeightInFlight;
};

/** Get statistics from node state */
bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats);

/** Process network block received from a given node */
bool ProcessNetBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock> pblock, bool fForceProcessing, bool* fNewBlock, CNode* pfrom, CConnman& connman);

/** Relay transaction to every node */
void RelayTransaction(const uint256&, const CConnman& connman);

/** Clean block index */
void CleanBlockIndex();

#endif // BITCOIN_NET_PROCESSING_H
