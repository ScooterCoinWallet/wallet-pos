// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <miner.h>

#include <amount.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <net.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <pow.h>
#include <pos.h>
#include <primitives/transaction.h>
#include <script/standard.h>
#include <timedata.h>
#include <util/moneystr.h>
#include <util/system.h>
#ifdef ENABLE_WALLET
#include <wallet/wallet.h>
#endif

#include <algorithm>
#include <utility>

unsigned int nMinerSleep = STAKER_POLLING_PERIOD;

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    int64_t nNewTime = std::max(pindexPrev->GetMedianTimePast()+1, GetAdjustedTime());

    if (nOldTime < nNewTime)
        pblock->nTime = nNewTime;

    // Updating time can change work required on testnet:
    if (consensusParams.fPowAllowMinDifficultyBlocks)
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams, pblock->IsProofOfStake());

    return nNewTime - nOldTime;
}

BlockAssembler::Options::Options() {
    blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    blockMinPqFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_PQ_TX_FEE);
    fSkipPqCapForTesting = false;
    nBlockMaxWeight = DEFAULT_BLOCK_MAX_WEIGHT;
    testStats = nullptr;
}

BlockAssembler::BlockAssembler(const CTxMemPool& mempool, const CChainParams& params, const Options& options)
    : chainparams(params),
      m_mempool(mempool)
{
    blockMinFeeRate = options.blockMinFeeRate;
    blockMinPqFeeRate = options.blockMinPqFeeRate;
    fSkipPqCapForTesting = options.fSkipPqCapForTesting;
    testStats = options.testStats;
    // Limit weight to between 4K and MAX_BLOCK_WEIGHT-4K for sanity:
    nBlockMaxWeight = std::max<size_t>(4000, std::min<size_t>(MAX_BLOCK_WEIGHT - 4000, options.nBlockMaxWeight));
}

static BlockAssembler::Options DefaultOptions()
{
    // Block resource limits
    // If -blockmaxweight is not given, limit to DEFAULT_BLOCK_MAX_WEIGHT
    BlockAssembler::Options options;
    options.nBlockMaxWeight = gArgs.GetArg("-blockmaxweight", DEFAULT_BLOCK_MAX_WEIGHT);
    CAmount n = 0;
    if (gArgs.IsArgSet("-blockmintxfee") && ParseMoney(gArgs.GetArg("-blockmintxfee", ""), n)) {
        options.blockMinFeeRate = CFeeRate(n);
    } else {
        options.blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    }
    return options;
}

BlockAssembler::BlockAssembler(const CTxMemPool& mempool, const CChainParams& params)
    : BlockAssembler(mempool, params, DefaultOptions()) {}

void BlockAssembler::resetBlock()
{
    inBlock.clear();

    // Reserve space for coinbase tx
    nBlockWeight = 4000;
    nBlockSigOpsCost = 400;
    fIncludeWitness = false;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    nFees = 0;
    pqCapActive = false;
    pqWindowValid = true;
    nPqWeight = 0;
    nPqCount = 0;
    nPqWindowCount = 0;
}

Optional<int64_t> BlockAssembler::m_last_block_num_txs{nullopt};
Optional<int64_t> BlockAssembler::m_last_block_weight{nullopt};

StakerThreadPriorityGuard::StakerThreadPriorityGuard(std::function<void(int)> set_priority)
    : m_set_priority(std::move(set_priority))
{
    m_set_priority(THREAD_PRIORITY_ABOVE_NORMAL);
}

StakerThreadPriorityGuard::~StakerThreadPriorityGuard()
{
    m_set_priority(THREAD_PRIORITY_LOWEST);
}

bool IsRetryableBlockTemplateError(BlockTemplateError error)
{
    return error == BlockTemplateError::PQ_WINDOW_HISTORY_UNAVAILABLE ||
           error == BlockTemplateError::PQ_CAP_INVALID;
}

bool CheckPqCoinstakeOutput(const CBlock& block, BlockValidationState& state)
{
    if (block.vtx.size() < 2) return true;
    const bool has_native_pq_output = std::any_of(
        block.vtx[1]->vout.begin(), block.vtx[1]->vout.end(), [](const CTxOut& out) {
            // Use the same native v1/32 recogniser as consensus. Wrapped PQ
            // outputs cannot be identified at creation and are banned on spend.
            return IsPqWitnessScript(out.scriptPubKey);
        });
    if (has_native_pq_output) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                             "bad-pqmldsa-coinstake-output");
    }
    return true;
}

std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlock(const CScript& scriptPubKeyIn, bool fProofOfStake, int64_t* pTotalFees, int32_t nTime, bool fAddTxs, BlockTemplateError* error)
{
    if (error) *error = BlockTemplateError::NONE;
    if (testStats) {
        testStats->packages_tested = 0;
    }
    resetBlock();

    pblocktemplate.reset(new CBlockTemplate());

    if(!pblocktemplate.get())
        return nullptr;
    pblock = &pblocktemplate->block; // pointer for convenience

    // Add dummy coinbase tx as first transaction
    pblock->vtx.emplace_back();
    // Add dummy coinstake tx as second transaction
    if(fProofOfStake)
        pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOpsCost.push_back(-1); // updated at end

    LOCK2(cs_main, m_mempool.cs);
    CBlockIndex* pindexPrev = ::ChainActive().Tip();
    assert(pindexPrev != nullptr);
    nHeight = pindexPrev->nHeight + 1;

    pblock->nVersion = ComputeBlockVersion(pindexPrev, chainparams.GetConsensus());
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand())
        pblock->nVersion = gArgs.GetArg("-blockversion", pblock->nVersion);

    uint32_t txProofTime = nTime == 0 ? GetAdjustedTime() : nTime;
    if(fProofOfStake)
        txProofTime &= ~STAKE_TIMESTAMP_MASK;
    pblock->nTime = txProofTime;
    const int64_t nMedianTimePast = pindexPrev->GetMedianTimePast();

    nLockTimeCutoff = (STANDARD_LOCKTIME_VERIFY_FLAGS & LOCKTIME_MEDIAN_TIME_PAST)
                       ? nMedianTimePast
                       : pblock->GetBlockTime();

    // Decide whether to include witness transactions
    // This is only needed in case the witness softfork activation is reverted
    // (which would require a very deep reorganization).
    // Note that the mempool would accept transactions with witness data before
    // IsWitnessEnabled, but we would only ever mine blocks after IsWitnessEnabled
    // unless there is a massive block reorganization with the witness softfork
    // not activated.
    // TODO: replace this with a call to main to assess validity of a mempool
    // transaction (which in most cases can be a no-op).
    fIncludeWitness = IsWitnessEnabled(pindexPrev, chainparams.GetConsensus());
    pqCapActive = IsPqMldsaActiveAfter(pindexPrev, chainparams.GetConsensus());
    if (pqCapActive && chainparams.GetConsensus().pqCapMode == Consensus::PqCapMode::COUNT) {
        pqWindowValid = GetPqWindowCount(pindexPrev, chainparams.GetConsensus().pqCapWindow - 1,
                                         chainparams.GetConsensus(), nPqWindowCount);
        if (!pqWindowValid) {
            // Consensus requires this history even for a classical-only block.
            // Returning a template would therefore let the PoS staker sign and
            // broadcast a block that every patched node rejects. Tell the staker
            // explicitly that a later attempt may succeed after an I/O recovery.
            if (error) *error = BlockTemplateError::PQ_WINDOW_HISTORY_UNAVAILABLE;
            LogPrintf("BlockAssembler: PQ window history unavailable; no block template created\n");
            return nullptr;
        }
    }

    if (fAddTxs) {
        int nPackagesSelected = 0;
        int nDescendantsUpdated = 0;
        addPackageTxs(nPackagesSelected, nDescendantsUpdated);
    }

    m_last_block_num_txs = nBlockTx;
    m_last_block_weight = nBlockWeight;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vout.resize(1);
    if (fProofOfStake)
    {
        // Make the coinbase tx empty in case of proof of stake
        coinbaseTx.vout[0].SetEmpty();
    }
    else
    {
        coinbaseTx.vout[0].scriptPubKey = scriptPubKeyIn;
        coinbaseTx.vout[0].nValue = nFees + GetBlockSubsidy(nHeight, chainparams.GetConsensus());
    }
    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;
    pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));

    // Create coinstake transaction.
    if(fProofOfStake)
    {
        CMutableTransaction coinstakeTx;
        coinstakeTx.vout.resize(2);
        coinstakeTx.vout[0].SetEmpty();
        coinstakeTx.vout[1].scriptPubKey = scriptPubKeyIn;
        pblock->vtx[1] = MakeTransactionRef(std::move(coinstakeTx));

        //this just makes CBlock::IsProofOfStake to return true
        //real prevoutstake info is filled in later in SignBlock
        pblock->prevoutStake.n = 0;

    }

    pblocktemplate->vchCoinbaseCommitment = GenerateCoinbaseCommitment(*pblock, pindexPrev, chainparams.GetConsensus(), fProofOfStake);
    pblocktemplate->vTxFees[0] = -nFees;

    if (pTotalFees)
        *pTotalFees = nFees;

    // Fill in header
    pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
    if (!fProofOfStake)
        UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
    pblock->nBits          = GetNextWorkRequired(pindexPrev, pblock, chainparams.GetConsensus(), fProofOfStake);
    pblock->nNonce         = 0;
    pblocktemplate->vTxSigOpsCost[0] = WITNESS_SCALE_FACTOR * GetLegacySigOpCount(*pblock->vtx[0]);

    // Recount the completed template through the same consensus helper used by
    // ConnectBlock. PoS otherwise reaches no TestBlockValidity before signing.
    // The local index is confined to this check and never enters the block map.
    const uint256 block_hash = pblock->GetHash();
    CBlockIndex indexDummy(*pblock);
    indexDummy.pprev = pindexPrev;
    indexDummy.nHeight = nHeight;
    indexDummy.phashBlock = &block_hash;
    CCoinsViewCache final_view(&::ChainstateActive().CoinsTip());
    BlockValidationState state;
    if (!CheckPqCapBlock(*pblock, &indexDummy, final_view, chainparams.GetConsensus(), state)) {
        if (error) *error = BlockTemplateError::PQ_CAP_INVALID;
        LogPrintf("BlockAssembler: final PQ cap recount rejected the candidate: %s\n", state.ToString());
        return nullptr;
    }
    if (!fProofOfStake && !TestBlockValidity(state, chainparams, *pblock, pindexPrev, false, false)) {
        throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s", __func__, state.ToString()));
    }

    return std::move(pblocktemplate);
}

void BlockAssembler::onlyUnconfirmed(CTxMemPool::setEntries& testSet)
{
    for (CTxMemPool::setEntries::iterator iit = testSet.begin(); iit != testSet.end(); ) {
        // Only test txs not already in the block
        if (inBlock.count(*iit)) {
            testSet.erase(iit++);
        }
        else {
            iit++;
        }
    }
}

bool BlockAssembler::TestPackage(uint64_t packageSize, int64_t packageSigOpsCost) const
{
    // TODO: switch to weight-based accounting for packages instead of vsize-based accounting.
    if (nBlockWeight + WITNESS_SCALE_FACTOR * packageSize >= nBlockMaxWeight)
        return false;
    if (nBlockSigOpsCost + packageSigOpsCost >= MAX_BLOCK_SIGOPS_COST)
        return false;
    return true;
}

// Perform transaction-level checks before adding to block:
// - transaction finality (locktime)
// - premature witness (in case segwit transactions are added to mempool before
//   segwit activation)
bool BlockAssembler::TestPackageTransactions(const CTxMemPool::setEntries& package)
{
    for (CTxMemPool::txiter it : package) {
        if (!IsFinalTx(it->GetTx(), nHeight, nLockTimeCutoff))
            return false;
        if (!fIncludeWitness && it->GetTx().HasWitness())
            return false;
    }
    return true;
}

void BlockAssembler::PackagePqTotals(const CTxMemPool::setEntries& package,
                                     uint64_t& package_weight, uint32_t& package_count,
                                     bool& package_is_pq) const
{
    package_weight = 0;
    package_count = 0;
    for (const CTxMemPool::txiter entry : package) {
        // ATMP has already classified the entry against its prevouts. Reuse that
        // flag and the cached weight: selection must not fetch coins per input.
        if (entry->IsPq()) {
            package_weight += entry->GetTxWeight();
            ++package_count;
        }
    }
    package_is_pq = package_count != 0;
}

bool BlockAssembler::TestPackagePq(uint64_t package_weight, uint32_t package_count) const
{
    if (!pqCapActive || fSkipPqCapForTesting || package_count == 0) return true;
    if (!pqWindowValid) return false;
    const Consensus::Params& params = chainparams.GetConsensus();
    if (params.pqCapMode == Consensus::PqCapMode::WEIGHT) {
        return nPqWeight + package_weight <= params.pqCapWeight;
    }
    return nPqCount + package_count <= params.pqCapCount &&
           nPqWindowCount + package_count <= params.pqCapWindowMax;
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblock->vtx.emplace_back(iter->GetSharedTx());
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOpsCost.push_back(iter->GetSigOpCost());
    nBlockWeight += iter->GetTxWeight();
    ++nBlockTx;
    nBlockSigOpsCost += iter->GetSigOpCost();
    nFees += iter->GetFee();
    inBlock.insert(iter);

    bool fPrintPriority = gArgs.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        LogPrintf("fee %s txid %s\n",
                  CFeeRate(iter->GetModifiedFee(), iter->GetTxSize()).ToString(),
                  iter->GetTx().GetHash().ToString());
    }
}

int BlockAssembler::UpdatePackagesForAdded(const CTxMemPool::setEntries& alreadyAdded,
        indexed_modified_transaction_set &mapModifiedTx)
{
    int nDescendantsUpdated = 0;
    for (CTxMemPool::txiter it : alreadyAdded) {
        CTxMemPool::setEntries descendants;
        m_mempool.CalculateDescendants(it, descendants);
        // Insert all descendants (not yet in block) into the modified set
        for (CTxMemPool::txiter desc : descendants) {
            if (alreadyAdded.count(desc))
                continue;
            ++nDescendantsUpdated;
            modtxiter mit = mapModifiedTx.find(desc);
            if (mit == mapModifiedTx.end()) {
                CTxMemPoolModifiedEntry modEntry(desc);
                modEntry.nSizeWithAncestors -= it->GetTxSize();
                modEntry.nModFeesWithAncestors -= it->GetModifiedFee();
                modEntry.nSigOpCostWithAncestors -= it->GetSigOpCost();
                mapModifiedTx.insert(modEntry);
            } else {
                mapModifiedTx.modify(mit, update_for_parent_inclusion(it));
            }
        }
    }
    return nDescendantsUpdated;
}

// Skip entries in mapTx that are already in a block or are present
// in mapModifiedTx (which implies that the mapTx ancestor state is
// stale due to ancestor inclusion in the block)
// Also skip transactions that we've already failed to add. This can happen if
// we consider a transaction in mapModifiedTx and it fails: we can then
// potentially consider it again while walking mapTx.  It's currently
// guaranteed to fail again, but as a belt-and-suspenders check we put it in
// failedTx and avoid re-evaluation, since the re-evaluation would be using
// cached size/sigops/fee values that are not actually correct.
bool BlockAssembler::SkipMapTxEntry(CTxMemPool::txiter it, indexed_modified_transaction_set &mapModifiedTx, CTxMemPool::setEntries &failedTx)
{
    assert(it != m_mempool.mapTx.end());
    return mapModifiedTx.count(it) || inBlock.count(it) || failedTx.count(it);
}

void BlockAssembler::SortForBlock(const CTxMemPool::setEntries& package, std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // Sort package by ancestor count
    // If a transaction A depends on transaction B, then A's ancestor count
    // must be greater than B's.  So this is sufficient to validly order the
    // transactions for block inclusion.
    sortedEntries.clear();
    sortedEntries.insert(sortedEntries.begin(), package.begin(), package.end());
    std::sort(sortedEntries.begin(), sortedEntries.end(), CompareTxIterByAncestorCount());
}

// This transaction selection algorithm orders the mempool based
// on feerate of a transaction including all unconfirmed ancestors.
// Since we don't remove transactions from the mempool as we select them
// for block inclusion, we need an alternate method of updating the feerate
// of a transaction with its not-yet-selected ancestors as we go.
// This is accomplished by walking the in-mempool descendants of selected
// transactions and storing a temporary modified state in mapModifiedTxs.
// Each time through the loop, we compare the best transaction in
// mapModifiedTxs with the next transaction in the mempool to decide what
// transaction package to work on next.
void BlockAssembler::addPackageTxs(int &nPackagesSelected, int &nDescendantsUpdated)
{
    // mapModifiedTx will store sorted packages after they are modified
    // because some of their txs are already in the block
    indexed_modified_transaction_set mapModifiedTx;
    // Keep track of entries that failed inclusion, to avoid duplicate work
    CTxMemPool::setEntries failedTx;

    // Start by adding all descendants of previously added txs to mapModifiedTx
    // and modifying them for their already included ancestors
    UpdatePackagesForAdded(inBlock, mapModifiedTx);

    CTxMemPool::indexed_transaction_set::index<ancestor_score>::type::iterator mi = m_mempool.mapTx.get<ancestor_score>().begin();
    CTxMemPool::txiter iter;

    // Bound expensive size/sigop failures without letting one class cut off the
    // other. A single-class mempool retains upstream's early exit. In a mixed
    // mempool, a class that exhausts the common failure budget is skipped while
    // the other class receives its own budget. Cap and fee skips never count.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    int64_t nConsecutiveFailures = 0;
    const bool hasPq = m_mempool.GetPqTransactionCount() != 0;
    const bool hasClassical = m_mempool.size() > m_mempool.GetPqTransactionCount();
    bool pqFeeCutoff = false;
    bool classicalFeeCutoff = false;
    bool pqFailureCutoff = false;
    bool classicalFailureCutoff = false;
    const auto all_classes_cut_off = [&]() {
        return (!hasPq || pqFeeCutoff || pqFailureCutoff) &&
               (!hasClassical || classicalFeeCutoff || classicalFailureCutoff);
    };

    while (mi != m_mempool.mapTx.get<ancestor_score>().end() || !mapModifiedTx.empty()) {
        if (all_classes_cut_off()) break;
        // First try to find a new transaction in mapTx to evaluate.
        if (mi != m_mempool.mapTx.get<ancestor_score>().end() &&
            SkipMapTxEntry(m_mempool.mapTx.project<0>(mi), mapModifiedTx, failedTx)) {
            ++mi;
            continue;
        }

        // Now that mi is not stale, determine which transaction to evaluate:
        // the next entry from mapTx, or the best from mapModifiedTx?
        bool fUsingModified = false;

        modtxscoreiter modit = mapModifiedTx.get<ancestor_score>().begin();
        if (mi == m_mempool.mapTx.get<ancestor_score>().end()) {
            // We're out of entries in mapTx; use the entry from mapModifiedTx
            iter = modit->iter;
            fUsingModified = true;
        } else {
            // Try to compare the mapTx entry to the mapModifiedTx entry
            iter = m_mempool.mapTx.project<0>(mi);
            if (modit != mapModifiedTx.get<ancestor_score>().end() &&
                    CompareTxMemPoolEntryByAncestorFee()(*modit, CTxMemPoolModifiedEntry(iter))) {
                // The best entry in mapModifiedTx has higher score
                // than the one from mapTx.
                // Switch which transaction (package) to consider
                iter = modit->iter;
                fUsingModified = true;
            } else {
                // Either no entry in mapModifiedTx, or it's worse than mapTx.
                // Increment mi for the next loop iteration.
                ++mi;
            }
        }

        // We skip mapTx entries that are inBlock, and mapModifiedTx shouldn't
        // contain anything that is inBlock.
        assert(!inBlock.count(iter));
        if (testStats) ++testStats->packages_tested;
        const auto rejectModified = [&]() {
            if (fUsingModified) {
                mapModifiedTx.get<ancestor_score>().erase(modit);
                failedTx.insert(iter);
            }
        };

        uint64_t packageSize = iter->GetSizeWithAncestors();
        CAmount packageFees = iter->GetModFeesWithAncestors();
        int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
        if (fUsingModified) {
            packageSize = modit->nSizeWithAncestors;
            packageFees = modit->nModFeesWithAncestors;
            packageSigOpsCost = modit->nSigOpCostWithAncestors;
        }

        // Once a standalone entry's class is cut off, avoid even ancestor
        // enumeration. Packages first need their unconfirmed ancestors to know
        // their class; no coin lookup is needed in either case.
        if (iter->GetCountWithAncestors() == 1) {
            const bool class_cut_off = iter->IsPq() ?
                (pqFeeCutoff || pqFailureCutoff) :
                (classicalFeeCutoff || classicalFailureCutoff);
            if (class_cut_off) {
                rejectModified();
                continue;
            }
        }

        CTxMemPool::setEntries ancestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        m_mempool.CalculateMemPoolAncestors(*iter, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);

        onlyUnconfirmed(ancestors);
        ancestors.insert(iter);

        uint64_t packagePqWeight = 0;
        uint32_t packagePqCount = 0;
        bool packageIsPq = false;
        PackagePqTotals(ancestors, packagePqWeight, packagePqCount, packageIsPq);

        const bool classCutOff = packageIsPq ?
            (pqFeeCutoff || pqFailureCutoff) :
            (classicalFeeCutoff || classicalFailureCutoff);
        if (classCutOff) {
            rejectModified();
            continue;
        }

        // Candidates are considered in one global descending ancestor-feerate
        // order. The first package below its class minimum therefore cuts off
        // only that class, before finality checks or any cap/view accounting.
        const CFeeRate& classMinFeeRate = packageIsPq ? blockMinPqFeeRate : blockMinFeeRate;
        if (packageFees < classMinFeeRate.GetFee(packageSize)) {
            if (packageIsPq) {
                pqFeeCutoff = true;
            } else {
                classicalFeeCutoff = true;
            }
            rejectModified();
            continue;
        }

        // Test if all tx's are Final
        if (!TestPackageTransactions(ancestors)) {
            rejectModified();
            continue;
        }

        if (!TestPackagePq(packagePqWeight, packagePqCount)) {
            // Cap exhaustion is cheap, class-local and not a block-size failure.
            // In particular it must not feed the common failure cut-off.
            rejectModified();
            continue;
        }

        if (!TestPackage(packageSize, packageSigOpsCost)) {
            // Since we always look at the best entry in mapModifiedTx, erase a
            // failed modified entry so the next best can be considered.
            rejectModified();
            ++nConsecutiveFailures;

            if (nConsecutiveFailures > MAX_CONSECUTIVE_FAILURES &&
                    nBlockWeight > nBlockMaxWeight - 4000) {
                if (packageIsPq) {
                    pqFailureCutoff = true;
                } else {
                    classicalFailureCutoff = true;
                }
                // Give the other class a full failure budget. The loop breaks
                // as soon as every class present in the mempool is cut off.
                nConsecutiveFailures = 0;
            }
            continue;
        }

        // This transaction will make it in; reset the common failure streak.
        nConsecutiveFailures = 0;
        nPqWeight += packagePqWeight;
        nPqCount += packagePqCount;
        nPqWindowCount += packagePqCount;

        // Package can be added. Sort the entries in a valid order.
        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(ancestors, sortedEntries);

        for (size_t i=0; i<sortedEntries.size(); ++i) {
            AddToBlock(sortedEntries[i]);
            // Erase from the modified set, if present
            mapModifiedTx.erase(sortedEntries[i]);
        }

        ++nPackagesSelected;

        // Update transactions that depend on each of these
        nDescendantsUpdated += UpdatePackagesForAdded(ancestors, mapModifiedTx);
    }
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock)
    {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight+1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce));
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
}

#ifdef ENABLE_WALLET
//////////////////////////////////////////////////////////////////////////////
//
// Proof of Stake miner
//

//
// Looking for suitable coins for creating new block.
//

bool CheckStake(const std::shared_ptr<const CBlock> pblock, CWallet& wallet)
{
    uint256 proofHash, hashTarget;
    uint256 hashBlock = pblock->GetHash();

    if(!pblock->IsProofOfStake())
        return error("CheckStake() : %s is not a proof-of-stake block", hashBlock.GetHex());

    // SignBlock has now filled the real coinstake. Check its outputs directly:
    // the template recount ran before signing and could not apply this ban.
    BlockValidationState state;
    {
        LOCK(cs_main);
        if (IsPqMldsaActive() && !CheckPqCoinstakeOutput(*pblock, state)) {
            return error("CheckStake() : refusing to publish coinstake: %s", state.ToString());
        }
    }

    // verify hash target and signature of coinstake tx
    if (!CheckProofOfStake(::BlockIndex()[pblock->hashPrevBlock], state, *pblock->vtx[1], pblock->nBits, pblock->nTime, proofHash, hashTarget, ::ChainstateActive().CoinsTip()))
        return error("CheckStake() : proof-of-stake checking failed");

    //// debug print
    LogPrint(BCLog::COINSTAKE, "CheckStake() : new proof-of-stake block found  \n  hash: %s \nproofhash: %s  \ntarget: %s\n", hashBlock.GetHex(), proofHash.GetHex(), hashTarget.GetHex());
    LogPrint(BCLog::COINSTAKE, "%s\n", pblock->ToString());
    LogPrint(BCLog::COINSTAKE, "out %s\n", FormatMoney(pblock->vtx[1]->GetValueOut()));

    // Found a solution
    {
        auto locked_chain = wallet.chain().lock();
        if (pblock->hashPrevBlock != ::ChainActive().Tip()->GetBlockHash())
            return error("CheckStake() : generated block is stale");

        for(const CTxIn& vin : pblock->vtx[1]->vin) {
            if (wallet.IsSpent(vin.prevout.hash, vin.prevout.n)) {
                return error("CheckStake() : generated block became invalid due to stake UTXO being spent");
            }
        }
    }

    // Process this block the same as if we had received it from another node
    bool fNewBlock = false;
    if (!ProcessNewBlock(Params(), pblock, true, &fNewBlock))
        return error("CheckStake() : ProcessBlock, block not accepted");

    return true;
}

void ThreadStakeMiner(CWallet *pwallet, CConnman* connman, CTxMemPool* mempool)
{
    SetThreadPriority(THREAD_PRIORITY_LOWEST);

    // Make this thread recognisable as the mining thread
    std::string threadName = "bpsstake";
    if (pwallet && pwallet->GetName() != "")
    {
        threadName = threadName + "-" + pwallet->GetName();
    }
    RenameThread(threadName.c_str());

    bool fTryToSync = true;
    bool regtestMode = Params().MineBlocksOnDemand();
    if (regtestMode) {
        nMinerSleep = 30000; //limit regtest to 30s, otherwise it'll create 2 blocks per second
    }

    std::set<std::pair<const CWalletTx*,unsigned int> > setCoins;
    uint256 chainTipForCoins;

    while (true)
    {
        while (pwallet->IsLocked() || !pwallet->m_enabled_staking)
        {
            pwallet->m_last_coin_stake_search_interval = 0;
            UninterruptibleSleep(std::chrono::milliseconds{10000});
        }
        // Check if the last PoW block has been mined yet
        if (::ChainActive().Tip()->nHeight < Params().GetConsensus().nLastPOWBlock) {
            UninterruptibleSleep(std::chrono::milliseconds{Params().GetConsensus().nPowTargetSpacing * 1000});
            continue;
        }
        // Don't disable PoS mining for no connections if in regtest mode
        if (!regtestMode && !gArgs.GetBoolArg("-emergencystaking", false)) {
            while (connman->GetNodeCount(CConnman::CONNECTIONS_ALL) < 2 || ::ChainstateActive().IsInitialBlockDownload()) {
                pwallet->m_last_coin_stake_search_interval = 0;
                fTryToSync = true;
                UninterruptibleSleep(std::chrono::milliseconds{1000});
            }
            if (fTryToSync) {
                fTryToSync = false;
                if (connman->GetNodeCount(CConnman::CONNECTIONS_ALL) < 2 ||
                    ::ChainActive().Tip()->GetBlockTime() < GetTime() - Params().GetConsensus().nPowTargetSpacing ||
                    !::ChainActive().Tip()->HaveTxsDownloaded() ||
                    !::ChainActive().Tip()->IsValid(BLOCK_VALID_TRANSACTIONS)) {
                    UninterruptibleSleep(std::chrono::milliseconds{Params().GetConsensus().nPowTargetSpacing / 10 * 100});
                    continue;
                }
            }
        }
        //
        // Create new block
        //
        CAmount nBalance = pwallet->GetBalance().m_mine_trusted;
        CAmount nTargetValue = nBalance - pwallet->m_reserve_balance;
        CAmount nValueIn = 0;

        if (chainTipForCoins != ::ChainActive().Tip()->GetBlockHash()) {
            int64_t start_time = GetTimeMillis();
            LogPrint(BCLog::COINSTAKE, "Chain tip changed since previous coin selection, selecting new coins for staking...\n");
            auto locked_chain = pwallet->chain().lock();
            LOCK(pwallet->cs_wallet);
            setCoins.clear();
            chainTipForCoins = ::ChainActive().Tip()->GetBlockHash();
            pwallet->SelectCoinsForStaking(*locked_chain, nTargetValue, setCoins, nValueIn);
            LogPrint(BCLog::COINSTAKE, "Selecting coins for staking completed in %15dms\n", GetTimeMillis() - start_time);
        } else {
            LogPrint(BCLog::COINSTAKE, "Chain tip unchanged since previous coin selection, using previously selected coins...\n");
        }

        if (setCoins.size() > 0)
        {
            int64_t nTotalFees = 0;
            // First just create an empty block. No need to process transactions until we know we can create a block
            BlockTemplateError template_error;
            std::unique_ptr<CBlockTemplate> pblocktemplate(BlockAssembler(*mempool, Params()).CreateNewBlock(CScript(), true, &nTotalFees, 0, false, &template_error));
            if (!pblocktemplate.get()) {
                if (IsRetryableBlockTemplateError(template_error)) {
                    if (template_error == BlockTemplateError::PQ_WINDOW_HISTORY_UNAVAILABLE) {
                        LogPrintf("ThreadStakeMiner(): PQ window history unavailable; retrying after the normal staking interval\n");
                    } else {
                        LogPrintf("ThreadStakeMiner(): final PQ cap recount failed; retrying after the normal staking interval\n");
                    }
                    UninterruptibleSleep(std::chrono::milliseconds{nMinerSleep});
                    continue;
                }
                LogPrintf("ThreadStakeMiner(): Failed to create block template; thread exiting...\n");
                return;
            }

            CBlockIndex* pindexPrev = ::ChainActive().Tip();

            uint32_t beginningTime=GetAdjustedTime();
            beginningTime &= ~STAKE_TIMESTAMP_MASK;
            for (uint32_t i=beginningTime;i<beginningTime + MAX_STAKE_LOOKAHEAD;i+=STAKE_TIMESTAMP_MASK+1) {
                // The information is needed for status bar to determine if the staker is trying to create block and when it will be created approximately,
                if (pwallet->m_last_coin_stake_search_time == 0) pwallet->m_last_coin_stake_search_time = GetAdjustedTime(); // startup timestamp
                // nLastCoinStakeSearchInterval > 0 mean that the staker is running
                pwallet->m_last_coin_stake_search_interval = i - pwallet->m_last_coin_stake_search_time;

                // Try to sign a block (this also checks for a PoS stake)
                pblocktemplate->block.nTime = i;
                std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>(pblocktemplate->block);
                if (SignBlock(pblock, *pwallet, nTotalFees, i, setCoins)) {
                    // Build the full PoS block before its timestamp expires. The
                    // guard covers every break, return and normal scope exit.
                    StakerThreadPriorityGuard priority_guard;

                    if (::ChainActive().Tip()->GetBlockHash() != pblock->hashPrevBlock) {
                        //another block was received while building ours, scrap progress
                        LogPrintf("ThreadStakeMiner(): Valid future PoS block was orphaned before becoming valid\n");
                        break;
                    }
                    // Create a block that's properly populated with transactions
                    BlockTemplateError filled_template_error;
                    std::unique_ptr<CBlockTemplate> pblocktemplatefilled(
                            BlockAssembler(*mempool, Params()).CreateNewBlock(pblock->vtx[1]->vout[1].scriptPubKey, true, &nTotalFees, i, true, &filled_template_error));
                    if (!pblocktemplatefilled.get()) {
                        if (IsRetryableBlockTemplateError(filled_template_error)) {
                            // Leave this timestamp search. The common sleep below
                            // supplies the normal interval before the next attempt.
                            if (filled_template_error == BlockTemplateError::PQ_WINDOW_HISTORY_UNAVAILABLE) {
                                LogPrintf("ThreadStakeMiner(): PQ window history unavailable; retrying after the normal staking interval\n");
                            } else {
                                LogPrintf("ThreadStakeMiner(): final PQ cap recount failed; retrying after the normal staking interval\n");
                            }
                            break;
                        }
                        LogPrintf("ThreadStakeMiner(): Failed to create block template; thread exiting...\n");
                        return;
                    }
                    if (::ChainActive().Tip()->GetBlockHash() != pblock->hashPrevBlock) {
                        //another block was received while building ours, scrap progress
                        LogPrintf("ThreadStakeMiner(): Valid future PoS block was orphaned before becoming valid\n");
                        break;
                    }
                    // Sign the full block and use the timestamp from earlier for a valid stake
                    std::shared_ptr<CBlock> pblockfilled = std::make_shared<CBlock>(pblocktemplatefilled->block);
                    if (SignBlock(pblockfilled, *pwallet, nTotalFees, i, setCoins)) {
                        // Should always reach here unless we spent too much time processing transactions and the timestamp is now invalid
                        // CheckStake also does CheckBlock and AcceptBlock to propogate it to the network
                        bool validBlock = false;
                        while (!validBlock) {
                            if (::ChainActive().Tip()->GetBlockHash() != pblockfilled->hashPrevBlock) {
                                //another block was received while building ours, scrap progress
                                LogPrintf("ThreadStakeMiner(): Valid future PoS block was orphaned before becoming valid\n");
                                break;
                            }
                            //check timestamps
                            if (pblockfilled->GetBlockTime() <= pindexPrev->GetBlockTime() ||
                                FutureDrift(pblockfilled->GetBlockTime()) < pindexPrev->GetBlockTime()) {
                                LogPrintf("ThreadStakeMiner(): Valid PoS block took too long to create and has expired\n");
                                break; //timestamp too late, so ignore
                            }
                            if (pblockfilled->GetBlockTime() > FutureDrift(GetAdjustedTime())) {
                                if (gArgs.IsArgSet("-aggressivestaking")) {
                                    //if being agressive, then check more often to publish immediately when valid. This might allow you to find more blocks, 
                                    //but also increases the chance of broadcasting invalid blocks and getting DoS banned by nodes,
                                    //or receiving more stale/orphan blocks than normal. Use at your own risk.
                                    UninterruptibleSleep(std::chrono::milliseconds{100});
                                } else {
                                    //too early, so wait 3 seconds and try again
                                    UninterruptibleSleep(std::chrono::milliseconds{3000});
                                }
                                continue;
                            }
                            validBlock=true;
                        }
                        if (validBlock) {
                            CheckStake(pblockfilled, *pwallet);
                            // Update the search time when new valid block is created, needed for status bar icon
                            pwallet->m_last_coin_stake_search_time = pblockfilled->GetBlockTime();
                        }
                        break;
                    }
                }
            }
        }
        UninterruptibleSleep(std::chrono::milliseconds{nMinerSleep});
    }
}

void StakeSCOOTs(bool fStake, CWallet *pwallet, CConnman* connman, CTxMemPool* mempool, boost::thread_group*& stakeThread)
{
    if (stakeThread != nullptr)
    {
        stakeThread->interrupt_all();
        delete stakeThread;
        stakeThread = nullptr;
    }

    if(fStake)
    {
        stakeThread = new boost::thread_group();
        stakeThread->create_thread(boost::bind(&ThreadStakeMiner, pwallet, connman, mempool));
    }
}
#endif
