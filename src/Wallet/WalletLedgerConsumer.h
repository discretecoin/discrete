// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Discrete is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Discrete is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Discrete.  If not, see <http://www.gnu.org/licenses/>.

#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <unordered_set>

#include "Transfers/IBlockchainSynchronizer.h"
#include "Transfers/IObservableImpl.h"
#include "ITransfersSynchronizer.h"   // SynchronizationStart
#include "Logging/LoggerRef.h"
#include "PqWallet.h"
#include "WalletLedger.h"

// A BlockchainSynchronizer consumer that scans the chain for this wallet's PQ
// outputs and maintains its WalletLedger. It runs alongside the classical
// TransfersConsumer under the same synchronizer: the classical consumer ignores
// PQ transactions (they carry no transaction public key), and this consumer
// ignores everything but the PQ family.
//
// The synchronizer owns this consumer's block cursor (a SynchronizationState);
// WalletLegacy persists that cursor plus the WalletLedger across restarts so
// the wallet does not rescan from genesis each load.

namespace CryptoNote {

class SynchronizationState;


struct PqBalanceSnapshot {
  uint64_t available;
  uint64_t pending;
  uint64_t confirmedLocked;
  uint32_t height;
};

class WalletLedgerConsumer : public IObservableImpl<IBlockchainConsumerObserver, IBlockchainConsumer> {
public:
  WalletLedgerConsumer(const PqWalletKeys& keys, const SynchronizationStart& syncStart,
             Logging::ILogger& logger);
  WalletLedgerConsumer(const PqTrackingKeys& keys, const SynchronizationStart& syncStart,
             Logging::ILogger& logger);

  // Hold the guard across related reads. Copy any row or collection needed
  // after releasing it, particularly before calling another wallet component.
  class LockedLedger {
  public:
    WalletLedger* operator->() const { return &ledger; }
  private:
    friend class WalletLedgerConsumer;
    LockedLedger(std::mutex& mutex, WalletLedger& state) : lock(mutex), ledger(state) {}
    std::unique_lock<std::mutex> lock;
    WalletLedger& ledger;
  };

  LockedLedger lockLedger() { return LockedLedger(m_mutex, m_state); }
  PqBalanceSnapshot balanceSnapshot() const;
  PqBatchBalanceSnapshot batchBalanceSnapshot(const std::vector<uint32_t>& buckets) const;
  std::optional<PqWalletTransaction> historyEntry(size_t index) const;
  std::optional<PqWalletTransaction> historyEntry(const Crypto::Hash& id) const;
  std::vector<PqWalletTransaction> historySnapshot() const;
  std::optional<size_t> historyIndex(const Crypto::Hash& id) const;


  // Rebuild the synchronizer's pool identity set after WalletLedger::load().
  // Without this, an unconfirmed spend survives restart in the ledger but its
  // later pool eviction is invisible because getKnownPoolTxIds() returns empty.
  void restoreKnownPoolTxIdsFromState();
  // Both blobs describe one stopped synchronizer checkpoint.
  bool restoreScanCache(SynchronizationState& cursor, const std::string& cursorBlob,
                        const std::string& ledgerBlob);

  // IBlockchainConsumer
  SynchronizationStart getSyncStart() override;
  void onBlockchainDetach(uint32_t height) override;
  uint32_t onNewBlocks(const CompleteBlock* blocks, uint32_t startHeight, uint32_t count) override;
  std::error_code onPoolUpdated(const std::vector<std::unique_ptr<ITransactionReader>>& addedTransactions,
                                const std::vector<Crypto::Hash>& deletedTransactions) override;
  std::unordered_set<Crypto::Hash> getKnownPoolTxIds() const override;
  std::error_code addUnconfirmedTransaction(const ITransactionReader& transaction) override;
  void removeUnconfirmedTransaction(const Crypto::Hash& transactionHash) override;

private:
  // Scan one transaction (given its reader) at a height + block timestamp; returns
  // true if owned. timestamp is 0 for mempool transactions.
  void rebuildKnownPoolTxIds();
  bool scanReader(const ITransactionReader& reader, uint32_t height, uint64_t timestamp);
  bool addUnconfirmedIfNew(const ITransactionReader& transaction);
  void removeUnconfirmedFromState(const Crypto::Hash& transactionHash);

  // The synchronizer and a successful local send can deliver the same pool
  // transaction from different threads. Keep every ledger/pool mutation in one
  // critical section so the second delivery observes the first txid before it
  // can rescan partially-mutated state.
  mutable std::mutex m_mutex;
  WalletLedger        m_state;
  SynchronizationStart m_syncStart;
  std::unordered_set<Crypto::Hash> m_poolTxs;
  Logging::LoggerRef   m_logger;
};

}  // namespace CryptoNote
