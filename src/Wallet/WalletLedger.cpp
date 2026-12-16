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

#include "WalletLedger.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <istream>
#include <limits>
#include <ostream>
#include <stdexcept>

#include "CryptoNoteConfig.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/TransactionExtra.h"
#include "PqTxType.h"
#include "crypto_pq/PqScan.h"
#include "crypto_pq/PqDerive.h"
#include "crypto_pq/PqSeed.h"

namespace CryptoNote {

namespace {

Crypto::Hash toHash(const CryptoPQ::Hash256& h) {
  Crypto::Hash out;
  std::memcpy(out.data, h.data(), 32);
  return out;
}

template <typename T>
void writePod(std::ostream& os, const T& v) {
  os.write(reinterpret_cast<const char*>(&v), sizeof(T));
}
template <typename T>
void readPod(std::istream& is, T& v) {
  is.read(reinterpret_cast<char*>(&v), sizeof(T));
}

// v2 added PqWalletOutput::unlockHeight. v3 added PqWalletOutput::depositIndex.
// v4 appended the PqWalletTransaction history. v5 appended PqWalletOutput::spentTxid
// (the tx that spent each output, so a dropped/rejected spend can be undone).
// v6 appended PqWalletTransaction::paymentId. v7 appended
// PqWalletTransaction::coinbase. v8 changes no bytes: it marks that SingleKeyIndex
// T=0 outputs are recorded as PQ_PRIMARY_DEPOSIT rather than deposit bucket 0, so a
// v<=7 blob needs the one-shot remap in setDepositConfig(). Older blobs load with
// the missing fields defaulted (history empty / depositIndex primary / spentTxid
// zero / paymentId zero / coinbase false) and repopulate on the next rescan.
constexpr uint8_t kPqStateFormatVersion = 8;

}  // namespace

WalletLedger::WalletLedger(const PqWalletKeys& keys)
    : m_scanKeys(pqScanKeys(keys)), m_spendPub(keys.spendPub), m_seedMaster(keys.seedMaster),
      m_hasSeedMaster(true) {}

WalletLedger::WalletLedger(const PqTrackingKeys& keys)
    : m_scanKeys(pqScanKeys(keys)), m_spendPub(keys.spendPub), m_seedMaster{},
      m_hasSeedMaster(false) {}

void WalletLedger::ensureDepositKeys(uint32_t count) {
  if (m_depositScheme != PqDepositScheme::AggregatedMultikey) {
    return;
  }
  if (!m_hasSeedMaster) {
    m_depositSpendPubs.clear();
    return;
  }
  for (uint32_t i = static_cast<uint32_t>(m_depositSpendPubs.size()); i < count; ++i) {
    m_depositSpendPubs.push_back(CryptoPQ::deriveDepositSpendKeys(m_seedMaster, i).first);
  }
}

void WalletLedger::setDepositConfig(PqDepositScheme scheme, uint32_t depositCount) {
  if (scheme != m_depositScheme) {
    m_depositSpendPubs.clear();  // scheme changed: any cached keys are stale
  }
  m_depositScheme = scheme;
  m_depositCount = depositCount;
  ensureDepositKeys(depositCount);

  // The scheme is not known while load() runs (WalletGreen parses it from a later
  // section of the state blob), so a v<=7 blob is migrated here, on the first call
  // that tells us which scheme it belongs to. Under SingleKeyIndex those blobs
  // recorded primary-address receipts (T=0) in deposit bucket 0; that bucket no
  // longer exists there. Under AggregatedMultikey deposit 0 is a real, distinct
  // spend key, so nothing is remapped.
  if (m_needsPrimaryBucketMigration) {
    m_needsPrimaryBucketMigration = false;
    if (scheme == PqDepositScheme::SingleKeyIndex) {
      for (auto& o : m_outputs) {
        if (o.depositIndex == 0) {
          o.depositIndex = PQ_PRIMARY_DEPOSIT;
        }
      }
    }
  }
}

bool WalletLedger::processTransaction(const TransactionPrefix& tx, const Crypto::Hash& txid,
                                       uint32_t height, uint64_t timestamp) {
  // PQ outputs only ever appear in v2 (PQ-family) transactions.
  if (tx.version < TRANSACTION_VERSION_1) {
    return false;
  }

  bool affected = false;
  // Per-tx accounting for the history row (computed on first sight only).
  uint64_t debited = 0;       // owned outputs this tx spends (= our input total)
  uint64_t credited = 0;      // owned outputs this tx creates (incl. our change)
  uint64_t allOutputsSum = 0; // total of every PqOutput amount (for fee)

  // 1. Spend detection: a PqInput whose nullifier matches one of our owned
  //    outputs means that output is now spent.
  for (const auto& input : tx.inputs) {
    if (input.type() != typeid(PqInput)) {
      continue;  // only PqInputs spend PQ outputs (coinbase BaseInput etc. do not)
    }
    const PqInput& in = boost::get<PqInput>(input);
    if (in.authPub.size() != PQ_AUTH_PUB_SIZE || in.rhoReveal.size() != PQ_RHO_SIZE) {
      continue;
    }
    CryptoPQ::DsaPublicKey authPub;
    std::memcpy(authPub.data(), in.authPub.data(), authPub.size());
    CryptoPQ::Rho rho;
    std::memcpy(rho.data(), in.rhoReveal.data(), rho.size());
    CryptoPQ::Hash256 inPrevTxid;
    std::memcpy(inPrevTxid.data(), in.prevTxid.data, 32);
    Crypto::Hash nf = toHash(CryptoPQ::nullifier(authPub, rho, inPrevTxid, in.prevOutIndex));

    auto it = m_byNullifier.find(nf);
    if (it != m_byNullifier.end()) {
      PqWalletOutput& o = m_outputs[it->second];
      if (!o.spent) {
        o.spent = true;
        o.spentHeight = height;
        o.spentTxid = txid;       // remember which tx spent it (to undo on drop/reorg)
        debited += o.amount;
        affected = true;
      } else if (o.spentHeight == UNCONFIRMED_HEIGHT && height != UNCONFIRMED_HEIGHT) {
        // An unconfirmed spend of this output is now superseded by a CONFIRMED one.
        // Promote its height so reorg accounting (rollbackToHeight) treats it as a
        // real spend.
        o.spentHeight = height;
        if (o.spentTxid != txid) {
          // A DIFFERENT txid is the real (mined) spender — a fee-bumped/replacement
          // spend, or a sibling process sharing the seed. Only one spend of an
          // output can ever confirm, so re-point the record to the mined tx and
          // count it as debited, both so this tx's history row is classified as our
          // outgoing send AND so a later pool-drop of the original unconfirmed
          // spender (removeUnconfirmedTransaction) no longer matches spentTxid and
          // thus can't wrongly un-spend an output that is spent on-chain. The stale
          // unconfirmed row for the original spender is dropped when it leaves the
          // pool.
          o.spentTxid = txid;
          debited += o.amount;
        }
        // Same txid (a pool sighting that just mined): the history row already
        // exists and is upserted below; `debited` must stay untouched.
        affected = true;
      }
    }
  }

  // 2. Output recognition. inputsHash seeds every output's out_context; the
  //    wallet-side helper derives it from the tx's PqInputs.
  CryptoPQ::Hash256 ih = pqTransactionInputsHash(tx);
  const auto scanMode = tx.txType == TX_PQ_V2
      ? CryptoPQ::PqScanMode::StrictV2 : CryptoPQ::PqScanMode::Compatible;
  for (uint32_t i = 0; i < tx.outputs.size(); ++i) {
    const TransactionOutput& out = tx.outputs[i];
    if (out.target.type() != typeid(PqOutput)) {
      continue;
    }
    const PqOutput& po = boost::get<PqOutput>(out.target);
    if (po.kemCt.size() != PQ_KEM_CIPHERTEXT_SIZE ||
        po.encPayload.size() != PQ_ENC_PAYLOAD_SIZE) {
      continue;
    }
    allOutputsSum += out.amount;  // every PQ output (for the fee of our own sends)

    CryptoPQ::PqScanOutput so;
    so.outputIndex = i;
    so.amount = out.amount;
    std::memcpy(so.kemCt.data(), po.kemCt.data(), so.kemCt.size());
    so.encPayload = po.encPayload;
    std::memcpy(so.spendCommit.data(), po.spendCommit.data, 32);

    // Recognize the output and attribute it to the right address/deposit.
    // ownerSpendPub is the spend public key the output commits to — it MUST be
    // used for the nullifier, because the future spending input will reveal that
    // same key (for a Spec-1 deposit that is the deposit key, not the primary).
    std::optional<CryptoPQ::PqOwnedOutput> owned;
    CryptoPQ::DsaPublicKey ownerSpendPub = m_spendPub;
    uint32_t depositIndex = PQ_PRIMARY_DEPOSIT;

    if (m_depositScheme == PqDepositScheme::SingleKeyIndex) {
      // One key pair; deposits are distinguished by the subaddress index T,
      // which outContext-v2 reads directly out of the decrypted payload, so the
      // O(1) path recognises any T at the cost of a single AEAD attempt.
      //
      // The legacy pre-v2 enumeration is OFF unless an operator asks for it.
      // It used to widen automatically to m_depositCount, which made the window
      // track the issued registry: a service with 10k deposit addresses paid a
      // 10k-deep legacy retry on every FOREIGN output, because only our own
      // outputs return early from the v2 fast path. That cost was silent, and it
      // contradicted the documented "off by default" contract of
      // setLegacyTWindowRescan / walletd's enableLegacyDepositRescan. The window
      // is now exactly what was asked for and nothing more.
      // The declaration selects strict-v2 interpretation, not a public proof
      // of correct encryption. StrictV2 ignores all legacy recovery attempts.
      owned = CryptoPQ::scanPqOutputWithLegacyTWindow(
          m_scanKeys, ih, so, m_legacyTWindowMaxT, scanMode);
      if (owned) {
        // T=0 IS the primary address, never a deposit: a plain Bech32m PQ address
        // and a base H-I-A-C account number both send at T=0, so an output there
        // is not attributable to any deposit. Deposit issuance starts at T=1
        // (WalletGreen::pqFirstDepositIndex) precisely so this stays unambiguous.
        //
        // T is 64 bits on the wire while the ledger buckets are 32, and the
        // sender chooses it, so the value is range-checked rather than cast.
        // Anything outside the attributable range is recorded as unattributed:
        // the output is still recognised and still spendable, only the deposit
        // it is credited to is withheld.
        depositIndex = pqDepositIndexForRoute(owned->subaddrIndexT);
      }
    } else {
      // AggregatedMultikey: the wallet's own primary address (T=0), then the
      // shared-view-key deposit family routed by deposit spend key.
      owned = CryptoPQ::scanPqOutput(m_scanKeys, ih, so, scanMode);
      if (!owned && m_depositCount > 0) {
        ensureDepositKeys(m_depositCount);
        auto agg = m_depositSpendPubs.empty()
            ? std::optional<CryptoPQ::PqAggregateOwned>{}
            : CryptoPQ::scanPqOutputAggregate(m_scanKeys.viewSk, m_depositSpendPubs, ih, so, scanMode);
        if (agg) {
          owned = agg->record;
          depositIndex = static_cast<uint32_t>(agg->spendPubIndex);
          ownerSpendPub = m_depositSpendPubs[agg->spendPubIndex];
        }
      }
    }

    if (!owned) {
      continue;  // not ours (or tampered) — silent, by design
    }

    // Skip if already recorded (idempotent re-scan of the same tx/output). The
    // watched nullifier binds this output's outpoint (txid, i) — the same value
    // the future spending input will produce.
    CryptoPQ::Hash256 ownTxid;
    std::memcpy(ownTxid.data(), txid.data, 32);
    Crypto::Hash nf = toHash(CryptoPQ::nullifier(ownerSpendPub, owned->rho, ownTxid, i));
    auto existing = m_byNullifier.find(nf);
    if (existing != m_byNullifier.end()) {
      // Already recorded (idempotent re-scan). If we first saw this output in the
      // mempool and now see its transaction confirmed, promote its height so it
      // moves out of the pending balance into the confirmed (spendable) balance.
      PqWalletOutput& o = m_outputs[existing->second];
      o.observedTransfer = tx.txType != TX_COINBASE;
      if (o.height == UNCONFIRMED_HEIGHT && height != UNCONFIRMED_HEIGHT) {
        o.height = height;
        o.unlockHeight = out.unlockHeight;
        affected = true;
      }
      continue;
    }

    PqWalletOutput rec;
    rec.txid = txid;
    rec.outputIndex = i;
    rec.amount = owned->amount;
    rec.rho = owned->rho;
    rec.nullifier = nf;
    rec.height = height;
    rec.unlockHeight = out.unlockHeight;  // per-output spend lock
    rec.observedTransfer = tx.txType != TX_COINBASE;
    rec.spent = false;
    rec.depositIndex = depositIndex;
    m_byNullifier.emplace(nf, m_outputs.size());
    m_outputs.push_back(rec);
    credited += rec.amount;
    affected = true;
  }

  // 2b. CoinbaseOutput recognition: no KEM, no decapsulation. For each output at
  //     index i, check if coinbaseRho(spendPub, height, i) yields a matching
  //     spendCommit. Works for both normal mined blocks (one output, outputIndex=0)
  //     and the multi-batch genesis (21 outputs, outputIndex=0..20).
  if (tx.txType == TX_COINBASE) {
    for (uint32_t i = 0; i < static_cast<uint32_t>(tx.outputs.size()); ++i) {
      const TransactionOutput& out = tx.outputs[i];
      if (out.target.type() != typeid(CoinbaseOutput)) {
        continue;
      }
      const CoinbaseOutput& co = boost::get<CoinbaseOutput>(out.target);

      bool ours = false;
      CryptoPQ::DsaPublicKey ownerSpendPub = m_spendPub;
      CryptoPQ::Rho cbRho = CryptoPQ::coinbaseRho(m_spendPub, height, i);
      CryptoPQ::Hash256 expectedSc = CryptoPQ::spendCommit(m_spendPub, cbRho);
      if (std::memcmp(expectedSc.data(), co.spendCommit.data, 32) == 0) {
        ours = true;
      }
      if (!ours && m_depositScheme == PqDepositScheme::AggregatedMultikey) {
        ensureDepositKeys(m_depositCount);
        for (size_t d = 0; d < m_depositSpendPubs.size(); ++d) {
          CryptoPQ::Rho dr = CryptoPQ::coinbaseRho(m_depositSpendPubs[d], height, i);
          CryptoPQ::Hash256 dsc = CryptoPQ::spendCommit(m_depositSpendPubs[d], dr);
          if (std::memcmp(dsc.data(), co.spendCommit.data, 32) == 0) {
            ours = true;
            ownerSpendPub = m_depositSpendPubs[d];
            cbRho = dr;
            break;
          }
        }
      }
      if (!ours) continue;

      CryptoPQ::Hash256 ownTxid;
      std::memcpy(ownTxid.data(), txid.data, 32);
      Crypto::Hash nf = toHash(CryptoPQ::nullifier(ownerSpendPub, cbRho, ownTxid, i));

      auto existing = m_byNullifier.find(nf);
      if (existing != m_byNullifier.end()) {
        PqWalletOutput& o = m_outputs[existing->second];
        if (o.height == UNCONFIRMED_HEIGHT && height != UNCONFIRMED_HEIGHT) {
          o.height = height;
          o.unlockHeight = out.unlockHeight;
          affected = true;
        }
        continue;
      }

      PqWalletOutput rec;
      rec.txid = txid;
      rec.outputIndex = i;
      rec.amount = out.amount;
      rec.rho = cbRho;
      rec.nullifier = nf;
      rec.height = height;
      rec.unlockHeight = out.unlockHeight;
      rec.spent = false;
      rec.depositIndex = PQ_PRIMARY_DEPOSIT;
      m_byNullifier.emplace(nf, m_outputs.size());
      m_outputs.push_back(rec);
      credited += rec.amount;
      affected = true;
    }
  }

  // 3. Transaction-history row. Upsert by txid so a pool sighting that later
  //    confirms updates in place rather than double-counting.
  auto hit = m_historyByTxid.find(txid);
  if (hit != m_historyByTxid.end()) {
    PqWalletTransaction& h = m_history[hit->second];
    if (h.height == UNCONFIRMED_HEIGHT && height != UNCONFIRMED_HEIGHT) {
      h.height = height;        // pool -> confirmed
      h.timestamp = timestamp;
      affected = true;
    }
  } else if (debited > 0 || credited > 0) {
    PqWalletTransaction h;
    h.txid = txid;
    h.height = height;
    h.timestamp = timestamp;
    h.outgoing = debited > 0;  // we spent at least one owned output
    // A credited row from the block's base transaction is a block we mined; the
    // GUI (History "MINED" label, Mining tab found-block stats) keys off this.
    h.coinbase = tx.txType == TX_COINBASE;
    // Classic CryptoNote payment id, if the sender put one in tx_extra (used by
    // exchanges and other CryptoNote-familiar integrations alongside H-I-A-T-C).
    getPaymentIdFromTxExtra(tx.extra, h.paymentId);
    if (h.outgoing) {
      // All inputs of a TX_PQ we sign are ours, so our input total == debited.
      // fee = inputs - outputs; net = what came back (change) minus what we spent.
      h.fee = debited >= allOutputsSum ? debited - allOutputsSum : 0;
      h.netAmount = static_cast<int64_t>(credited) - static_cast<int64_t>(debited);
    } else {
      h.fee = 0;
      h.netAmount = static_cast<int64_t>(credited);
    }
    m_historyByTxid.emplace(txid, m_history.size());
    m_history.push_back(h);
    affected = true;
  }

  return affected;
}

uint64_t WalletLedger::balance() const {
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (!o.spent) {
      total += o.amount;
    }
  }
  return total;
}

uint64_t WalletLedger::pendingBalance() const {
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (!o.spent && o.height == UNCONFIRMED_HEIGHT) {
      total += o.amount;
    }
  }
  return total;
}

bool WalletLedger::isSpendable(const PqWalletOutput& o) const {
  if (o.spent || o.height == UNCONFIRMED_HEIGHT || o.unlockHeight > m_lastScannedHeight) {
    return false;
  }
  if (!m_currency || o.height == 0 || o.observedTransfer ||
      (m_lastScannedHeight == UINT32_MAX ? UINT32_MAX : m_lastScannedHeight + 1) < m_currency->pqUpgradeHeights().transcriptV2) {
    return true;
  }

  const uint64_t maturity = uint64_t(o.height) + m_currency->minedMoneyUnlockWindow();
  if (maturity <= m_currency->maxBlockHeight() &&
      uint64_t(m_lastScannedHeight) + m_currency->lockedTxAllowedDeltaBlocks() >= maturity) {
    return true;
  }

  // The old scan cache did not store the output variant. Even a v7+ history
  // row can originate from a v4-v6 cache that defaulted its coinbase flag.
  const auto* row = historyByTxid(o.txid);
  if (row && row->coinbase) return false;
  // The historical coinbase scanner always credited the primary bucket,
  // including miner rewards addressed to a derived spend key.
  if (o.depositIndex != PQ_PRIMARY_DEPOSIT) return true;
  // For a cached primary-key output, the nullifier identifies the owner and
  // only a deterministic miner rho can belong to a reward at this outpoint.
  // Other ambiguous old outputs remain locked until maturity or a fresh scan.
  CryptoPQ::Hash256 txid;
  std::copy_n(o.txid.data, txid.size(), txid.begin());
  return toHash(CryptoPQ::nullifier(m_spendPub, o.rho, txid, o.outputIndex)) == o.nullifier &&
         CryptoPQ::coinbaseRho(m_spendPub, o.height, o.outputIndex) != o.rho;
}

uint64_t WalletLedger::spendableBalance() const {
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (!isSpendable(o)) continue;
    total += o.amount;
  }
  return total;
}

const PqWalletTransaction* WalletLedger::historyByTxid(const Crypto::Hash& txid) const {
  auto it = m_historyByTxid.find(txid);
  return it == m_historyByTxid.end() ? nullptr : &m_history[it->second];
}

uint64_t WalletLedger::depositBalance(uint32_t depositIndex) const {
  // A query for the sentinel is a query for a deposit that does not exist. The
  // index reaches here from RPC in walletd, so answer "no such deposit" rather
  // than handing back the unattributed pool under a deposit-shaped name.
  if (depositIndex == PQ_UNATTRIBUTED_DEPOSIT) {
    return 0;
  }
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (!o.spent && o.depositIndex == depositIndex) {
      total += o.amount;
    }
  }
  return total;
}

PqBatchBalanceSnapshot WalletLedger::batchBalanceSnapshot(const std::vector<uint32_t>& buckets) const {
  PqBatchBalanceSnapshot result;
  result.scannedHeight = m_lastScannedHeight;
  result.balances.resize(buckets.size());
  std::unordered_map<uint32_t, size_t> positions;
  positions.reserve(buckets.size());
  for (size_t i = 0; i < buckets.size(); ++i) {
    if (!positions.emplace(buckets[i], i).second) {
      throw std::invalid_argument("Duplicate balance bucket");
    }
  }
  const auto add = [](uint64_t& sum, uint64_t amount) {
    if (amount > std::numeric_limits<uint64_t>::max() - sum) {
      throw std::overflow_error("Balance overflow");
    }
    sum += amount;
  };
  for (const auto& output : m_outputs) {
    // A balance can remain equal when one output is spent and another arrives.
    // This bounded change detector is read-only and grants no spend authority.
    std::array<uint8_t, 96> identity{};
    std::memcpy(identity.data(), result.outputsDigest.data, 32);
    std::memcpy(identity.data() + 32, output.txid.data, 32);
    size_t position = 64;
    const auto append = [&](uint64_t value, size_t bytes) {
      for (size_t i = 0; i < bytes; ++i) {
        identity[position++] = static_cast<uint8_t>(value);
        value >>= 8;
      }
    };
    append(output.outputIndex, 4);
    append(output.amount, 8);
    append(output.height, 4);
    append(output.unlockHeight, 8);
    append(output.depositIndex, 4);
    append(output.spent ? 1 : 0, 1);
    result.outputsDigest = Crypto::cn_fast_hash(identity.data(), position);
    if (output.spent) continue;
    const bool available = isSpendable(output);
    add(available ? result.aggregate.available : result.aggregate.locked, output.amount);
    const auto bucket = positions.find(output.depositIndex);
    if (bucket != positions.end() && output.depositIndex != PQ_UNATTRIBUTED_DEPOSIT) {
      auto& balance = result.balances[bucket->second];
      add(available ? balance.available : balance.locked, output.amount);
    }
  }
  return result;
}

uint64_t WalletLedger::depositSpendableBalance(uint32_t depositIndex) const {
  if (depositIndex == PQ_UNATTRIBUTED_DEPOSIT) {
    return 0;  // see depositBalance()
  }
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (o.depositIndex != depositIndex || !isSpendable(o)) continue;
    total += o.amount;
  }
  return total;
}

uint64_t WalletLedger::depositPendingBalance(uint32_t depositIndex) const {
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (!o.spent && o.depositIndex == depositIndex && o.height == UNCONFIRMED_HEIGHT) {
      total += o.amount;
    }
  }
  return total;
}

std::map<uint32_t, uint64_t> WalletLedger::depositBalances() const {
  // Balances of REAL deposits, keyed by deposit index. Both sentinels are
  // excluded: the primary bucket is not a deposit, and an unattributed output is
  // one whose deposit we could not determine, so reporting it under the sentinel
  // value would present 4294967294 to a caller as though it were a customer
  // deposit. The amount is still owned and still spendable, and is still counted
  // by the total and spendable balances; only the per-deposit attribution is
  // withheld. unattributedBalance() below reports it separately.
  std::map<uint32_t, uint64_t> out;
  for (const auto& o : m_outputs) {
    if (!o.spent && o.depositIndex != PQ_PRIMARY_DEPOSIT &&
        o.depositIndex != PQ_UNATTRIBUTED_DEPOSIT) {
      out[o.depositIndex] += o.amount;
    }
  }
  return out;
}

uint64_t WalletLedger::unattributedBalance() const {
  uint64_t total = 0;
  for (const auto& o : m_outputs) {
    if (!o.spent && o.depositIndex == PQ_UNATTRIBUTED_DEPOSIT) {
      total += o.amount;
    }
  }
  return total;
}

std::map<uint32_t, int64_t> WalletLedger::transfersByDeposit(const Crypto::Hash& txid) const {
  std::map<uint32_t, int64_t> out;
  for (const auto& o : m_outputs) {
    if (o.txid == txid) {
      out[o.depositIndex] += static_cast<int64_t>(o.amount);   // received into this bucket
    }
    if (o.spent && o.spentTxid == txid) {
      out[o.depositIndex] -= static_cast<int64_t>(o.amount);   // spent out of this bucket
    }
  }
  return out;
}

std::vector<PqSpendInput> WalletLedger::spendableInputs() const {
  std::vector<PqSpendInput> out;
  for (const auto& o : m_outputs) {
    if (!isSpendable(o)) continue;
    PqSpendInput si;
    si.prevTxid = o.txid;
    si.prevOutIndex = o.outputIndex;
    si.amount = o.amount;
    si.rho = o.rho;
    si.depositIndex = o.depositIndex;
    out.push_back(si);
  }
  return out;
}

std::size_t WalletLedger::unspentCount() const {
  std::size_t n = 0;
  for (const auto& o : m_outputs) {
    if (!o.spent) ++n;
  }
  return n;
}

void WalletLedger::rollbackToHeight(uint32_t h) {
  // Un-spend outputs whose spend was seen in a now-orphaned block (spentHeight >= h).
  // Unconfirmed (mempool) spends are NOT touched here: a reorg of confirmed blocks
  // does not invalidate a still-pending spend, and those are owned by
  // removeUnconfirmedTransaction. (UNCONFIRMED_HEIGHT == 0xFFFFFFFF would otherwise
  // satisfy `>= h` for every h and get wrongly cleared.)
  for (auto& o : m_outputs) {
    if (o.spent && o.spentHeight != UNCONFIRMED_HEIGHT && o.spentHeight >= h) {
      o.spent = false;
      o.spentHeight = 0;
      o.spentTxid = Crypto::Hash{};
    }
  }
  // Drop confirmed outputs received at or above the rollback height, rebuilding
  // the index. Unconfirmed (mempool) outputs are not tied to an orphaned height,
  // so they survive — the driver re-feeds the pool anyway.
  std::vector<PqWalletOutput> kept;
  kept.reserve(m_outputs.size());
  for (auto& o : m_outputs) {
    if (o.height >= h && o.height != UNCONFIRMED_HEIGHT) {
      continue;  // orphaned
    }
    kept.push_back(o);
  }
  m_outputs = std::move(kept);
  m_byNullifier.clear();
  for (std::size_t i = 0; i < m_outputs.size(); ++i) {
    m_byNullifier.emplace(m_outputs[i].nullifier, i);
  }
  // Drop orphaned history rows the same way (confirmed at/above h); unconfirmed
  // rows survive (the driver re-feeds the pool), then rebuild the txid index.
  std::vector<PqWalletTransaction> keptH;
  keptH.reserve(m_history.size());
  for (auto& t : m_history) {
    if (t.height >= h && t.height != UNCONFIRMED_HEIGHT) {
      continue;  // orphaned
    }
    keptH.push_back(t);
  }
  m_history = std::move(keptH);
  m_historyByTxid.clear();
  for (std::size_t i = 0; i < m_history.size(); ++i) {
    m_historyByTxid.emplace(m_history[i].txid, i);
  }
  if (m_lastScannedHeight >= h && h > 0) {
    m_lastScannedHeight = h - 1;
  }
}

void WalletLedger::removeUnconfirmedTransaction(const Crypto::Hash& txid) {
  // A transaction that left the mempool WITHOUT being mined (evicted, rejected,
  // replaced, double-spent) must have its still-UNCONFIRMED effects undone.
  // Confirmed effects are permanent and untouched: a mined tx is also removed from
  // the pool, but by then its outputs/spends carry a real height, so the guards
  // below (== UNCONFIRMED_HEIGHT) skip them. Mirrors the classical
  // TransfersContainer::deleteUnconfirmedTransaction.

  // 1. Un-spend any owned outputs this tx spent while it was unconfirmed.
  for (auto& o : m_outputs) {
    if (o.spent && o.spentHeight == UNCONFIRMED_HEIGHT && o.spentTxid == txid) {
      o.spent = false;
      o.spentHeight = 0;
      o.spentTxid = Crypto::Hash{};
    }
  }

  // 2. Drop unconfirmed received outputs this tx created (e.g. an incoming payment
  //    still in the pool, or the change of our own now-dropped send).
  std::vector<PqWalletOutput> kept;
  kept.reserve(m_outputs.size());
  for (auto& o : m_outputs) {
    if (o.height == UNCONFIRMED_HEIGHT && o.txid == txid) {
      continue;  // orphaned mempool receive
    }
    kept.push_back(o);
  }
  if (kept.size() != m_outputs.size()) {
    m_outputs = std::move(kept);
    m_byNullifier.clear();
    for (std::size_t i = 0; i < m_outputs.size(); ++i) {
      m_byNullifier.emplace(m_outputs[i].nullifier, i);
    }
  }

  // 3. Drop the history row only if it is still unconfirmed.
  auto hit = m_historyByTxid.find(txid);
  if (hit != m_historyByTxid.end() && m_history[hit->second].height == UNCONFIRMED_HEIGHT) {
    m_history.erase(m_history.begin() + static_cast<std::ptrdiff_t>(hit->second));
    m_historyByTxid.clear();
    for (std::size_t i = 0; i < m_history.size(); ++i) {
      m_historyByTxid.emplace(m_history[i].txid, i);
    }
  }
}

void WalletLedger::save(std::ostream& os) const {
  writePod(os, kPqStateFormatVersion);
  writePod(os, m_lastScannedHeight);
  uint64_t count = m_outputs.size();
  writePod(os, count);
  for (const auto& o : m_outputs) {
    os.write(reinterpret_cast<const char*>(o.txid.data), 32);
    writePod(os, o.outputIndex);
    writePod(os, o.amount);
    os.write(reinterpret_cast<const char*>(o.rho.data()), 32);
    os.write(reinterpret_cast<const char*>(o.nullifier.data), 32);
    writePod(os, o.height);
    writePod(os, o.unlockHeight);
    uint8_t spent = o.spent ? 1 : 0;
    writePod(os, spent);
    writePod(os, o.spentHeight);
    writePod(os, o.depositIndex);
    os.write(reinterpret_cast<const char*>(o.spentTxid.data), 32);  // v5
  }
  // v4: transaction history.
  uint64_t hcount = m_history.size();
  writePod(os, hcount);
  for (const auto& t : m_history) {
    os.write(reinterpret_cast<const char*>(t.txid.data), 32);
    writePod(os, t.height);
    writePod(os, t.timestamp);
    writePod(os, t.netAmount);
    writePod(os, t.fee);
    uint8_t outgoing = t.outgoing ? 1 : 0;
    writePod(os, outgoing);
    os.write(reinterpret_cast<const char*>(t.paymentId.data), 32);  // v6
    uint8_t coinbase = t.coinbase ? 1 : 0;
    writePod(os, coinbase);  // v7
  }
}

void WalletLedger::clearScanCache() {
  m_outputs.clear();
  m_byNullifier.clear();
  m_history.clear();
  m_historyByTxid.clear();
  m_lastScannedHeight = 0;
  m_needsPrimaryBucketMigration = false;
}

void WalletLedger::load(std::istream& is) {
  clearScanCache();
  uint8_t version = 0;
  readPod(is, version);
  // Accept v2 (no depositIndex), v3 (no history), v4 (no spentTxid), v5 (no history
  // paymentId), v6 (no history coinbase flag), v7 (T=0 recorded as deposit bucket 0)
  // and the current v8. Missing fields default (depositIndex = PQ_PRIMARY_DEPOSIT,
  // empty history, spentTxid / paymentId = zero, coinbase = false) and repopulate on
  // rescan. Anything older/unknown -> start empty.
  if (!is || (version != 2 && version != 3 && version != 4 && version != 5 &&
              version != 6 && version != 7 && version != kPqStateFormatVersion)) {
    m_outputs.clear();
    m_byNullifier.clear();
    m_history.clear();
    m_historyByTxid.clear();
    m_lastScannedHeight = 0;
    return;
  }
  // v<=7 blobs put SingleKeyIndex T=0 receipts in bucket 0; setDepositConfig()
  // remaps them once the scheme is known.
  m_needsPrimaryBucketMigration = version < 8;
  readPod(is, m_lastScannedHeight);
  uint64_t count = 0;
  readPod(is, count);
  for (uint64_t i = 0; i < count && is; ++i) {
    PqWalletOutput o;
    is.read(reinterpret_cast<char*>(o.txid.data), 32);
    readPod(is, o.outputIndex);
    readPod(is, o.amount);
    is.read(reinterpret_cast<char*>(o.rho.data()), 32);
    is.read(reinterpret_cast<char*>(o.nullifier.data), 32);
    readPod(is, o.height);
    readPod(is, o.unlockHeight);
    uint8_t spent = 0;
    readPod(is, spent);
    o.spent = spent != 0;
    readPod(is, o.spentHeight);
    if (version >= 3) {
      readPod(is, o.depositIndex);
    } else {
      o.depositIndex = PQ_PRIMARY_DEPOSIT;  // v2 had no deposits
    }
    if (version >= 5) {
      is.read(reinterpret_cast<char*>(o.spentTxid.data), 32);
    } else {
      o.spentTxid = Crypto::Hash{};  // pre-v5 did not record the spending tx
    }
    if (!is) break;
    m_byNullifier.emplace(o.nullifier, m_outputs.size());
    m_outputs.push_back(o);
  }

  // v4: transaction history (absent in v2/v3 -> leave empty).
  if (version >= 4) {
    uint64_t hcount = 0;
    readPod(is, hcount);
    for (uint64_t i = 0; i < hcount && is; ++i) {
      PqWalletTransaction t;
      is.read(reinterpret_cast<char*>(t.txid.data), 32);
      readPod(is, t.height);
      readPod(is, t.timestamp);
      readPod(is, t.netAmount);
      readPod(is, t.fee);
      uint8_t outgoing = 0;
      readPod(is, outgoing);
      t.outgoing = outgoing != 0;
      if (version >= 6) {
        is.read(reinterpret_cast<char*>(t.paymentId.data), 32);
      }
      if (version >= 7) {
        uint8_t coinbase = 0;
        readPod(is, coinbase);
        t.coinbase = coinbase != 0;
      }
      if (!is) break;
      m_historyByTxid.emplace(t.txid, m_history.size());
      m_history.push_back(t);
    }
  }
  if (!is) {
    clearScanCache();
  }
}

}  // namespace CryptoNote
