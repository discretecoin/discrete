// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2018, The TurtleCoin Developers
// Copyright (c) 2018-2019 The Cash2 developers
// Copyright (c) 2018-2026 The Karbo developers
//
// This file is part of Karbo.
//
// Karbo is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Karbo is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Karbo.  If not, see <http://www.gnu.org/licenses/>.

#pragma once

#include <exception>
#include <limits>
#include <vector>

#include "Serialization/ISerializer.h"

namespace PaymentService {

class RequestSerializationError: public std::exception {
public:
  virtual const char* what() const throw() override { return "Request error"; }
};

struct Save {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct Reset {
  struct Request {
    std::string viewSecretKey;
    uint32_t scanHeight = std::numeric_limits<uint32_t>::max();
    bool confirmDestructive = false;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct Rescan {
  struct Request {
    uint32_t scanHeight = std::numeric_limits<uint32_t>::max();

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct Export {
  struct Request {
    std::string fileName;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetViewKey {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string viewSecretKey;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// The container's AUDIT credential: a `pqview1:` tracking key. It grants the ability
// to recognize this account's incoming and outgoing transactions and to render its
// H-I-A-T-C deposit numbers — and nothing else. It carries NO spend authority.
//
// This is the only correct way to provision a view-only container. getSpendKeys and
// getMnemonicSeed both return the PQ master seed, which IS spend authority over every
// deposit; neither is a substitute. (Classical getViewKey does not apply to a PQ
// container and reports an error there.)
struct GetTrackingKey {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string trackingKey;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetMnemonicSeed {
  struct Request {
    std::string address;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string mnemonicSeed;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetStatus {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    uint32_t blockCount;
    uint32_t knownBlockCount;
    uint32_t localDaemonBlockCount;
    std::string lastBlockHash;
    uint32_t peerCount;
    uint64_t minimalFee;
    std::string version;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct ValidateAddress {
  struct Request {
    std::string address;
    
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    bool isValid;
    std::string address;
    std::string spendPublicKey;
    std::string viewPublicKey;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetAddresses {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::vector<std::string> addresses;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetAddressesCount {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    size_t addresses_count;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct CreateAddress {
  struct Request {
    std::string spendSecretKey;
    std::string spendPublicKey;
    uint32_t scanHeight = std::numeric_limits<uint32_t>::max();
    bool reset;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string address;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct DeleteAddress {
  struct Request {
    std::string address;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct HasAddress {
  struct Request {
    std::string address;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    bool isOurs;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetSpendKeys {
  struct Request {
    std::string address;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string spendSecretKey;
    std::string spendPublicKey;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetBalance {
  struct Request {
    std::string address;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    uint64_t availableBalance;
    uint64_t lockedAmount;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// PQ (post-quantum) address of the service's wallet. Discrete derives the PQ
// identity from the primary address's spend secret, so there is one PQ address
// per container; it matches simplewallet's `pq_address`.
struct GetPqAddress {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string pqAddress;  // empty only if the wallet has no PQ identity
    bool pqEnabled;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// PQ balance of the service's wallet. PQ funds are tracked separately from the
// (unused) classical balance and are never combined. Mirrors `pq_balance`.
struct GetPqBalance {
  struct Request {
    std::string address;  // optional: a deposit address/index for its per-deposit balance

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    uint64_t availableBalance;  // spendable right now (confirmed AND unlocked)
    uint64_t lockedAmount;      // still-in-mempool (e.g. orphaned by a reorg) + immature
    uint32_t scannedHeight;
    bool pqEnabled;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetPqBalances {
  struct Request {
    std::vector<std::string> addresses;
    void serialize(CryptoNote::ISerializer& serializer);
  };
  struct Balance {
    std::string address;
    uint64_t availableBalance = 0;
    uint64_t lockedAmount = 0;
    void serialize(CryptoNote::ISerializer& serializer);
  };
  struct Response {
    std::vector<Balance> balances;
    std::string outputsDigest;
    uint64_t availableBalance = 0;
    uint64_t lockedAmount = 0;
    uint32_t scannedHeight = 0;
    bool pqEnabled = false;
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// Register this wallet's PQ identity for free via an anti-spam-PoW TX_FREE_REG
// (no funds required). Returns the registration transaction hash; poll
// getPqAccountStatus until it confirms. Mirrors simplewallet's `pq_register`.
struct RegisterPqAccount {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string transactionHash;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// Paid PQ account registration (no PoW). Requires spendable PQ funds for the
// registration transaction and fee; walletd submits it through the TX_PQ send
// path. Use the free RegisterPqAccount path when the wallet has no funds yet.
struct RegisterPqAccountPaid {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string transactionHash;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// Poll the registration status of this wallet's PQ identity against the node's
// PQ account registry. `accountNumber` (H-I-A-C) is set only once `registered`.
struct GetPqAccountStatus {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    bool registered;
    std::string accountNumber;  // H-I-A-C; empty until registered
    uint32_t blockHeight;
    uint32_t txIndex;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// The container's deposit-wallet scheme (fixed at creation): "aggregated-multikey"
// (Spec 1) or "single-key-index" (Spec 2). See https://docs.discrete.cash/#/wallets/walletd-rpc.
struct GetPqDepositScheme {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string scheme;
    uint32_t depositCount;  // how many deposit addresses have been issued
    bool tracking = false; // true only for an effective tracking container

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// Create a new deposit address (the familiar exchange surface). In
// aggregated-multikey mode `address` is a Bech32m PQ address with its own spend
// key; in single-key-index mode it is the H-I-A-T-C account number. `index` is the
// deposit index (the subaddress T in single-key-index mode).
struct CreatePqDepositAddress {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string address;
    uint32_t index;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// List every deposit address issued so far (parallel arrays: addresses[i] has
// index indices[i]).
struct ListPqDepositAddresses {
  struct Request {
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::vector<std::string> addresses;
    std::vector<uint32_t> indices;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// Bounded SingleKeyIndex registry traversal. Each page is conditional on the
// same registered account and issued count; no container state is modified.
struct ListPqDepositAddressesPage {
  struct Request {
    uint32_t offset = 0;
    uint32_t limit = 0;
    std::string expectedAccountNumber;
    uint32_t expectedDepositCount = 0;
    void serialize(CryptoNote::ISerializer& serializer);
  };
  struct Response {
    std::string scheme;
    bool tracking = false;
    std::string accountNumber;
    uint32_t depositCount = 0;
    uint32_t offset = 0;
    std::vector<std::string> addresses;
    std::vector<uint32_t> indices;
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// MANUAL RECOVERY KNOB (SingleKeyIndex only) — OFF by default. outContext-v2
// scanning is O(1) per output regardless of how many deposit indices were
// issued, but consensus never validated the old per-output context either,
// so nothing stops an unupgraded or hand-rolled sender from still creating a
// legacy (pre-v2) output at a nonzero T (none has ever been observed on
// Discrete's chain). maxT=0 disables; maxT>0 additionally brute-forces the
// legacy derivation across T in [0, maxT) whenever the fast path misses.
// This call only flips the runtime flag — pair it with `reset` (a scanHeight
// rescan) to actually re-examine history for a suspected legacy deposit.
struct EnableLegacyDepositRescan {
  struct Request {
    uint32_t maxT = 0;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetBlockHashes {
  struct Request {
    uint32_t firstBlockIndex;
    uint32_t blockCount;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::vector<std::string> blockHashes;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct TransactionHashesInBlockRpcInfo {
  std::string blockHash;
  std::vector<std::string> transactionHashes;

  void serialize(CryptoNote::ISerializer& serializer);
};

struct GetTransactionHashes {
  struct Request {
    std::vector<std::string> addresses;
    std::string blockHash;
    uint32_t firstBlockIndex = std::numeric_limits<uint32_t>::max();
    uint32_t blockCount;
    std::string paymentId;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::vector<TransactionHashesInBlockRpcInfo> items;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct TransferRpcInfo {
  uint8_t type;
  std::string address;
  int64_t amount;

  void serialize(CryptoNote::ISerializer& serializer);
};

struct TransactionRpcInfo {
  uint8_t state;
  std::string transactionHash;
  uint32_t blockIndex;
  uint32_t confirmations = 0;
  uint64_t timestamp;
  bool isBase;
  uint64_t unlockHeight;
  int64_t amount;
  uint64_t fee;
  std::vector<TransferRpcInfo> transfers;
  std::string extra;
  std::string paymentId;

  void serialize(CryptoNote::ISerializer& serializer);
};

struct GetTransaction {
  struct Request {
    std::string transactionHash;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    TransactionRpcInfo transaction;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct TransactionsInBlockRpcInfo {
  std::string blockHash;
  std::vector<TransactionRpcInfo> transactions;

  void serialize(CryptoNote::ISerializer& serializer);
};

struct GetTransactions {
  struct Request {
    std::vector<std::string> addresses;
    std::string blockHash;
    uint32_t firstBlockIndex = std::numeric_limits<uint32_t>::max();
    uint32_t blockCount;
    std::string paymentId;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::vector<TransactionsInBlockRpcInfo> items;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct GetUnconfirmedTransactionHashes {
  struct Request {
    std::vector<std::string> addresses;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::vector<std::string> transactionHashes;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct SignMessage {
  struct Request {
    std::string address;
    std::string message;
  
    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string address;
    std::string signature;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct VerifyMessage {
  struct Request {
    std::string address;
    std::string message;
    std::string signature;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    bool isValid;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct WalletRpcOrder {
  std::string address;
  uint64_t amount;

  void serialize(CryptoNote::ISerializer& serializer);
};

struct PaymentProofRpcEntry {
  std::string address;
  uint64_t amount = 0;
  std::string proof;
  std::string state;
  void serialize(CryptoNote::ISerializer& serializer);
};

struct GetPaymentProofs {
  struct Request { std::string transactionHash; void serialize(CryptoNote::ISerializer& serializer); };
  struct Response { std::vector<PaymentProofRpcEntry> entries; void serialize(CryptoNote::ISerializer& serializer); };
};

struct DeletePaymentProof {
  struct Request {
    std::string transactionHash;
    uint32_t recipientIndex = std::numeric_limits<uint32_t>::max();
    bool confirm = false;
    void serialize(CryptoNote::ISerializer& serializer);
  };
  struct Response { bool deleted = false; void serialize(CryptoNote::ISerializer& serializer); };
};

struct ExportPaymentProof {
  struct Request {
    std::string transactionHash;
    uint32_t recipientIndex = std::numeric_limits<uint32_t>::max();
    void serialize(CryptoNote::ISerializer& serializer);
  };
  struct Response { std::string recordHex; void serialize(CryptoNote::ISerializer& serializer); };
};

struct ImportPaymentProof {
  struct Request { std::string recordHex; void serialize(CryptoNote::ISerializer& serializer); };
  struct Response { std::string transactionHash; void serialize(CryptoNote::ISerializer& serializer); };
};

struct SendTransaction {
  struct Request {
    std::vector<std::string> sourceAddresses;
    std::vector<WalletRpcOrder> transfers;
    std::string changeAddress;
    uint64_t fee = 0;
    std::string extra;
    std::string paymentId;
    uint64_t unlockHeight = 0;

    void serialize(CryptoNote::ISerializer& serializer);
  };

  struct Response {
    std::string transactionHash;
    std::vector<std::string> paymentProofs;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

// Maintenance: merge the smallest spendable outputs (as many as one transaction
// may carry) into one output. `addresses` (empty = any) restricts which of the
// wallet's own addresses are merged; `destinationAddress` (empty = primary) is
// where the merged output lands and must be ours. Repeat until `inputs` < 2.
struct ConsolidateOutputs {
  struct Request {
    std::vector<std::string> addresses;
    std::string destinationAddress;
    uint64_t fee = 0;
    void serialize(CryptoNote::ISerializer& serializer);
  };
  struct Response {
    std::string transactionHash;
    uint64_t inputs = 0;   // outputs merged by this transaction
    uint64_t amount = 0;   // returned to the wallet, after the fee
    uint64_t fee = 0;
    void serialize(CryptoNote::ISerializer& serializer);
  };
};

struct PrepareTransaction {
  using Request = SendTransaction::Request;

  struct Response {
    std::string transactionHash;
    std::string transactionHex;
    std::vector<std::string> paymentProofs;

    void serialize(CryptoNote::ISerializer& serializer);
  };
};

} //namespace PaymentService
