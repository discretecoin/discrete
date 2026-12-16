// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2018, The TurtleCoin Developers
// Copyright (c) 2018-2019, The Cash2 developers
// Copyright (c) 2021-2023, The Talleo developers
// Copyright (c) 2016-2024, The Karbo developers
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

#include "PaymentServiceJsonRpcMessages.h"
#include "Serialization/SerializationOverloads.h"

namespace PaymentService {

void Save::Request::serialize(CryptoNote::ISerializer& /*serializer*/) {
}

void Save::Response::serialize(CryptoNote::ISerializer& /*serializer*/) {
}

void Reset::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(viewSecretKey, "viewSecretKey");
  serializer(scanHeight, "scanHeight");
  serializer(confirmDestructive, "confirmDestructive");
}

void Reset::Response::serialize(CryptoNote::ISerializer& serializer) {
}

void Rescan::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(scanHeight, "scanHeight");
}

void Rescan::Response::serialize(CryptoNote::ISerializer& serializer) {
}

void Export::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(fileName, "fileName")) {
    throw RequestSerializationError();
  }
}

void Export::Response::serialize(CryptoNote::ISerializer& serializer) {
}

void GetViewKey::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetViewKey::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(viewSecretKey, "viewSecretKey");
}

void GetTrackingKey::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetTrackingKey::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(trackingKey, "trackingKey");
}

void GetMnemonicSeed::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(address, "address")) {
    throw RequestSerializationError();
  }
}

void GetMnemonicSeed::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(mnemonicSeed, "mnemonicSeed");
}

void GetStatus::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetStatus::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(blockCount, "blockCount");
  serializer(knownBlockCount, "knownBlockCount");
  serializer(localDaemonBlockCount, "localDaemonBlockCount");
  serializer(lastBlockHash, "lastBlockHash");
  serializer(peerCount, "peerCount");
  serializer(minimalFee, "minimalFee");
  serializer(version, "version");
}

void ValidateAddress::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
}

void ValidateAddress::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(isValid, "isValid");
  serializer(address, "address");
  serializer(spendPublicKey, "spendPublicKey");
  serializer(viewPublicKey, "viewPublicKey");
}

void GetAddresses::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetAddresses::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");
}

void GetAddressesCount::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetAddressesCount::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses_count, "addressesCount");
}

void CreateAddress::Request::serialize(CryptoNote::ISerializer& serializer) {
  bool hasSecretKey = serializer(spendSecretKey, "spendSecretKey");
  bool hasPublicKey = serializer(spendPublicKey, "spendPublicKey");
  bool hasScanHeight = serializer(scanHeight, "scanHeight");
  bool hasReset = serializer(reset, "reset");
  if (!hasReset && !hasScanHeight)
     reset = true;

  if (hasSecretKey && hasPublicKey) {
    //TODO: replace it with error codes
    throw RequestSerializationError();
  }

  if (hasScanHeight && hasReset) {
    //TODO: replace it with error codes
    throw RequestSerializationError();
  }
}

void CreateAddress::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
}

void DeleteAddress::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(address, "address")) {
    throw RequestSerializationError();
  }
}

void DeleteAddress::Response::serialize(CryptoNote::ISerializer& serializer) {
}

void HasAddress::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(address, "address")) {
    throw RequestSerializationError();
  }
}

void HasAddress::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(isOurs, "isOurs");
}

void GetSpendKeys::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(address, "address")) {
    throw RequestSerializationError();
  }
}

void GetSpendKeys::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(spendSecretKey, "spendSecretKey");
  serializer(spendPublicKey, "spendPublicKey");
}

void GetBalance::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
}

void GetBalance::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(availableBalance, "availableBalance");
  serializer(lockedAmount, "lockedAmount");
}

void GetPqAddress::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetPqAddress::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(pqAddress, "address");
  serializer(pqEnabled, "enabled");
}

void GetPqBalance::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
}

void GetPqBalance::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(availableBalance, "availableBalance");
  serializer(lockedAmount, "lockedAmount");
  serializer(scannedHeight, "scannedHeight");
  serializer(pqEnabled, "enabled");
}

void RegisterPqAccount::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetPqBalances::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");
}
void GetPqBalances::Balance::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
  serializer(availableBalance, "availableBalance");
  serializer(lockedAmount, "lockedAmount");
}
void GetPqBalances::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(balances, "balances");
  serializer(outputsDigest, "outputsDigest");
  serializer(availableBalance, "availableBalance");
  serializer(lockedAmount, "lockedAmount");
  serializer(scannedHeight, "scannedHeight");
  serializer(pqEnabled, "enabled");
}

void RegisterPqAccount::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHash, "transactionHash");
}

void RegisterPqAccountPaid::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void RegisterPqAccountPaid::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHash, "transactionHash");
}

void GetPqAccountStatus::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetPqAccountStatus::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(registered, "registered");
  serializer(accountNumber, "accountNumber");
  serializer(blockHeight, "blockHeight");
  serializer(txIndex, "txIndex");
}

void GetPqDepositScheme::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void GetPqDepositScheme::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(scheme, "scheme");
  serializer(depositCount, "depositCount");
  serializer(tracking, "tracking");
}

void CreatePqDepositAddress::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void CreatePqDepositAddress::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
  serializer(index, "index");
}

void ListPqDepositAddresses::Request::serialize(CryptoNote::ISerializer& serializer) {
}

void ListPqDepositAddresses::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");
  serializer(indices, "indices");
}

void ListPqDepositAddressesPage::Request::serialize(CryptoNote::ISerializer& serializer) {
  bool valid = serializer(offset, "offset");
  valid &= serializer(limit, "limit");
  valid &= serializer(expectedAccountNumber, "expectedAccountNumber");
  valid &= serializer(expectedDepositCount, "expectedDepositCount");
  if (!valid || limit == 0 || limit > 256 || expectedAccountNumber.empty() || expectedAccountNumber.size() > 64) {
    throw RequestSerializationError();
  }
}

void ListPqDepositAddressesPage::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(scheme, "scheme");
  serializer(tracking, "tracking");
  serializer(accountNumber, "accountNumber");
  serializer(depositCount, "depositCount");
  serializer(offset, "offset");
  serializer(addresses, "addresses");
  serializer(indices, "indices");
}

void EnableLegacyDepositRescan::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(maxT, "maxT");
}

void EnableLegacyDepositRescan::Response::serialize(CryptoNote::ISerializer& /*serializer*/) {
}

void GetBlockHashes::Request::serialize(CryptoNote::ISerializer& serializer) {
  bool r = serializer(firstBlockIndex, "firstBlockIndex");
  r &= serializer(blockCount, "blockCount");

  if (!r) {
    throw RequestSerializationError();
  }
}

void GetBlockHashes::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(blockHashes, "blockHashes");
}

void TransactionHashesInBlockRpcInfo::serialize(CryptoNote::ISerializer& serializer) {
  serializer(blockHash, "blockHash");
  serializer(transactionHashes, "transactionHashes");
}

void GetTransactionHashes::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");

  if (serializer(blockHash, "blockHash") == serializer(firstBlockIndex, "firstBlockIndex")) {
    throw RequestSerializationError();
  }

  if (!serializer(blockCount, "blockCount")) {
    throw RequestSerializationError();
  }

  serializer(paymentId, "paymentId");
}

void GetTransactionHashes::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(items, "items");
}

void TransferRpcInfo::serialize(CryptoNote::ISerializer& serializer) {
  serializer(type, "type");
  serializer(address, "address");
  serializer(amount, "amount");
}

void TransactionRpcInfo::serialize(CryptoNote::ISerializer& serializer) {
  serializer(state, "state");
  serializer(transactionHash, "transactionHash");
  serializer(blockIndex, "blockIndex");
  serializer(confirmations, "confirmations");
  serializer(timestamp, "timestamp");
  serializer(isBase, "isBase");
  serializer(unlockHeight, "unlockHeight");
  serializer(amount, "amount");
  serializer(fee, "fee");
  serializer(transfers, "transfers");
  serializer(extra, "extra");
  serializer(paymentId, "paymentId");
}

void GetTransaction::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(transactionHash, "transactionHash")) {
    throw RequestSerializationError();
  }
}

void GetTransaction::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transaction, "transaction");
}

void TransactionsInBlockRpcInfo::serialize(CryptoNote::ISerializer& serializer) {
  serializer(blockHash, "blockHash");
  serializer(transactions, "transactions");
}

void GetTransactions::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");

  if (serializer(blockHash, "blockHash") == serializer(firstBlockIndex, "firstBlockIndex")) {
    throw RequestSerializationError();
  }

  if (!serializer(blockCount, "blockCount")) {
    throw RequestSerializationError();
  }

  serializer(paymentId, "paymentId");
}

void GetTransactions::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(items, "items");
}

void GetUnconfirmedTransactionHashes::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");
}

void GetUnconfirmedTransactionHashes::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHashes, "transactionHashes");
}

void WalletRpcOrder::serialize(CryptoNote::ISerializer& serializer) {
  bool r = serializer(address, "address");
  r &= serializer(amount, "amount");

  if (!r) {
    throw RequestSerializationError();
  }
}

void PaymentProofRpcEntry::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
  serializer(amount, "amount");
  serializer(proof, "proof");
  serializer(state, "state");
}

void GetPaymentProofs::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(transactionHash, "transactionHash")) throw RequestSerializationError();
}
void GetPaymentProofs::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(entries, "entries");
}
void DeletePaymentProof::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(transactionHash, "transactionHash") || !serializer(confirm, "confirm"))
    throw RequestSerializationError();
  serializer(recipientIndex, "recipientIndex");
}
void DeletePaymentProof::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(deleted, "deleted");
}
void ExportPaymentProof::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(transactionHash, "transactionHash")) throw RequestSerializationError();
  serializer(recipientIndex, "recipientIndex");
}
void ExportPaymentProof::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(recordHex, "recordHex");
}
void ImportPaymentProof::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(recordHex, "recordHex")) throw RequestSerializationError();
}
void ImportPaymentProof::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHash, "transactionHash");
}

void SignMessage::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");

  if (!serializer(message, "message")) {
    throw RequestSerializationError();
  }
}

void SignMessage::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(address, "address");
  serializer(signature, "signature");
}

void VerifyMessage::Request::serialize(CryptoNote::ISerializer& serializer) {
  if (!serializer(address, "address") || !serializer(message, "message") || !serializer(signature, "signature")) {
    throw RequestSerializationError();
  }
}

void VerifyMessage::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(isValid, "isValid");
}

void SendTransaction::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(sourceAddresses, "addresses");

  if (!serializer(transfers, "transfers")) {
    throw RequestSerializationError();
  }

  serializer(changeAddress, "changeAddress");

  if (!serializer(fee, "fee")) {
    throw RequestSerializationError();
  }

  bool hasExtra = serializer(extra, "extra");
  bool hasPaymentId = serializer(paymentId, "paymentId");

  if (hasExtra && hasPaymentId) {
    throw RequestSerializationError();
  }

  serializer(unlockHeight, "unlockHeight");
}

void SendTransaction::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHash, "transactionHash");
  serializer(paymentProofs, "paymentProofs");
}

void ConsolidateOutputs::Request::serialize(CryptoNote::ISerializer& serializer) {
  serializer(addresses, "addresses");
  serializer(destinationAddress, "destinationAddress");
  serializer(fee, "fee");
}

void ConsolidateOutputs::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHash, "transactionHash");
  serializer(inputs, "inputs");
  serializer(amount, "amount");
  serializer(fee, "fee");
}

void PrepareTransaction::Response::serialize(CryptoNote::ISerializer& serializer) {
  serializer(transactionHash, "transactionHash");
  serializer(transactionHex, "transactionHex");
  serializer(paymentProofs, "paymentProofs");
}

}
